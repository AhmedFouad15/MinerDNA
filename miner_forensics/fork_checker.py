"""Cross-chain hard-fork & airdrop key reuse checker (BCH, BSV, eCash/XEC, CLAM 2014, BTG, AuxPoW)."""

from __future__ import annotations

import hashlib
import os
import threading
import time
from typing import Any

import requests
from requests.adapters import HTTPAdapter

from miner_forensics.backends import (
    _BASE58_ALPHABET,
    HostRateLimiter,
    decode_base58check,
    parse_retry_after,
)
from miner_forensics.cache import ForensicCache

BCH_FORK_HEIGHT = 478_558
BTG_FORK_HEIGHT = 491_407
BSV_FORK_HEIGHT = 556_766
XEC_FORK_HEIGHT = 661_648
CLAM_SNAPSHOT_HEIGHT = 300_377

HASKOIN_BCH_API = "https://api.blockchain.info/haskoin-store/bch"
WOC_BSV_API = "https://api.whatsonchain.com/v1/bsv/main"
CHRONIK_XEC_API = "https://chronik.e.cash"
CHAINZ_CLAM_API = "https://chainz.cryptoid.info/clam/api.dws"


def encode_base58check(version_byte: int, payload: bytes) -> str:
    """Encode a 1-byte version prefix + payload into canonical Base58Check."""
    raw = bytes([version_byte & 0xFF]) + payload
    chk = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4]
    full = raw + chk
    num = int.from_bytes(full, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_BASE58_ALPHABET[rem])
    leading_zeros = 0
    for b in full:
        if b == 0:
            leading_zeros += 1
        else:
            break
    return ("1" * leading_zeros) + "".join(reversed(chars))


def btc_to_hash160(address: str) -> tuple[int, bytes] | None:
    """Decode a valid legacy BTC Base58Check 1.../3... address into (version_byte, 20B hash160)."""
    if not address or address[0] not in ("1", "3"):
        return None
    try:
        ver, payload = decode_base58check(address.strip())
    except Exception:
        return None
    if ver in (0x00, 0x05) and len(payload) == 20:
        return ver, payload
    return None


def btc_to_clam_address(address: str) -> str | None:
    """Derive the deterministic May 2014 CLAM airdrop address (version 0x89 'x...') for a BTC 1... key."""
    decoded = btc_to_hash160(address)
    if decoded is None:
        return None
    ver, h160 = decoded
    if ver != 0x00:
        return None
    return encode_base58check(0x89, h160)


def btc_to_btg_address(address: str) -> str | None:
    """Derive the deterministic Bitcoin Gold (BTG) address (0x26 'G...' / 0x17 'A...') for a BTC 1.../3... key."""
    decoded = btc_to_hash160(address)
    if decoded is None:
        return None
    ver, h160 = decoded
    return encode_base58check(0x26 if ver == 0x00 else 0x17, h160)


def _pb_read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    res = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, pos
        shift += 7
    raise ValueError("Truncated protobuf varint")


def _pb_parse_fields(buf: bytes) -> list[tuple[int, int, Any]]:
    pos = 0
    fields: list[tuple[int, int, Any]] = []
    n = len(buf)
    while pos < n:
        tag, pos = _pb_read_varint(buf, pos)
        fn = tag >> 3
        wt = tag & 0x07
        if wt == 0:
            val, pos = _pb_read_varint(buf, pos)
        elif wt == 2:
            ln, pos = _pb_read_varint(buf, pos)
            if pos + ln > n:
                break
            val = buf[pos : pos + ln]
            pos += ln
        elif wt == 5:
            if pos + 4 > n:
                break
            val = buf[pos : pos + 4]
            pos += 4
        elif wt == 1:
            if pos + 8 > n:
                break
            val = buf[pos : pos + 8]
            pos += 8
        else:
            break
        fields.append((fn, wt, val))
    return fields


def _script_to_btc_legacy_addr(script: bytes) -> str | None:
    """Convert raw P2PKH/P2SH/P2PK output script bytes to canonical BTC Base58Check address for cross-chain matching."""
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        return encode_base58check(0x00, script[3:23])
    if len(script) == 23 and script[:2] == b"\xa9\x14" and script[22:] == b"\x87":
        return encode_base58check(0x05, script[2:22])
    if len(script) == 67 and script[0] == 0x41 and script[-1] == 0xAC:
        h160 = hashlib.new("ripemd160", hashlib.sha256(script[1:66]).digest()).digest()
        return encode_base58check(0x00, h160)
    if len(script) == 35 and script[0] == 0x21 and script[-1] == 0xAC:
        h160 = hashlib.new("ripemd160", hashlib.sha256(script[1:34]).digest()).digest()
        return encode_base58check(0x00, h160)
    return None


def decode_chronik_xec_history(
    blob: bytes,
    target_btc_addr: str,
    min_height: int = XEC_FORK_HEIGHT,
) -> dict[str, Any]:
    """Decode eCash Chronik protobuf TxHistoryPage into normalized post-fork spend/sweep activity."""
    top_fields = _pb_parse_fields(blob)
    total_txs = 0
    post_fork_spend_txids: list[str] = []
    co_inputs: set[str] = set()
    sweep_dests: set[str] = set()
    direct_recips: set[str] = set()

    for fn, wt, val in top_fields:
        if fn == 3 and wt == 0:
            total_txs = int(val)
        elif fn == 1 and wt == 2:
            tx_fields = _pb_parse_fields(val)
            txid = ""
            height = 0
            in_addrs: set[str] = set()
            outs: list[tuple[str | None, int]] = []
            for tfn, twt, tval in tx_fields:
                if tfn == 1 and twt == 2 and len(tval) == 32:
                    txid = tval[::-1].hex()
                elif tfn == 3 and twt == 2:
                    for ifn, iwt, ival in _pb_parse_fields(tval):
                        if ifn == 3 and iwt == 2:
                            addr = _script_to_btc_legacy_addr(ival)
                            if addr:
                                in_addrs.add(addr)
                elif tfn == 4 and twt == 2:
                    ov = 0
                    oscript = b""
                    for ofn, owt, oval in _pb_parse_fields(tval):
                        if ofn == 1 and owt == 0:
                            ov = int(oval)
                        elif ofn == 2 and owt == 2:
                            oscript = oval
                    outs.append((_script_to_btc_legacy_addr(oscript), ov))
                elif tfn == 8 and twt == 2:
                    for bfn, bwt, bval in _pb_parse_fields(tval):
                        if bfn == 1 and bwt == 0:
                            height = int(bval)

            if height < min_height or target_btc_addr not in in_addrs:
                continue
            if txid:
                post_fork_spend_txids.append(txid)
            co_inputs.update(in_addrs - {target_btc_addr})
            for out_addr, sval in outs:
                if out_addr and out_addr != target_btc_addr:
                    direct_recips.add(out_addr)
                    if sval >= 50_000:
                        sweep_dests.add(out_addr)

    return {
        "total_txs": total_txs,
        "post_fork_spend_txids": post_fork_spend_txids,
        "co_input_addresses": sorted(co_inputs),
        "sweep_destinations": sorted(sweep_dests),
        "direct_recipients": sorted(direct_recips),
    }


class CrossChainForkFetcher:
    """Query BCH (Haskoin), BSV (WhatsOnChain), eCash/XEC (Chronik), and optional CLAM/BTG/AuxPoW APIs."""

    def __init__(
        self,
        cache: ForensicCache,
        timeout: int = 12,
        rate_limiter: HostRateLimiter | None = None,
        xec_api: str | None = CHRONIK_XEC_API,
        clam_api_url: str | None = None,
        clam_api_key: str | None = None,
        btg_api_url: str | None = None,
        auxpow_api_url: str | None = None,
    ) -> None:
        self.cache = cache
        self.timeout = timeout
        self.rate_limiter = rate_limiter or HostRateLimiter()
        self.xec_api = (xec_api.rstrip("/") if xec_api else None)
        self.clam_api_url = (clam_api_url or os.environ.get("MINERDNA_CLAM_API_URL") or "").strip() or None
        self.clam_api_key = (clam_api_key or os.environ.get("MINERDNA_CLAM_API_KEY") or "").strip() or None
        self.btg_api_url = (btg_api_url or os.environ.get("MINERDNA_BTG_API_URL") or "").strip().rstrip("/") or None
        self.auxpow_api_url = (auxpow_api_url or os.environ.get("MINERDNA_AUXPOW_API_URL") or "").strip().rstrip("/") or None
        self._thread_local = threading.local()
        self._sessions: list[requests.Session] = []
        self._sessions_lock = threading.Lock()

    def _get_session(self) -> requests.Session:
        session = getattr(self._thread_local, "session", None)
        if session is None:
            session = requests.Session()
            adapter = HTTPAdapter(pool_connections=6, pool_maxsize=6)
            session.mount("https://", adapter)
            session.headers.update({"User-Agent": "MinerDNA/0.2"})
            self._thread_local.session = session
            with self._sessions_lock:
                self._sessions.append(session)
        return session

    def close(self) -> None:
        with self._sessions_lock:
            for s in self._sessions:
                s.close()
            self._sessions.clear()

    def _get_json(self, url: str) -> Any:
        last_err: Exception | None = None
        session = self._get_session()
        for attempt in range(2):
            self.rate_limiter.acquire(url, sleep_fn=time.sleep)
            try:
                resp = session.get(url, timeout=self.timeout)
                if resp.status_code == 429:
                    headers = getattr(resp, "headers", None)
                    retry_after = parse_retry_after(headers.get("Retry-After")) if headers else None
                    self.rate_limiter.record_rate_limit(url, retry_after)
                    time.sleep(0.5 * (2**attempt))
                    last_err = requests.HTTPError(f"HTTP 429 for {url}", response=resp)
                    continue
                if resp.status_code in (500, 502, 503, 504):
                    time.sleep(0.5 * (2**attempt))
                    last_err = requests.HTTPError(f"HTTP {resp.status_code} for {url}", response=resp)
                    continue
                resp.raise_for_status()
                return resp.json()
            except (requests.RequestException, ValueError) as exc:
                last_err = exc
                if attempt == 0:
                    time.sleep(0.35)
        raise RuntimeError(f"Fork API request failed for {url}: {last_err}")

    def _fetch_bch(self, address: str) -> dict[str, Any]:
        bal_key = f"bch_bal:{address}"
        bal = self.cache.get_address_data(bal_key)
        if bal is None:
            bal = self._get_json(f"{HASKOIN_BCH_API}/address/{address}/balance")
            self.cache.set_address_data(bal_key, bal)

        cashaddr = str(bal.get("address") or address)
        txs_key = f"bch_full:{address}"
        txs = self.cache.get_address_data(txs_key)
        if txs is None:
            txs = self._get_json(f"{HASKOIN_BCH_API}/address/{address}/transactions/full?limit=50&offset=0")
            self.cache.set_address_data(txs_key, txs)

        post_fork_spend_txids: list[str] = []
        co_inputs: set[str] = set()
        sweep_dests: set[str] = set()
        direct_recips: set[str] = set()

        for tx in txs or []:
            blk = tx.get("block") or {}
            height = int(blk.get("height") or 0)
            if height < BCH_FORK_HEIGHT:
                continue
            inputs = tx.get("inputs") or []
            in_addrs = {str(inp.get("address")) for inp in inputs if inp.get("address")}
            if cashaddr in in_addrs or address in in_addrs:
                txid = str(tx.get("txid") or "")
                if txid:
                    post_fork_spend_txids.append(txid)
                co_inputs.update(in_addrs - {cashaddr, address})
                for out in tx.get("outputs") or []:
                    out_addr = out.get("address")
                    val = int(out.get("value") or 0)
                    if out_addr and out_addr not in (cashaddr, address):
                        direct_recips.add(str(out_addr))
                        if val >= 50_000:
                            sweep_dests.add(str(out_addr))

        return {
            "cashaddr": cashaddr,
            "total_txs": int(bal.get("txs") or 0),
            "post_fork_spend_txids": post_fork_spend_txids,
            "co_input_addresses": sorted(co_inputs),
            "sweep_destinations": sorted(sweep_dests),
            "direct_recipients": sorted(direct_recips),
        }

    def _fetch_bsv(self, address: str) -> dict[str, Any]:
        hist_key = f"bsv_hist:{address}"
        hist = self.cache.get_address_data(hist_key)
        if hist is None:
            hist = self._get_json(f"{WOC_BSV_API}/address/{address}/history")
            self.cache.set_address_data(hist_key, hist)

        post_fork_items = [
            item for item in (hist or []) if int(item.get("height") or 0) >= BSV_FORK_HEIGHT
        ]
        post_fork_items.sort(key=lambda x: int(x.get("height") or 0), reverse=True)

        post_fork_txids: list[str] = [str(item.get("tx_hash") or "") for item in post_fork_items]
        post_fork_spend_txids: list[str] = []
        sweep_dests: set[str] = set()

        for item in post_fork_items[:12]:
            txid = str(item.get("tx_hash") or "")
            if not txid:
                continue
            tx_key = f"bsv_tx:{txid}"
            raw_tx = self.cache.get_address_data(tx_key)
            if raw_tx is None:
                raw_tx = self._get_json(f"{WOC_BSV_API}/tx/hash/{txid}")
                self.cache.set_address_data(tx_key, raw_tx)

            # In WhatsOnChain history txs, if `address` is not a recipient in vout, it was an input signer.
            out_addrs_all: list[tuple[str, int]] = []
            addr_received_sats = 0
            for vout in raw_tx.get("vout") or []:
                sats = int(round(float(vout.get("value") or 0.0) * 1e8))
                spk = vout.get("scriptPubKey") or {}
                for oa in spk.get("addresses") or []:
                    out_addrs_all.append((str(oa), sats))
                    if oa == address:
                        addr_received_sats += sats

            # Only treat as outgoing sweep if address wasn't merely receiving small dust in a batch tx
            is_likely_dust_receipt = (
                addr_received_sats > 0 and addr_received_sats < 50_000 and len(out_addrs_all) >= 2
            )
            if not is_likely_dust_receipt:
                if addr_received_sats == 0:
                    post_fork_spend_txids.append(txid)
                for oa, sats in out_addrs_all:
                    if oa != address and sats >= 50_000:
                        sweep_dests.add(oa)

        return {
            "total_history": len(hist or []),
            "post_fork_txids": post_fork_txids[:50],
            "post_fork_spend_txids": post_fork_spend_txids,
            "sweep_destinations": sorted(sweep_dests),
        }

    def _fetch_xec(self, address: str) -> dict[str, Any]:
        """Query eCash (XEC) Chronik protobuf indexer for post-fork (height >= 661,648) key reuse."""
        if not self.xec_api:
            return {}
        decoded = btc_to_hash160(address)
        if decoded is None:
            return {}
        ver, h160 = decoded
        cache_key = f"xec_hist:{address}"
        cached = self.cache.get_address_data(cache_key)
        if isinstance(cached, dict):
            return cached
        script_kind = "p2pkh" if ver == 0x00 else "p2sh"
        url = f"{self.xec_api}/script/{script_kind}/{h160.hex()}/history?page=0&page_size=25"
        self.rate_limiter.acquire(url, sleep_fn=time.sleep)
        resp = self._get_session().get(url, timeout=min(self.timeout, 6))
        if resp.status_code == 404:
            empty_res: dict[str, Any] = {
                "total_txs": 0,
                "post_fork_spend_txids": [],
                "co_input_addresses": [],
                "sweep_destinations": [],
                "direct_recipients": [],
            }
            self.cache.set_address_data(cache_key, empty_res)
            return empty_res
        resp.raise_for_status()
        parsed = decode_chronik_xec_history(resp.content, address, min_height=XEC_FORK_HEIGHT)
        self.cache.set_address_data(cache_key, parsed)
        return parsed

    def _fetch_clam(self, address: str) -> dict[str, Any]:
        """Optional May 2014 CLAM airdrop sweep check (when CLAM API key or Blockbook URL is configured)."""
        clam_addr = btc_to_clam_address(address)
        if not clam_addr or not (self.clam_api_url or self.clam_api_key):
            return {}
        cache_key = f"clam_hist:{clam_addr}"
        cached = self.cache.get_address_data(cache_key)
        if isinstance(cached, dict):
            return cached

        if self.clam_api_url:
            url = f"{self.clam_api_url.rstrip('/')}/address/{clam_addr}"
            data = self._get_json(url)
            txs = data.get("transactions") or data.get("txs") or []
        else:
            url = f"{CHAINZ_CLAM_API}?q=multiaddr&active={clam_addr}&key={self.clam_api_key}"
            data = self._get_json(url)
            txs = data.get("txs") or []

        spend_txids: list[str] = []
        co_inputs: set[str] = set()
        sweep_dests: set[str] = set()
        for tx in txs[:40]:
            txid = str(tx.get("txid") or tx.get("hash") or "")
            vin_addrs = {
                str(a)
                for vin in (tx.get("vin") or tx.get("inputs") or [])
                for a in (vin.get("addresses") or ([vin.get("addr")] if vin.get("addr") else []))
                if a
            }
            if clam_addr in vin_addrs:
                if txid:
                    spend_txids.append(txid)
                co_inputs.update(vin_addrs - {clam_addr})
                for vout in (tx.get("vout") or tx.get("outputs") or []):
                    for oa in (vout.get("addresses") or ([vout.get("addr")] if vout.get("addr") else [])):
                        if oa and str(oa) != clam_addr:
                            sweep_dests.add(str(oa))

        res = {
            "clam_address": clam_addr,
            "total_txs": len(txs),
            "post_fork_spend_txids": spend_txids,
            "co_input_addresses": sorted(co_inputs),
            "sweep_destinations": sorted(sweep_dests),
        }
        self.cache.set_address_data(cache_key, res)
        return res

    def _fetch_btg(self, address: str) -> dict[str, Any]:
        """Optional Bitcoin Gold (BTG) post-fork spend check when a Blockbook-compatible URL is configured."""
        btg_addr = btc_to_btg_address(address)
        if not btg_addr or not self.btg_api_url:
            return {}
        cache_key = f"btg_hist:{btg_addr}"
        cached = self.cache.get_address_data(cache_key)
        if isinstance(cached, dict):
            return cached

        data = self._get_json(f"{self.btg_api_url}/address/{btg_addr}?details=txs&pageSize=25")
        txs = data.get("transactions") or []
        spend_txids: list[str] = []
        co_inputs: set[str] = set()
        sweep_dests: set[str] = set()
        for tx in txs:
            if int(tx.get("blockHeight") or 0) < BTG_FORK_HEIGHT:
                continue
            txid = str(tx.get("txid") or "")
            vin_addrs = {
                str(a)
                for vin in (tx.get("vin") or [])
                for a in (vin.get("addresses") or [])
                if a
            }
            if btg_addr in vin_addrs:
                if txid:
                    spend_txids.append(txid)
                co_inputs.update(vin_addrs - {btg_addr})
                for vout in (tx.get("vout") or []):
                    val = int(vout.get("value") or 0)
                    for oa in (vout.get("addresses") or []):
                        if oa and str(oa) != btg_addr and val >= 50_000:
                            sweep_dests.add(str(oa))

        res = {
            "btg_address": btg_addr,
            "total_txs": int(data.get("txs") or len(txs)),
            "post_fork_spend_txids": spend_txids,
            "co_input_addresses": sorted(co_inputs),
            "sweep_destinations": sorted(sweep_dests),
        }
        self.cache.set_address_data(cache_key, res)
        return res

    def check_auxpow_commitment(self, auxpow_hash: str) -> dict[str, Any]:
        """Optional child-chain AuxPoW header lookup (e.g. Namecoin) when auxpow_api_url is configured."""
        if not auxpow_hash or not self.auxpow_api_url:
            return {}
        cache_key = f"auxpow_child:{auxpow_hash}"
        cached = self.cache.get_address_data(cache_key)
        if isinstance(cached, dict):
            return cached
        try:
            data = self._get_json(f"{self.auxpow_api_url}/block/{auxpow_hash}")
            if isinstance(data, dict):
                self.cache.set_address_data(cache_key, data)
                return data
        except Exception:
            return {}
        return {}

    def check_address(self, address: str, address_type: str) -> dict[str, Any]:
        """Inspect BCH, BSV, eCash/XEC, and optional CLAM/BTG post-fork activity for a legacy 1.../3... address."""
        if address_type not in ("p2pkh_or_p2pk", "p2sh"):
            return {
                "checked": False,
                "reason": f"Cross-chain BTC<->BCH/BSV/XEC/CLAM fork check applies to pre-fork 1.../3... addresses, not {address_type}.",
                "bch": {},
                "bsv": {},
                "xec": {},
                "clam": {},
                "btg": {},
                "derived_addresses": {},
                "errors": [],
            }

        errors: list[str] = []
        optional_notes: list[str] = []
        bch_data: dict[str, Any] = {}
        bsv_data: dict[str, Any] = {}
        xec_data: dict[str, Any] = {}
        clam_data: dict[str, Any] = {}
        btg_data: dict[str, Any] = {}

        derived: dict[str, str] = {}
        decoded = btc_to_hash160(address)
        if decoded is not None:
            derived["hash160"] = decoded[1].hex()
            clam_addr = btc_to_clam_address(address)
            btg_addr = btc_to_btg_address(address)
            if clam_addr:
                derived["clam"] = clam_addr
            if btg_addr:
                derived["btg"] = btg_addr

        try:
            bch_data = self._fetch_bch(address)
        except Exception as exc:
            errors.append(f"BCH check failed: {exc}")

        try:
            bsv_data = self._fetch_bsv(address)
        except Exception as exc:
            errors.append(f"BSV check failed: {exc}")

        # Live eCash (XEC) check via Chronik for valid Base58Check addresses (graceful, never breaks primary errors)
        if decoded is not None and self.xec_api:
            try:
                xec_data = self._fetch_xec(address)
            except Exception as exc:
                optional_notes.append(f"XEC check skipped: {exc}")

        if decoded is not None and (self.clam_api_url or self.clam_api_key):
            try:
                clam_data = self._fetch_clam(address)
            except Exception as exc:
                optional_notes.append(f"CLAM check skipped: {exc}")

        if decoded is not None and self.btg_api_url:
            try:
                btg_data = self._fetch_btg(address)
            except Exception as exc:
                optional_notes.append(f"BTG check skipped: {exc}")

        return {
            "checked": True,
            "bch": bch_data,
            "bsv": bsv_data,
            "xec": xec_data,
            "clam": clam_data,
            "btg": btg_data,
            "derived_addresses": derived,
            "optional_notes": optional_notes,
            "errors": errors,
        }
