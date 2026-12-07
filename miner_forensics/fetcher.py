"""Bitcoin address validation and pluggable blockchain fetcher with rate limiting, era index, and 4-hop BFS."""

from __future__ import annotations

from collections import Counter, deque
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import requests
from requests.adapters import HTTPAdapter

from miner_forensics.backends import (
    _BASE58_ALPHABET,
    _BECH32_CHARSET,
    _BECH32_CONST,
    _BECH32M_CONST,
    BitcoinRpcClient,
    ElectrumClient,
    HostRateLimiter,
    _bech32_hrp_expand,
    _bech32_polymod,
    _convert_bits,
    decode_base58check as _decode_base58check,
    decode_segwit_address as _decode_segwit_address,
    derive_p2pk_address,
    double_sha256 as _double_sha256,
    normalize_rpc_tx,
    parse_retry_after,
)
from miner_forensics.cache import ForensicCache
from miner_forensics.era_index import EraIndex
from miner_forensics.extractor import (
    BIP34_ACTIVATION_HEIGHT,
    build_coinbase_info,
    classify_scriptpubkey_hex,
    detect_guarded_change_output,
    extract_block_template_fingerprint,
    is_dust_or_spam_tx,
)
from miner_forensics.fork_checker import CrossChainForkFetcher
from miner_forensics.models import BlockRecord, TxInput, TxOutput, TxRecord, WalletProfile

BLOCKSTREAM_API = "https://blockstream.info/api"
MEMPOOL_API = "https://mempool.space/api"
BLOCKCHAIN_INFO_API = "https://blockchain.info"
HASKOIN_BTC_API = "https://api.blockchain.info/haskoin-store/btc"


def _is_coinjoin_tx(tx: TxRecord) -> bool:
    in_addrs = {inp.address for inp in tx.inputs if inp.address}
    if len(in_addrs) < 10:
        return False
    val_counts = Counter(out.value for out in tx.outputs if out.value > 0)
    return bool(val_counts and max(val_counts.values()) >= 3)


def validate_target(target: str) -> tuple[str, str]:
    """Validate a target address or block:<height> specifier and return (kind, normalized)."""
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Target cannot be empty")

    if cleaned.lower().startswith("block:"):
        height_str = cleaned.split(":", 1)[1].strip()
        if not height_str.isdigit():
            raise ValueError(f"Invalid block height target {target!r}; expected block:<non-negative int>")
        return "block", str(int(height_str))

    if cleaned.lower().startswith("bc1"):
        witver, prog = _decode_segwit_address(cleaned)
        if witver == 0 and len(prog) == 20:
            return "p2wpkh", cleaned.lower()
        if witver == 0 and len(prog) == 32:
            return "p2wsh", cleaned.lower()
        if witver == 1 and len(prog) == 32:
            return "p2tr", cleaned.lower()
        return f"segwit_v{witver}", cleaned.lower()

    if cleaned[0] in ("1", "3"):
        version_byte, _ = _decode_base58check(cleaned)
        if version_byte == 0x00:
            return "p2pkh_or_p2pk", cleaned
        if version_byte == 0x05:
            return "p2sh", cleaned
        raise ValueError(f"Unsupported Base58 version byte {version_byte} for {cleaned!r}")

    raise ValueError(
        f"Unrecognized Bitcoin target {target!r}. Expected 1..., 3..., bc1q..., bc1p..., or block:<height>."
    )


def _sample_chronological(items: list[Any], limit: int) -> list[Any]:
    """Evenly sample up to `limit` items while preserving first and last."""
    if len(items) <= limit:
        return items
    if limit <= 1:
        return items[:limit]
    indices = sorted({round(i * (len(items) - 1) / (limit - 1)) for i in range(limit)})
    return [items[i] for i in indices]


def _normalize_esplora_tx(raw: dict[str, Any]) -> TxRecord:
    status = raw.get("status") or {}
    vins = raw.get("vin") or []
    vouts = raw.get("vout") or []
    is_cb = bool(vins and vins[0].get("is_coinbase"))

    inputs: list[TxInput] = []
    for vin in vins:
        prev = vin.get("prevout") or {}
        prev_sp_hex = str(prev.get("scriptpubkey") or "")
        prev_sp_type = str(prev.get("scriptpubkey_type") or "").lower()
        if not prev_sp_type or prev_sp_type == "unknown":
            prev_sp_type = classify_scriptpubkey_hex(prev_sp_hex)
        prev_addr = prev.get("scriptpubkey_address")
        if not prev_addr and not bool(vin.get("is_coinbase")):
            prev_addr = derive_p2pk_address(prev_sp_hex)
        inputs.append(
            TxInput(
                txid=str(vin.get("txid") or ""),
                vout=int(vin.get("vout") if vin.get("vout") is not None else 0),
                address=prev_addr,
                value=int(prev.get("value") or 0),
                is_coinbase=bool(vin.get("is_coinbase")),
                sequence=int(vin.get("sequence") or 0),
                scriptsig_hex=str(vin.get("scriptsig") or ""),
                prev_scriptpubkey_type="" if bool(vin.get("is_coinbase")) else prev_sp_type,
            )
        )

    outputs: list[TxOutput] = []
    for idx, vout in enumerate(vouts):
        sp_hex = str(vout.get("scriptpubkey") or "")
        sp_type = str(vout.get("scriptpubkey_type") or "").lower()
        if not sp_type or sp_type == "unknown":
            sp_type = classify_scriptpubkey_hex(sp_hex)
        out_addr = vout.get("scriptpubkey_address") or derive_p2pk_address(sp_hex)
        outputs.append(
            TxOutput(
                n=idx,
                address=out_addr,
                value=int(vout.get("value") or 0),
                scriptpubkey_type=sp_type,
                scriptpubkey_hex=sp_hex,
            )
        )

    return TxRecord(
        txid=str(raw.get("txid") or ""),
        version=int(raw.get("version") or 1),
        locktime=int(raw.get("locktime") or 0),
        size=int(raw.get("size") or 0),
        weight=int(raw.get("weight") or 0),
        fee=int(raw.get("fee") or 0),
        confirmed=bool(status.get("confirmed")),
        block_height=status.get("block_height"),
        block_hash=status.get("block_hash"),
        block_time=status.get("block_time"),
        is_coinbase=is_cb,
        inputs=inputs,
        outputs=outputs,
    )


def _is_blockchain_info_coinbase(raw_tx: dict[str, Any]) -> bool:
    inputs = raw_tx.get("inputs") or []
    if len(inputs) != 1:
        return False
    prev_out = inputs[0].get("prev_out")
    if prev_out is None:
        return True
    return prev_out.get("n") == 4294967295 and prev_out.get("tx_index") == 0


def _normalize_blockchain_info_tx(raw: dict[str, Any]) -> TxRecord:
    raw_inputs = raw.get("inputs") or []
    raw_outputs = raw.get("out") or []
    is_cb = _is_blockchain_info_coinbase(raw)

    inputs: list[TxInput] = []
    for idx, inp in enumerate(raw_inputs):
        prev = inp.get("prev_out") or {}
        prev_sp_type = "" if (is_cb and idx == 0) else classify_scriptpubkey_hex(str(prev.get("script") or ""))
        inputs.append(
            TxInput(
                txid=str(prev.get("tx_index") or ""),
                vout=int(prev.get("n") if prev.get("n") is not None else 0),
                address=prev.get("addr") if not (is_cb and idx == 0) else None,
                value=int(prev.get("value") or 0),
                is_coinbase=(is_cb and idx == 0),
                sequence=int(inp.get("sequence") or 0),
                scriptsig_hex=str(inp.get("script") or ""),
                prev_scriptpubkey_type=prev_sp_type,
            )
        )

    outputs: list[TxOutput] = []
    for idx, out in enumerate(raw_outputs):
        sp_hex = str(out.get("script") or "")
        sp_type = classify_scriptpubkey_hex(sp_hex)
        outputs.append(
            TxOutput(
                n=int(out.get("n") if out.get("n") is not None else idx),
                address=out.get("addr"),
                value=int(out.get("value") or 0),
                scriptpubkey_type=sp_type,
                scriptpubkey_hex=sp_hex,
            )
        )

    block_height = raw.get("block_height")
    return TxRecord(
        txid=str(raw.get("hash") or ""),
        version=int(raw.get("ver") or 1),
        locktime=int(raw.get("lock_time") or 0),
        size=int(raw.get("size") or 0),
        weight=int(raw.get("weight") or 0),
        fee=int(raw.get("fee") or 0),
        confirmed=block_height is not None,
        block_height=block_height,
        block_hash=None,
        block_time=raw.get("time"),
        is_coinbase=is_cb,
        inputs=inputs,
        outputs=outputs,
    )


def _normalize_haskoin_btc_tx(raw: dict[str, Any]) -> TxRecord:
    raw_inputs = raw.get("inputs") or []
    raw_outputs = raw.get("outputs") or []
    is_cb = bool(raw_inputs and raw_inputs[0].get("coinbase"))

    inputs: list[TxInput] = []
    for idx, inp in enumerate(raw_inputs):
        inp_cb = bool(inp.get("coinbase") or (is_cb and idx == 0))
        pk_hex = str(inp.get("pkscript") or "")
        prev_sp_type = "" if inp_cb else classify_scriptpubkey_hex(pk_hex)
        prev_addr = None if inp_cb else (inp.get("address") or derive_p2pk_address(pk_hex))
        inputs.append(
            TxInput(
                txid="" if inp_cb else str(inp.get("txid") or ""),
                vout=0 if inp_cb else int(inp.get("output") if inp.get("output") is not None else 0),
                address=prev_addr,
                value=int(inp.get("value") or 0),
                is_coinbase=inp_cb,
                sequence=int(inp.get("sequence") or 0),
                scriptsig_hex=str(inp.get("sigscript") or ""),
                prev_scriptpubkey_type=prev_sp_type,
            )
        )

    outputs: list[TxOutput] = []
    for idx, out in enumerate(raw_outputs):
        sp_hex = str(out.get("pkscript") or "")
        sp_type = classify_scriptpubkey_hex(sp_hex)
        out_addr = out.get("address") or derive_p2pk_address(sp_hex)
        outputs.append(
            TxOutput(
                n=idx,
                address=out_addr,
                value=int(out.get("value") or 0),
                scriptpubkey_type=sp_type,
                scriptpubkey_hex=sp_hex,
            )
        )

    blk = raw.get("block") or {}
    block_height = blk.get("height")
    return TxRecord(
        txid=str(raw.get("txid") or ""),
        version=int(raw.get("version") or 1),
        locktime=int(raw.get("locktime") or 0),
        size=int(raw.get("size") or 0),
        weight=int(raw.get("weight") or 0),
        fee=int(raw.get("fee") or 0),
        confirmed=block_height is not None,
        block_height=int(block_height) if block_height is not None else None,
        block_hash=None,
        block_time=int(raw["time"]) if raw.get("time") is not None else None,
        is_coinbase=is_cb,
        inputs=inputs,
        outputs=outputs,
    )


class BitcoinFetcher:
    """Pluggable Bitcoin blockchain fetcher backed by rate limiter, era index, and SQLite cache."""

    def __init__(
        self,
        cache: ForensicCache,
        max_blocks: int = 25,
        max_txs: int = 100,
        timeout: int = 15,
        max_workers: int = 4,
        esplora_url: str | None = None,
        electrum_url: str | None = None,
        rpc_url: str | None = None,
        era_index: EraIndex | None = None,
        rate_limiter: HostRateLimiter | None = None,
    ) -> None:
        self.cache = cache
        self.max_blocks = max_blocks
        self.max_txs = max_txs
        self.timeout = timeout
        self.max_workers = max_workers
        self.esplora_url = esplora_url.rstrip("/") if esplora_url else None
        self.electrum_client = ElectrumClient(electrum_url, timeout=timeout) if electrum_url else None
        self.rpc_client = BitcoinRpcClient(rpc_url, timeout=timeout) if rpc_url else None
        self.era_index = era_index
        self.rate_limiter = rate_limiter or HostRateLimiter()
        self._thread_local = threading.local()
        self._sessions: list[requests.Session] = []
        self._sessions_lock = threading.Lock()
        self._fork_fetcher = CrossChainForkFetcher(
            cache=cache,
            timeout=min(timeout, 12),
            rate_limiter=self.rate_limiter,
        )

    def _get_session(self) -> requests.Session:
        session = getattr(self._thread_local, "session", None)
        if session is None:
            session = requests.Session()
            adapter = HTTPAdapter(pool_connections=8, pool_maxsize=8)
            session.mount("https://", adapter)
            session.mount("http://", adapter)
            session.headers.update({"User-Agent": "MinerDNA/0.2"})
            self._thread_local.session = session
            with self._sessions_lock:
                self._sessions.append(session)
        return session

    def close(self) -> None:
        self._fork_fetcher.close()
        if self.electrum_client is not None:
            self.electrum_client.close()
        if self.rpc_client is not None:
            self.rpc_client.close()
        with self._sessions_lock:
            for session in self._sessions:
                session.close()
            self._sessions.clear()

    def _get(self, url: str, expect_json: bool = True, fail_fast_on_429: bool = False) -> Any:
        if fail_fast_on_429 and self.rate_limiter.cooldown_remaining(url) > 2.5:
            raise RuntimeError(f"Rate-limit cooldown active for {url}")
        last_err: Exception | None = None
        session = self._get_session()
        for attempt in range(3):
            self.rate_limiter.acquire(url, sleep_fn=time.sleep)
            try:
                resp = session.get(url, timeout=self.timeout)
                if resp.status_code == 429:
                    headers = getattr(resp, "headers", None)
                    retry_after = parse_retry_after(headers.get("Retry-After")) if headers else None
                    self.rate_limiter.record_rate_limit(url, retry_after)
                    last_err = requests.HTTPError(f"HTTP 429 for {url}", response=resp)
                    if fail_fast_on_429 or (retry_after is not None and retry_after > 5.0):
                        break
                    time.sleep(0.5 * (2**attempt))
                    continue
                if resp.status_code in (500, 502, 503, 504):
                    time.sleep(0.5 * (2**attempt))
                    last_err = requests.HTTPError(f"HTTP {resp.status_code} for {url}", response=resp)
                    continue
                if 400 <= resp.status_code < 500 and resp.status_code != 429:
                    resp.raise_for_status()
                resp.raise_for_status()
                return resp.json() if expect_json else resp.text.strip()
            except requests.HTTPError as exc:
                last_err = exc
                status = getattr(exc.response, "status_code", None)
                if status is not None and 400 <= status < 500 and status != 429:
                    break
                if attempt < 2:
                    time.sleep(0.4 * (2**attempt))
            except (requests.RequestException, ValueError) as exc:
                last_err = exc
                if attempt < 2:
                    time.sleep(0.4 * (2**attempt))
        raise RuntimeError(f"Failed to fetch {url}: {last_err}")

    def _get_esplora(self, path: str, expect_json: bool = True) -> Any:
        if self.esplora_url:
            return self._get(f"{self.esplora_url}{path}", expect_json=expect_json)
        try:
            return self._get(f"{BLOCKSTREAM_API}{path}", expect_json=expect_json)
        except Exception as primary_err:
            try:
                return self._get(f"{MEMPOOL_API}{path}", expect_json=expect_json)
            except Exception as fallback_err:
                raise RuntimeError(
                    f"Both Blockstream and Mempool failed for {path}: {primary_err}; {fallback_err}"
                ) from fallback_err

    def fetch_block_hash(self, height: int) -> str:
        cached = self.cache.get_block_hash(height)
        if cached:
            return cached
        if self.era_index is not None and height < BIP34_ACTIVATION_HEIGHT:
            indexed = self.era_index.get_block(height)
            if indexed is not None:
                self.cache.set_block_hash(height, indexed.block_hash)
                return indexed.block_hash
        if self.rpc_client is not None:
            block_hash = self.rpc_client.get_block_hash(height)
        else:
            block_hash = self._get_esplora(f"/block-height/{height}", expect_json=False)
        self.cache.set_block_hash(height, block_hash)
        return block_hash

    def fetch_block_header(self, block_hash: str) -> dict[str, Any]:
        cached = self.cache.get_block(block_hash)
        if cached:
            return cached
        if self.rpc_client is not None:
            data = self.rpc_client.get_block_header(block_hash)
        else:
            data = self._get_esplora(f"/block/{block_hash}", expect_json=True)
        self.cache.set_block(block_hash, data)
        if "height" in data:
            self.cache.set_block_hash(int(data["height"]), block_hash)
        return data

    def fetch_coinbase_tx(self, block_hash: str, header: dict[str, Any] | None = None) -> dict[str, Any]:
        cached = self.cache.get_coinbase_tx(block_hash)
        if cached:
            return cached
        if self.rpc_client is not None:
            hdr, cb_tx = self.rpc_client.get_block_with_coinbase(block_hash)
            self.cache.set_block(block_hash, hdr)
            if "height" in hdr:
                self.cache.set_block_hash(int(hdr["height"]), block_hash)
            self.cache.set_coinbase_tx(block_hash, cb_tx)
            return cb_tx
        if header is not None and int(header.get("tx_count") or 0) == 1 and header.get("merkle_root"):
            txid = str(header["merkle_root"])
        else:
            txid = self._get_esplora(f"/block/{block_hash}/txid/0", expect_json=False)
        tx = self._get_esplora(f"/tx/{txid}", expect_json=True)
        self.cache.set_coinbase_tx(block_hash, tx)
        return tx

    def fetch_blocks_batch(self, top_height: int) -> list[dict[str, Any]]:
        """Fetch up to 10 headers [top_height .. max(0, top_height-9)] in one API call."""
        headers_list = self._get_esplora(f"/blocks/{top_height}", expect_json=True)
        for hdr in headers_list:
            bhash = str(hdr["id"])
            self.cache.set_block(bhash, hdr)
            if "height" in hdr:
                self.cache.set_block_hash(int(hdr["height"]), bhash)
        return headers_list

    def fetch_block_txs_sample(self, block_hash: str) -> list[dict[str, Any]]:
        """Fetch page 0 (up to 25 txs) of a block via Esplora for intra-block ordering/fee-policy forensics."""
        cache_key = f"block_txs0:{block_hash}"
        cached = self.cache.get_address_data(cache_key)
        if isinstance(cached, list):
            return cached
        data = self._get_esplora(f"/block/{block_hash}/txs", expect_json=True)
        if not isinstance(data, list):
            return []
        self.cache.set_address_data(cache_key, data)
        return data

    def build_block_record(
        self,
        block_hash: str | None = None,
        height: int | None = None,
        fetch_prev_timestamp: bool = True,
        persist_era_index: bool = True,
        fetch_block_template: bool = False,
        fetch_next_timestamp: bool = False,
    ) -> BlockRecord:
        if block_hash is None and height is None:
            raise ValueError("Either block_hash or height must be provided")

        if self.era_index is not None and height is not None and height < BIP34_ACTIVATION_HEIGHT:
            indexed = self.era_index.get_block(height)
            if indexed is not None:
                if fetch_prev_timestamp and indexed.prev_block_timestamp is None and height > 0:
                    prev_rec = self.era_index.get_block(height - 1)
                    if prev_rec is not None:
                        indexed.prev_block_timestamp = prev_rec.timestamp
                if fetch_next_timestamp and indexed.next_block_timestamp is None and (height + 1) < BIP34_ACTIVATION_HEIGHT:
                    next_rec = self.era_index.get_block(height + 1)
                    if next_rec is not None:
                        indexed.next_block_timestamp = next_rec.timestamp
                return indexed

        if block_hash is None:
            assert height is not None
            block_hash = self.fetch_block_hash(height)

        if self.rpc_client is not None:
            header = self.cache.get_block(block_hash)
            coinbase_tx = self.cache.get_coinbase_tx(block_hash)
            if header is None or coinbase_tx is None:
                header, coinbase_tx = self.rpc_client.get_block_with_coinbase(block_hash)
                self.cache.set_block(block_hash, header)
                self.cache.set_coinbase_tx(block_hash, coinbase_tx)
                if "height" in header:
                    self.cache.set_block_hash(int(header["height"]), block_hash)
        else:
            header = self.fetch_block_header(block_hash)
            coinbase_tx = self.fetch_coinbase_tx(block_hash, header=header)

        blk_height = int(header["height"])
        coinbase_info = build_coinbase_info(coinbase_tx, blk_height)

        prev_hash = header.get("previousblockhash")
        prev_ts: int | None = None
        if fetch_prev_timestamp and prev_hash and blk_height > 0:
            if self.era_index is not None and (blk_height - 1) < BIP34_ACTIVATION_HEIGHT:
                prev_rec = self.era_index.get_block(blk_height - 1)
                if prev_rec is not None:
                    prev_ts = prev_rec.timestamp
            if prev_ts is None:
                try:
                    prev_header = self.fetch_block_header(prev_hash)
                    prev_ts = int(prev_header["timestamp"])
                except Exception:
                    prev_ts = None

        next_ts: int | None = None
        if fetch_next_timestamp:
            if self.era_index is not None and (blk_height + 1) < BIP34_ACTIVATION_HEIGHT:
                next_rec = self.era_index.get_block(blk_height + 1)
                if next_rec is not None:
                    next_ts = next_rec.timestamp
            if next_ts is None:
                try:
                    next_hash = self.fetch_block_hash(blk_height + 1)
                    next_header = self.fetch_block_header(next_hash)
                    next_ts = int(next_header["timestamp"])
                except Exception:
                    next_ts = None

        payout_addresses: list[str] = []
        for out in coinbase_tx.get("vout") or []:
            addr = out.get("scriptpubkey_address") or derive_p2pk_address(str(out.get("scriptpubkey") or ""))
            if addr and addr not in payout_addresses:
                payout_addresses.append(addr)

        tx_count = int(header.get("tx_count") or 0)
        blk_size = int(header.get("size") or 0)
        blk_weight = int(header.get("weight") or 0)

        block_template: dict[str, Any] = {}
        if fetch_block_template and tx_count >= 2 and self.rpc_client is None and self.electrum_client is None:
            try:
                sample_txs = self.fetch_block_txs_sample(str(header["id"]))
                if sample_txs:
                    block_template = extract_block_template_fingerprint(
                        sample_txs,
                        height=blk_height,
                        block_size=blk_size,
                        block_weight=blk_weight,
                        tx_count=tx_count,
                        coinbase_payout_sats=coinbase_info.coinbase_payout_sats,
                    )
            except Exception:
                block_template = {}

        rec = BlockRecord(
            block_hash=str(header["id"]),
            height=blk_height,
            version=int(header["version"]),
            timestamp=int(header["timestamp"]),
            mediantime=int(header["mediantime"]),
            prev_block_timestamp=prev_ts,
            nonce=int(header["nonce"]),
            bits=int(header["bits"]),
            difficulty=float(header.get("difficulty") or 0.0),
            tx_count=tx_count,
            size=blk_size,
            weight=blk_weight,
            merkle_root=str(header.get("merkle_root") or ""),
            previousblockhash=prev_hash,
            coinbase=coinbase_info,
            payout_addresses=payout_addresses,
            block_template=block_template,
            next_block_timestamp=next_ts,
        )
        if persist_era_index and self.era_index is not None and rec.height < BIP34_ACTIVATION_HEIGHT:
            self.era_index.put_block(rec)
        return rec

    def _fetch_blockchain_info_page(self, address: str, limit: int, offset: int) -> dict[str, Any]:
        cache_key = f"bc_rawaddr:{address}:{limit}:{offset}"
        cached = self.cache.get_address_data(cache_key)
        if cached is not None:
            return cached
        data = self._get(
            f"{BLOCKCHAIN_INFO_API}/rawaddr/{address}?limit={limit}&offset={offset}",
            expect_json=True,
            fail_fast_on_429=True,
        )
        self.cache.set_address_data(cache_key, data)
        return data

    def _fetch_legacy_address_txs(self, address: str) -> tuple[int, list[TxRecord], list[str]]:
        """Fetch legacy 1... txs via blockchain.info (supports P2PK coinbases) with oldest+newest coverage."""
        notes: list[str] = []
        page_limit = min(50, max(1, self.max_txs))
        first_page = self._fetch_blockchain_info_page(address, page_limit, 0)
        total_tx = int(first_page.get("n_tx") or 0)

        raw_txs_by_hash: dict[str, dict[str, Any]] = {}
        first_txs = first_page.get("txs") or []
        for tx in first_txs:
            raw_txs_by_hash[tx["hash"]] = tx

        found_cb_page0 = any(_is_blockchain_info_coinbase(tx) for tx in first_txs)

        # Fetch oldest transactions too for non-huge wallets (or when page 0 lacks coinbases)
        # so Satoshi/early P2PK coinbase rewards buried under dust donations are never missed.
        if (
            total_tx > page_limit
            and len(raw_txs_by_hash) < self.max_txs
            and (total_tx <= 5000 or not found_cb_page0)
        ):
            oldest_offset = max(page_limit, total_tx - page_limit)
            oldest_page = self._fetch_blockchain_info_page(address, page_limit, oldest_offset)
            for tx in oldest_page.get("txs") or []:
                raw_txs_by_hash.setdefault(tx["hash"], tx)

            # Optional intermediate pages if max_txs > 100 (preserve already-fetched pages on rate limits)
            next_offset = page_limit
            while len(raw_txs_by_hash) < self.max_txs and next_offset < oldest_offset:
                try:
                    mid_page = self._fetch_blockchain_info_page(address, page_limit, next_offset)
                except Exception as mid_err:
                    notes.append(f"Intermediate blockchain.info pagination stopped early ({mid_err}).")
                    break
                page_txs = mid_page.get("txs") or []
                if not page_txs:
                    break
                for tx in page_txs:
                    raw_txs_by_hash.setdefault(tx["hash"], tx)
                next_offset += page_limit

        if total_tx > len(raw_txs_by_hash):
            notes.append(
                f"Address has {total_tx} total txs; analyzed {len(raw_txs_by_hash)} "
                "(including newest and oldest pages to preserve early coinbases)."
            )

        txs = [_normalize_blockchain_info_tx(raw) for raw in raw_txs_by_hash.values()]
        return total_tx, txs, notes

    def _fetch_haskoin_btc_page(self, address: str, limit: int, offset: int) -> list[dict[str, Any]]:
        cache_key = f"haskoin_btc_page:{address}:{limit}:{offset}"
        cached = self.cache.get_address_data(cache_key)
        if isinstance(cached, list):
            return cached
        data = self._get(
            f"{HASKOIN_BTC_API}/address/{address}/transactions/full?limit={limit}&offset={offset}",
            expect_json=True,
            fail_fast_on_429=True,
        )
        if not isinstance(data, list):
            raise RuntimeError(f"Unexpected Haskoin BTC response for {address}")
        self.cache.set_address_data(cache_key, data)
        return data

    def _fetch_haskoin_btc_address_txs(self, address: str) -> tuple[int, list[TxRecord], list[str]]:
        """Fetch legacy 1... txs via Haskoin BTC (P2PK-aware) with oldest+newest coverage."""
        notes: list[str] = []
        bal_key = f"haskoin_btc_bal:{address}"
        bal = self.cache.get_address_data(bal_key)
        if not isinstance(bal, dict):
            bal = self._get(
                f"{HASKOIN_BTC_API}/address/{address}/balance",
                expect_json=True,
                fail_fast_on_429=True,
            )
            self.cache.set_address_data(bal_key, bal)
        total_tx = int(bal.get("txs") or 0)

        page_limit = min(50, max(1, self.max_txs))
        first_txs = self._fetch_haskoin_btc_page(address, page_limit, 0)
        raw_by_hash: dict[str, dict[str, Any]] = {}
        for tx in first_txs:
            if tx.get("txid"):
                raw_by_hash[str(tx["txid"])] = tx

        found_cb_page0 = any((tx.get("inputs") or [{}])[0].get("coinbase") for tx in first_txs)

        if (
            total_tx > page_limit
            and len(raw_by_hash) < self.max_txs
            and (total_tx <= 5000 or not found_cb_page0)
        ):
            oldest_offset = max(page_limit, total_tx - page_limit)
            oldest_txs = self._fetch_haskoin_btc_page(address, page_limit, oldest_offset)
            for tx in oldest_txs:
                if tx.get("txid"):
                    raw_by_hash.setdefault(str(tx["txid"]), tx)

            next_offset = page_limit
            while len(raw_by_hash) < self.max_txs and next_offset < oldest_offset:
                try:
                    mid_txs = self._fetch_haskoin_btc_page(address, page_limit, next_offset)
                except Exception as mid_err:
                    notes.append(f"Intermediate Haskoin BTC pagination stopped early ({mid_err}).")
                    break
                if not mid_txs:
                    break
                for tx in mid_txs:
                    if tx.get("txid"):
                        raw_by_hash.setdefault(str(tx["txid"]), tx)
                next_offset += page_limit

        if total_tx > len(raw_by_hash):
            notes.append(
                f"Address has {total_tx} total txs via Haskoin BTC; analyzed {len(raw_by_hash)} "
                "(including newest and oldest pages to preserve early coinbases)."
            )

        txs = [_normalize_haskoin_btc_tx(raw) for raw in raw_by_hash.values()]
        return total_tx, txs, notes

    def _fetch_esplora_address_txs(self, address: str) -> tuple[int, list[TxRecord], list[str]]:
        notes: list[str] = []
        summary_key = f"esplora_addr:{address}"
        summary = self.cache.get_address_data(summary_key)
        if summary is None:
            summary = self._get_esplora(f"/address/{address}", expect_json=True)
            self.cache.set_address_data(summary_key, summary)

        chain_stats = summary.get("chain_stats") or {}
        mempool_stats = summary.get("mempool_stats") or {}
        total_tx = int(chain_stats.get("tx_count") or 0) + int(mempool_stats.get("tx_count") or 0)

        txs_key = f"esplora_txs:{address}:{self.max_txs}"
        cached_txs = self.cache.get_address_data(txs_key)
        if cached_txs is not None:
            return total_tx, [_normalize_esplora_tx(t) for t in cached_txs], notes

        collected: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        batch = self._get_esplora(f"/address/{address}/txs", expect_json=True)
        while batch and len(collected) < self.max_txs:
            added = 0
            for raw_tx in batch:
                txid = raw_tx.get("txid")
                if txid and txid not in seen_ids:
                    seen_ids.add(txid)
                    collected.append(raw_tx)
                    added += 1
                    if len(collected) >= self.max_txs:
                        break
            if added == 0 or len(batch) < 25 or len(collected) >= self.max_txs:
                break
            last_txid = batch[-1].get("txid")
            if not last_txid:
                break
            batch = self._get_esplora(f"/address/{address}/txs/chain/{last_txid}", expect_json=True)

        self.cache.set_address_data(txs_key, collected)
        if total_tx > len(collected):
            notes.append(f"Address has {total_tx} total txs; fetched newest {len(collected)} txs.")
        return total_tx, [_normalize_esplora_tx(t) for t in collected], notes

    def _fetch_electrum_tx_cached(self, txid: str) -> dict[str, Any] | None:
        if self.electrum_client is None:
            return None
        cache_key = f"electrum_tx:{txid}"
        cached = self.cache.get_address_data(cache_key)
        if isinstance(cached, dict):
            return cached
        raw = self.electrum_client.get_transaction(txid, verbose=True)
        if isinstance(raw, dict):
            self.cache.set_address_data(cache_key, raw)
            return raw
        return None

    def _fetch_electrum_address_txs(self, address: str) -> tuple[int, list[TxRecord], list[str]]:
        """Fetch oldest+newest history via Electrum/Fulcrum in one RPC history lookup."""
        assert self.electrum_client is not None
        notes: list[str] = []
        history = self.electrum_client.get_address_history(address)
        total_tx = len(history)

        confirmed = [
            (int(item.get("height") or 0), idx, item)
            for idx, item in enumerate(history)
            if int(item.get("height") or 0) > 0 and item.get("tx_hash")
        ]
        confirmed.sort(key=lambda t: (t[0], t[1]))
        unconfirmed = [
            (0, idx, item)
            for idx, item in enumerate(history)
            if int(item.get("height") or 0) <= 0 and item.get("tx_hash")
        ]
        ordered = [(h, it) for h, _, it in (confirmed + unconfirmed)]

        if total_tx > self.max_txs:
            half = max(1, self.max_txs // 2)
            oldest_part = ordered[:half]
            newest_part = ordered[-(self.max_txs - half) :]
            selected: list[tuple[int, dict[str, Any]]] = []
            seen_h: set[str] = set()
            for h, it in oldest_part + newest_part:
                txid = str(it["tx_hash"])
                if txid not in seen_h:
                    seen_h.add(txid)
                    selected.append((h, it))
            notes.append(
                f"Address has {total_tx} total txs via Electrum; analyzed {len(selected)} "
                "(preserved oldest and newest history)."
            )
        else:
            selected = ordered

        def _prevout_lookup(prev_txid: str, prev_vout: int) -> dict[str, Any] | None:
            try:
                prev_raw = self._fetch_electrum_tx_cached(prev_txid)
                if not prev_raw:
                    return None
                vouts = prev_raw.get("vout") or []
                if 0 <= prev_vout < len(vouts):
                    return vouts[prev_vout]
            except Exception:
                return None
            return None

        records: list[TxRecord] = []
        for h, it in selected:
            txid = str(it["tx_hash"])
            raw_tx = self._fetch_electrum_tx_cached(txid)
            if raw_tx is None:
                continue
            blk_h = h if h > 0 else None
            records.append(
                normalize_rpc_tx(
                    raw_tx,
                    block_height=blk_h,
                    prevout_lookup=_prevout_lookup,
                )
            )
        return total_tx, records, notes

    def _fetch_address_tx_count(self, address: str) -> int | None:
        """Fetch lightweight address tx_count with SQLite caching for hub/freshness checks."""
        if self.electrum_client is not None:
            try:
                return len(self.electrum_client.get_address_history(address))
            except Exception:
                return None
        summary_key = f"esplora_addr:{address}"
        summary = self.cache.get_address_data(summary_key)
        if summary is None:
            try:
                summary = self._get_esplora(f"/address/{address}", expect_json=True)
                self.cache.set_address_data(summary_key, summary)
            except Exception:
                return None
        chain_stats = summary.get("chain_stats") or {}
        mempool_stats = summary.get("mempool_stats") or {}
        return int(chain_stats.get("tx_count") or 0) + int(mempool_stats.get("tx_count") or 0)

    def _fetch_address_txs_for_hop(self, address: str) -> tuple[int | None, list[TxRecord]]:
        if self.electrum_client is not None:
            tot, txs, _ = self._fetch_electrum_address_txs(address)
            return tot, txs
        if self.esplora_url is not None or not address.startswith("1"):
            tot, txs, _ = self._fetch_esplora_address_txs(address)
            return tot, txs
        try:
            tot, txs, _ = self._fetch_legacy_address_txs(address)
            return tot, txs
        except Exception:
            tot, txs, _ = self._fetch_esplora_address_txs(address)
            return tot, txs

    def _assess_hop_address(
        self,
        address: str,
        max_hub_txs: int = 10,
        hard_hub_txs: int = 200,
    ) -> tuple[list[TxRecord], dict[str, Any]]:
        """Assess whether an intermediate hop address is a real hub or merely dusted."""
        raw_tx_count: int | None = None
        if self.electrum_client is None:
            raw_tx_count = self._fetch_address_tx_count(address)
            if raw_tx_count is not None and raw_tx_count > hard_hub_txs:
                return [], {
                    "raw_tx_count": raw_tx_count,
                    "non_dust_txs": None,
                    "hub_blocked": True,
                    "dust_rescued": False,
                }

        addr_txs: list[TxRecord] = []
        fetched_total: int | None = None
        try:
            fetched_total, addr_txs = self._fetch_address_txs_for_hop(address)
        except Exception:
            addr_txs = []

        if raw_tx_count is None:
            raw_tx_count = fetched_total if fetched_total is not None else len(addr_txs)

        non_dust_txs = sum(1 for tx in addr_txs if not is_dust_or_spam_tx(tx, address))
        if raw_tx_count <= max_hub_txs:
            hub_blocked = False
            dust_rescued = False
        elif raw_tx_count <= hard_hub_txs and non_dust_txs <= max_hub_txs and len(addr_txs) >= min(raw_tx_count, max_hub_txs):
            hub_blocked = False
            dust_rescued = True
        else:
            hub_blocked = True
            dust_rescued = False

        return addr_txs, {
            "raw_tx_count": raw_tx_count,
            "non_dust_txs": non_dust_txs,
            "hub_blocked": hub_blocked,
            "dust_rescued": dust_rescued,
        }

    def fetch_hop1_profiles(
        self,
        wallet_addr: str,
        txs: list[TxRecord],
        max_candidates: int = 5,
        max_hub_txs: int = 10,
        hard_hub_txs: int = 200,
    ) -> dict[str, dict[str, Any]]:
        """Trace up to `max_candidates` non-hub Hop-1 change/sweep addresses for 2-hop analysis."""
        profiles, _ = self._compute_hop1_profiles(
            wallet_addr,
            txs,
            max_candidates=max_candidates,
            max_hub_txs=max_hub_txs,
            hard_hub_txs=hard_hub_txs,
        )
        return profiles

    def _compute_hop1_profiles(
        self,
        wallet_addr: str,
        txs: list[TxRecord],
        max_candidates: int = 5,
        max_hub_txs: int = 10,
        hard_hub_txs: int = 200,
    ) -> tuple[dict[str, dict[str, Any]], dict[str, tuple[list[TxRecord], dict[str, Any]]]]:
        """Build Hop-1 profiles alongside an internal memo of already-assessed addresses."""
        best_by_addr: dict[str, tuple[int, int, str, str]] = {}
        assess_memo: dict[str, tuple[list[TxRecord], dict[str, Any]]] = {}
        for tx in txs:
            if tx.is_coinbase or not any(inp.address == wallet_addr for inp in tx.inputs):
                continue
            if _is_coinjoin_tx(tx):
                continue

            chg = detect_guarded_change_output(tx)
            if chg["is_single_output_sweep"]:
                cand_addr = chg.get("sweep_address")
                cand_val = int(chg.get("sweep_value") or 0)
                h1_kind = "single_sweep"
            elif chg["change_index"] is not None:
                cand_addr = chg.get("change_address")
                cand_val = int(chg.get("change_value") or 0)
                h1_kind = "guarded_change"
            else:
                continue

            if not cand_addr or cand_addr == wallet_addr or cand_val < 50_000:
                continue
            score_key = (cand_val, tx.block_height or 0)
            prev = best_by_addr.get(cand_addr)
            if prev is None or score_key > (prev[0], prev[1]):
                best_by_addr[cand_addr] = (cand_val, tx.block_height or 0, h1_kind, tx.txid)

        ranked = sorted(best_by_addr.items(), key=lambda kv: (kv[1][0], kv[1][1]), reverse=True)[:max_candidates]
        profiles: dict[str, dict[str, Any]] = {}
        all_hop2_dests: list[str] = []

        for h1_addr, (_, _, h1_kind, src_txid) in ranked:
            h1_txs, assess = self._assess_hop_address(
                h1_addr,
                max_hub_txs=max_hub_txs,
                hard_hub_txs=hard_hub_txs,
            )
            assess_memo[h1_addr] = (h1_txs, assess)
            if assess["hub_blocked"]:
                profiles[h1_addr] = {
                    "source_txid": src_txid,
                    "hop1_kind": h1_kind,
                    "tx_count": assess["raw_tx_count"],
                    "non_dust_tx_count": assess["non_dust_txs"],
                    "dust_rescued": False,
                    "hub_blocked": True,
                    "outgoing_txs": [],
                    "dest_tx_counts": {},
                }
                continue

            out_records: list[dict[str, Any]] = []
            h1_dests: set[str] = set()
            for htx in h1_txs:
                if htx.is_coinbase or not any(inp.address == h1_addr for inp in htx.inputs):
                    continue
                if _is_coinjoin_tx(htx):
                    continue

                hin = {inp.address for inp in htx.inputs if inp.address}
                co_inputs = sorted(hin - {h1_addr})
                dests = sorted(
                    {
                        out.address
                        for out in htx.outputs
                        if out.address
                        and out.address != h1_addr
                        and out.value >= 50_000
                        and out.scriptpubkey_type != "op_return"
                    }
                )
                h2_chg = detect_guarded_change_output(htx)
                spendable_cnt = sum(1 for o in htx.outputs if o.scriptpubkey_type != "op_return")
                is_peel = len(htx.inputs) <= 2 and spendable_cnt == 2
                rbf = any(inp.sequence < 0xFFFFFFFE for inp in htx.inputs)

                out_records.append(
                    {
                        "txid": htx.txid,
                        "version": htx.version,
                        "rbf": rbf,
                        "locktime_nonzero": htx.locktime > 0,
                        "block_height": htx.block_height,
                        "co_inputs": co_inputs,
                        "destinations": dests,
                        "change_index": h2_chg["change_index"],
                        "change_pos_01": h2_chg["change_pos_01"],
                        "is_peel_step": is_peel,
                    }
                )
                for d in dests:
                    if d != wallet_addr and d not in h1_dests:
                        h1_dests.add(d)
                        if d not in all_hop2_dests:
                            all_hop2_dests.append(d)

            profiles[h1_addr] = {
                "source_txid": src_txid,
                "hop1_kind": h1_kind,
                "tx_count": assess["raw_tx_count"],
                "non_dust_tx_count": assess["non_dust_txs"],
                "dust_rescued": assess["dust_rescued"],
                "hub_blocked": False,
                "outgoing_txs": out_records,
                "dest_tx_counts": {},
                "_local_dests": sorted(h1_dests),
            }

        dest_count_cache: dict[str, int] = {}
        for dest in all_hop2_dests[:5]:
            cnt = self._fetch_address_tx_count(dest)
            if cnt is not None:
                dest_count_cache[dest] = cnt

        for info in profiles.values():
            local_dests = info.pop("_local_dests", [])
            if not info.get("hub_blocked"):
                info["dest_tx_counts"] = {
                    d: dest_count_cache[d] for d in local_dests if d in dest_count_cache
                }

        return profiles, assess_memo

    def fetch_bidirectional_hop_graph(
        self,
        wallet_addr: str,
        txs: list[TxRecord],
        trace_hops: int = 2,
        hop1_profiles: dict[str, dict[str, Any]] | None = None,
        max_per_level: int = 5,
        max_hub_txs: int = 10,
        hard_hub_txs: int = 200,
        initial_memo: dict[str, tuple[list[TxRecord], dict[str, Any]]] | None = None,
    ) -> dict[str, Any]:
        """Expand a bounded K-hop bidirectional BFS graph (forward spends + backward funders)."""
        side_depth = 1 if trace_hops <= 2 else 2
        assess_memo: dict[str, tuple[list[TxRecord], dict[str, Any]]] = dict(initial_memo or {})

        if hop1_profiles:
            for h1_addr, info in hop1_profiles.items():
                if h1_addr not in assess_memo and info.get("hub_blocked"):
                    assess_memo[h1_addr] = (
                        [],
                        {
                            "raw_tx_count": info.get("tx_count"),
                            "non_dust_txs": info.get("non_dust_tx_count"),
                            "hub_blocked": True,
                            "dust_rescued": bool(info.get("dust_rescued")),
                        },
                    )

        def _assess_cached(addr: str) -> tuple[list[TxRecord], dict[str, Any]]:
            if addr not in assess_memo:
                assess_memo[addr] = self._assess_hop_address(
                    addr,
                    max_hub_txs=max_hub_txs,
                    hard_hub_txs=hard_hub_txs,
                )
            return assess_memo[addr]

        forward_nodes: dict[str, dict[str, Any]] = {}
        seen_fwd = {wallet_addr}
        fwd_queue: deque[tuple[str, int, list[TxRecord]]] = deque([(wallet_addr, 0, txs)])

        while fwd_queue:
            cur_addr, depth, cur_txs = fwd_queue.popleft()
            if depth >= side_depth:
                continue

            cand_map: dict[str, tuple[int, int, int, str, str]] = {}
            for tx in cur_txs:
                if tx.is_coinbase or not any(inp.address == cur_addr for inp in tx.inputs):
                    continue
                if _is_coinjoin_tx(tx):
                    continue
                chg = detect_guarded_change_output(tx)
                special_idx: int | None = None
                special_kind = "sweep_dest"
                if chg["is_single_output_sweep"] and chg.get("sweep_address"):
                    special_idx = 0
                    special_kind = "single_sweep"
                elif chg["change_index"] is not None:
                    special_idx = int(chg["change_index"])
                    special_kind = "guarded_change"

                for out in tx.outputs:
                    if not out.address or out.address == cur_addr or out.value < 50_000 or out.scriptpubkey_type == "op_return":
                        continue
                    is_spec = 1 if (special_idx is not None and out.n == special_idx) else 0
                    kind = special_kind if is_spec else "sweep_dest"
                    key = (is_spec, out.value, tx.block_height or 0)
                    prev = cand_map.get(out.address)
                    if prev is None or key > (prev[0], prev[1], prev[2]):
                        cand_map[out.address] = (key[0], key[1], key[2], kind, tx.txid)

            ranked_fwd = sorted(
                cand_map.items(),
                key=lambda kv: (kv[1][0], kv[1][1], kv[1][2]),
                reverse=True,
            )[:max_per_level]

            for nxt_addr, (_, _, _, kind, src_txid) in ranked_fwd:
                if nxt_addr in seen_fwd:
                    continue
                seen_fwd.add(nxt_addr)
                nxt_txs, meta = _assess_cached(nxt_addr)

                co_inputs: set[str] = set()
                dests: set[str] = set()
                if not meta["hub_blocked"]:
                    for ntx in nxt_txs:
                        if ntx.is_coinbase or not any(inp.address == nxt_addr for inp in ntx.inputs) or _is_coinjoin_tx(ntx):
                            continue
                        co_inputs.update(inp.address for inp in ntx.inputs if inp.address and inp.address != nxt_addr)
                        dests.update(
                            out.address
                            for out in ntx.outputs
                            if out.address and out.address != nxt_addr and out.value >= 50_000 and out.scriptpubkey_type != "op_return"
                        )

                forward_nodes[nxt_addr] = {
                    "depth": depth + 1,
                    "parent": cur_addr,
                    "via_txid": src_txid,
                    "kind": kind,
                    "raw_tx_count": meta["raw_tx_count"],
                    "non_dust_txs": meta["non_dust_txs"],
                    "hub_blocked": meta["hub_blocked"],
                    "dust_rescued": meta["dust_rescued"],
                    "co_inputs": sorted(co_inputs),
                    "destinations": sorted(dests),
                }
                if (depth + 1) < side_depth and not meta["hub_blocked"] and nxt_txs:
                    fwd_queue.append((nxt_addr, depth + 1, nxt_txs))

        backward_nodes: dict[str, dict[str, Any]] = {}
        seen_bwd = {wallet_addr}
        bwd_queue: deque[tuple[str, int, list[TxRecord]]] = deque([(wallet_addr, 0, txs)])

        while bwd_queue:
            cur_addr, depth, cur_txs = bwd_queue.popleft()
            if depth >= side_depth:
                continue

            bwd_cands: dict[str, tuple[int, int, str]] = {}
            for tx in cur_txs:
                if tx.is_coinbase or _is_coinjoin_tx(tx):
                    continue
                recv_val = sum(out.value for out in tx.outputs if out.address == cur_addr)
                if recv_val <= 0 or is_dust_or_spam_tx(tx, cur_addr):
                    continue
                if any(inp.address == cur_addr for inp in tx.inputs):
                    # Self-change / self-spend input already shares cur_addr; only record external funders
                    pass
                for inp in tx.inputs:
                    funder = inp.address
                    if not funder or funder == cur_addr:
                        continue
                    key = (recv_val, tx.block_height or 0)
                    prev = bwd_cands.get(funder)
                    if prev is None or key > (prev[0], prev[1]):
                        bwd_cands[funder] = (recv_val, tx.block_height or 0, tx.txid)

            ranked_bwd = sorted(
                bwd_cands.items(),
                key=lambda kv: (kv[1][0], kv[1][1]),
                reverse=True,
            )[:max_per_level]

            for prev_addr, (_, _, src_txid) in ranked_bwd:
                if prev_addr in seen_bwd:
                    continue
                seen_bwd.add(prev_addr)
                prev_txs, meta = _assess_cached(prev_addr)

                upstream_funders: set[str] = set()
                co_inputs: set[str] = set()
                if not meta["hub_blocked"]:
                    for ptx in prev_txs:
                        if ptx.is_coinbase or _is_coinjoin_tx(ptx):
                            continue
                        if any(out.address == prev_addr for out in ptx.outputs) and not is_dust_or_spam_tx(ptx, prev_addr):
                            upstream_funders.update(
                                inp.address for inp in ptx.inputs if inp.address and inp.address != prev_addr
                            )
                        if any(inp.address == prev_addr for inp in ptx.inputs):
                            co_inputs.update(
                                inp.address for inp in ptx.inputs if inp.address and inp.address != prev_addr
                            )

                backward_nodes[prev_addr] = {
                    "depth": depth + 1,
                    "child": cur_addr,
                    "via_txid": src_txid,
                    "raw_tx_count": meta["raw_tx_count"],
                    "non_dust_txs": meta["non_dust_txs"],
                    "hub_blocked": meta["hub_blocked"],
                    "dust_rescued": meta["dust_rescued"],
                    "funders": sorted(upstream_funders),
                    "co_inputs": sorted(co_inputs),
                }
                if (depth + 1) < side_depth and not meta["hub_blocked"] and prev_txs:
                    bwd_queue.append((prev_addr, depth + 1, prev_txs))

        return {
            "root": wallet_addr,
            "trace_hops": trace_hops,
            "side_depth": side_depth,
            "forward": forward_nodes,
            "backward": backward_nodes,
        }

    def fetch_neighbor_window(
        self,
        target_heights: list[int],
        window: int = 50,
        max_total: int = 150,
    ) -> list[BlockRecord]:
        """Fetch surrounding pre-BIP34 blocks around `target_heights`, checking `EraIndex` first."""
        early_targets = sorted({h for h in target_heights if 1 <= h < BIP34_ACTIVATION_HEIGHT})
        if not early_targets or window <= 0:
            return []

        # Collect candidate heights ordered by closeness to target blocks, capped at max_total
        intervals: list[tuple[int, int]] = []
        for h in early_targets:
            lo = max(1, h - window)
            hi = min(BIP34_ACTIVATION_HEIGHT - 1, h + window)
            if intervals and lo <= intervals[-1][1] + 1:
                intervals[-1] = (intervals[-1][0], max(intervals[-1][1], hi))
            else:
                intervals.append((lo, hi))

        candidates: list[int] = []
        for lo, hi in intervals:
            candidates.extend(range(lo, hi + 1))

        if len(candidates) > max_total:
            candidates.sort(key=lambda h: (min(abs(h - th) for th in early_targets), h))
            candidates = sorted(candidates[:max_total])

        indexed_map: dict[int, BlockRecord] = {}
        if self.era_index is not None and candidates:
            for rec in self.era_index.get_range(min(candidates), max(candidates)):
                indexed_map[rec.height] = rec

        to_fetch = [h for h in candidates if h not in indexed_map]
        if not to_fetch:
            return [indexed_map[h] for h in candidates if h in indexed_map]

        # Batch-fetch missing headers 10 at a time from descending top heights (Esplora path only)
        if self.rpc_client is None and self.electrum_client is None:
            missing = [
                h
                for h in to_fetch
                if not (self.cache.get_block_hash(h) and self.cache.get_block(self.cache.get_block_hash(h) or ""))
            ]
            missing_set = set(missing)
            while missing_set:
                top_h = max(missing_set)
                try:
                    batch = self.fetch_blocks_batch(top_h)
                    fetched_heights = {int(hdr["height"]) for hdr in batch if "height" in hdr}
                    if not fetched_heights:
                        missing_set.discard(top_h)
                    else:
                        missing_set -= fetched_heights
                except Exception:
                    missing_set.discard(top_h)

        fetched_blocks: list[BlockRecord] = []
        with ThreadPoolExecutor(max_workers=max(self.max_workers, 6)) as pool:
            futures = [
                pool.submit(
                    self.build_block_record,
                    height=h,
                    fetch_prev_timestamp=False,
                    persist_era_index=False,
                )
                for h in to_fetch
            ]
            for fut in as_completed(futures):
                try:
                    fetched_blocks.append(fut.result())
                except Exception:
                    continue

        if self.era_index is not None and fetched_blocks:
            self.era_index.put_blocks(fetched_blocks)

        merged: dict[int, BlockRecord] = dict(indexed_map)
        for b in fetched_blocks:
            merged[b.height] = b

        neighbors = [merged[h] for h in candidates if h in merged]
        neighbors.sort(key=lambda b: b.height)
        return neighbors

    def fetch_target(
        self,
        target: str,
        neighbor_window: int = 0,
        check_forks: bool = False,
        trace_hops: int = 1,
    ) -> WalletProfile:
        """Fetch full wallet or block profile including mined blocks, neighbor context, fork activity, and K-hop traces."""
        kind, normalized = validate_target(target)
        if kind == "block":
            height = int(normalized)
            block_rec = self.build_block_record(
                height=height,
                fetch_prev_timestamp=True,
                fetch_block_template=True,
                fetch_next_timestamp=(neighbor_window == 0),
            )
            payout_hint = ", ".join(block_rec.payout_addresses[:2]) if block_rec.payout_addresses else "unparsed"
            neighbors = (
                self.fetch_neighbor_window([height], window=neighbor_window)
                if neighbor_window > 0 and height < BIP34_ACTIVATION_HEIGHT
                else []
            )
            if neighbors:
                nbr_by_h = {nb.height: nb.timestamp for nb in neighbors}
                if block_rec.prev_block_timestamp is None and (height - 1) in nbr_by_h:
                    block_rec.prev_block_timestamp = nbr_by_h[height - 1]
                if block_rec.next_block_timestamp is None and (height + 1) in nbr_by_h:
                    block_rec.next_block_timestamp = nbr_by_h[height + 1]
            notes = [f"Direct block target #{height} (coinbase payout: {payout_hint})."]
            if neighbors:
                notes.append(f"Fetched {len(neighbors)} pre-BIP34 neighbor blocks (+-{neighbor_window}) for RANSAC slope context.")
            return WalletProfile(
                target_id=f"block:{height}",
                address_type="block_target",
                total_tx_count=1,
                mined_blocks=[block_rec],
                txs=[],
                is_block_target=True,
                notes=notes,
                neighbor_blocks=neighbors,
            )

        notes = []
        if self.electrum_client is not None:
            total_tx, txs, addr_notes = self._fetch_electrum_address_txs(normalized)
            notes.extend(addr_notes)
        elif self.esplora_url is not None:
            total_tx, txs, addr_notes = self._fetch_esplora_address_txs(normalized)
            notes.extend(addr_notes)
        elif kind == "p2pkh_or_p2pk":
            try:
                total_tx, txs, addr_notes = self._fetch_legacy_address_txs(normalized)
                notes.extend(addr_notes)
            except Exception as bc_err:
                try:
                    total_tx, txs, addr_notes = self._fetch_haskoin_btc_address_txs(normalized)
                    notes.append(
                        f"blockchain.info failed ({bc_err}); recovered legacy/P2PK history via Haskoin BTC."
                    )
                    notes.extend(addr_notes)
                except Exception:
                    notes.append(f"blockchain.info failed ({bc_err}); fell back to Blockstream/Mempool.")
                    total_tx, txs, addr_notes = self._fetch_esplora_address_txs(normalized)
                    notes.extend(addr_notes)
        else:
            total_tx, txs, addr_notes = self._fetch_esplora_address_txs(normalized)
            notes.extend(addr_notes)

        coinbase_refs: list[tuple[int | None, str | None]] = []
        seen_refs: set[tuple[int | None, str | None]] = set()
        seen_heights: set[int] = set()
        for tx in txs:
            if tx.is_coinbase and tx.confirmed:
                ref = (tx.block_height, tx.block_hash)
                if ref not in seen_refs and (tx.block_height is not None or tx.block_hash is not None):
                    seen_refs.add(ref)
                    coinbase_refs.append(ref)
                    if tx.block_height is not None:
                        seen_heights.add(tx.block_height)

        if self.era_index is not None and kind == "p2pkh_or_p2pk":
            for ih in self.era_index.get_heights_by_payout(normalized):
                if ih not in seen_heights:
                    seen_heights.add(ih)
                    coinbase_refs.append((ih, None))

        # Sort chronologically by block height before sampling
        coinbase_refs.sort(key=lambda r: (r[0] is None, r[0] or 0))
        if len(coinbase_refs) > self.max_blocks:
            notes.append(
                f"Found {len(coinbase_refs)} mined blocks in fetched window; sampled {self.max_blocks} evenly."
            )
            coinbase_refs = _sample_chronological(coinbase_refs, self.max_blocks)

        fetch_prev = len(coinbase_refs) <= 25
        fetch_tpl = len(coinbase_refs) <= 5
        fetch_next = len(coinbase_refs) <= 5 and neighbor_window == 0
        mined_blocks: list[BlockRecord] = []
        if coinbase_refs:
            with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
                futures = [
                    pool.submit(
                        self.build_block_record,
                        block_hash=bhash,
                        height=bheight,
                        fetch_prev_timestamp=fetch_prev,
                        fetch_block_template=fetch_tpl,
                        fetch_next_timestamp=fetch_next,
                    )
                    for bheight, bhash in coinbase_refs
                ]
                for fut in as_completed(futures):
                    mined_blocks.append(fut.result())

            mined_blocks.sort(key=lambda b: b.height)

        neighbors: list[BlockRecord] = []
        if neighbor_window > 0:
            early_heights = [b.height for b in mined_blocks if b.height < BIP34_ACTIVATION_HEIGHT]
            if early_heights:
                neighbors = self.fetch_neighbor_window(early_heights, window=neighbor_window)
                if neighbors:
                    nbr_by_h = {nb.height: nb.timestamp for nb in neighbors}
                    for mb in mined_blocks:
                        if mb.prev_block_timestamp is None and (mb.height - 1) in nbr_by_h:
                            mb.prev_block_timestamp = nbr_by_h[mb.height - 1]
                        if mb.next_block_timestamp is None and (mb.height + 1) in nbr_by_h:
                            mb.next_block_timestamp = nbr_by_h[mb.height + 1]
                    notes.append(
                        f"Fetched {len(neighbors)} pre-BIP34 neighbor blocks (+-{neighbor_window}) for RANSAC slope context."
                    )

        fork_activity: dict[str, Any] = {}
        if check_forks:
            fork_activity = self._fork_fetcher.check_address(normalized, kind)
            if fork_activity.get("errors"):
                notes.append("Cross-chain note: " + "; ".join(fork_activity["errors"]))

        hop1_profiles: dict[str, dict[str, Any]] = {}
        hop_graph: dict[str, Any] = {}
        if trace_hops >= 2 and txs:
            hop1_profiles, h1_memo = self._compute_hop1_profiles(normalized, txs)
            hop_graph = self.fetch_bidirectional_hop_graph(
                normalized,
                txs,
                trace_hops=trace_hops,
                hop1_profiles=hop1_profiles,
                initial_memo=h1_memo,
            )
            if hop1_profiles:
                blocked_cnt = sum(1 for v in hop1_profiles.values() if v.get("hub_blocked"))
                rescued_cnt = sum(1 for v in hop1_profiles.values() if v.get("dust_rescued"))
                rescue_txt = f", {rescued_cnt} dust-rescued" if rescued_cnt else ""
                notes.append(
                    f"Traced {len(hop1_profiles)} Hop-1 sweep/change candidate(s) "
                    f"({blocked_cnt} hub-blocked{rescue_txt}) for {trace_hops}-hop bidirectional analysis."
                )
            elif trace_hops >= 3 and hop_graph and (hop_graph.get("backward") or hop_graph.get("forward")):
                notes.append(
                    f"Built {trace_hops}-hop bidirectional graph "
                    f"(fwd={len(hop_graph.get('forward') or {})}, bwd={len(hop_graph.get('backward') or {})})."
                )

        return WalletProfile(
            target_id=normalized,
            address_type=kind,
            total_tx_count=total_tx,
            mined_blocks=mined_blocks,
            txs=txs,
            is_block_target=False,
            notes=notes,
            neighbor_blocks=neighbors,
            fork_activity=fork_activity,
            hop1_profiles=hop1_profiles,
            hop_graph=hop_graph,
        )
