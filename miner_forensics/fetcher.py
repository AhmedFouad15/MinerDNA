"""Bitcoin address validation and dual-provider on-chain fetcher with SQLite caching."""

from __future__ import annotations

from collections import Counter
import hashlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import requests
from requests.adapters import HTTPAdapter

from miner_forensics.cache import ForensicCache
from miner_forensics.extractor import (
    BIP34_ACTIVATION_HEIGHT,
    build_coinbase_info,
    classify_scriptpubkey_hex,
    detect_guarded_change_output,
)
from miner_forensics.fork_checker import CrossChainForkFetcher
from miner_forensics.models import BlockRecord, TxInput, TxOutput, TxRecord, WalletProfile

BLOCKSTREAM_API = "https://blockstream.info/api"
MEMPOOL_API = "https://mempool.space/api"
BLOCKCHAIN_INFO_API = "https://blockchain.info"

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_MAP = {ch: idx for idx, ch in enumerate(_BECH32_CHARSET)}
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3


def _double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _decode_base58check(addr: str) -> tuple[int, bytes]:
    num = 0
    for ch in addr:
        if ch not in _BASE58_MAP:
            raise ValueError(f"Invalid Base58 character {ch!r} in address {addr!r}")
        num = num * 58 + _BASE58_MAP[ch]

    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    leading_zeros = len(addr) - len(addr.lstrip("1"))
    decoded = b"\x00" * leading_zeros + raw
    if len(decoded) != 25:
        raise ValueError(f"Invalid Base58Check length ({len(decoded)} bytes) for {addr!r}")

    payload, checksum = decoded[:-4], decoded[-4:]
    if _double_sha256(payload)[:4] != checksum:
        raise ValueError(f"Invalid Base58Check checksum for {addr!r}")
    return payload[0], payload[1:]


def _bech32_polymod(values: list[int]) -> int:
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convert_bits(data: list[int], from_bits: int, to_bits: int, pad: bool = True) -> list[int] | None:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << to_bits) - 1
    max_acc = (1 << (from_bits + to_bits - 1)) - 1
    for value in data:
        if value < 0 or (value >> from_bits):
            return None
        acc = ((acc << from_bits) | value) & max_acc
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (to_bits - bits)) & maxv)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & maxv):
        return None
    return ret


def _decode_segwit_address(addr: str) -> tuple[int, bytes]:
    if any(ord(x) < 33 or ord(x) > 126 for x in addr):
        raise ValueError(f"Invalid characters in SegWit address {addr!r}")
    if addr.lower() != addr and addr.upper() != addr:
        raise ValueError(f"Mixed case in SegWit address {addr!r}")
    lowered = addr.lower()
    pos = lowered.rfind("1")
    if pos < 1 or pos + 7 > len(lowered) or len(lowered) > 90:
        raise ValueError(f"Malformed SegWit address {addr!r}")

    hrp = lowered[:pos]
    if hrp != "bc":
        raise ValueError(f"Only Bitcoin mainnet ('bc1...') addresses are supported, got {addr!r}")

    data_part = lowered[pos + 1 :]
    if any(ch not in _BECH32_MAP for ch in data_part):
        raise ValueError(f"Invalid Bech32 character in {addr!r}")

    values = [_BECH32_MAP[ch] for ch in data_part]
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + values)
    if polymod == _BECH32_CONST:
        spec = "bech32"
    elif polymod == _BECH32M_CONST:
        spec = "bech32m"
    else:
        raise ValueError(f"Invalid Bech32/Bech32m checksum for {addr!r}")

    witver = values[0]
    program_bytes_list = _convert_bits(values[1:-6], 5, 8, False)
    if program_bytes_list is None or not (2 <= len(program_bytes_list) <= 40):
        raise ValueError(f"Invalid witness program length in {addr!r}")
    if witver > 16:
        raise ValueError(f"Unsupported witness version {witver} in {addr!r}")
    if witver == 0 and len(program_bytes_list) not in (20, 32):
        raise ValueError(f"Witness v0 must be 20 or 32 bytes in {addr!r}")
    if witver == 0 and spec != "bech32":
        raise ValueError(f"Witness v0 must use Bech32 (not Bech32m) in {addr!r}")
    if witver != 0 and spec != "bech32m":
        raise ValueError(f"Witness v{witver} must use Bech32m in {addr!r}")

    return witver, bytes(program_bytes_list)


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
        inputs.append(
            TxInput(
                txid=str(vin.get("txid") or ""),
                vout=int(vin.get("vout") if vin.get("vout") is not None else 0),
                address=prev.get("scriptpubkey_address"),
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
        outputs.append(
            TxOutput(
                n=idx,
                address=vout.get("scriptpubkey_address"),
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


class BitcoinFetcher:
    """Dual-provider Bitcoin blockchain fetcher backed by pooled HTTP and SQLite cache."""

    def __init__(
        self,
        cache: ForensicCache,
        max_blocks: int = 25,
        max_txs: int = 100,
        timeout: int = 15,
        max_workers: int = 4,
    ) -> None:
        self.cache = cache
        self.max_blocks = max_blocks
        self.max_txs = max_txs
        self.timeout = timeout
        self.max_workers = max_workers
        self._thread_local = threading.local()
        self._sessions: list[requests.Session] = []
        self._sessions_lock = threading.Lock()
        self._fork_fetcher = CrossChainForkFetcher(cache=cache, timeout=min(timeout, 12))

    def _get_session(self) -> requests.Session:
        session = getattr(self._thread_local, "session", None)
        if session is None:
            session = requests.Session()
            adapter = HTTPAdapter(pool_connections=8, pool_maxsize=8)
            session.mount("https://", adapter)
            session.mount("http://", adapter)
            session.headers.update({"User-Agent": "MinerDNA/0.1"})
            self._thread_local.session = session
            with self._sessions_lock:
                self._sessions.append(session)
        return session

    def close(self) -> None:
        self._fork_fetcher.close()
        with self._sessions_lock:
            for session in self._sessions:
                session.close()
            self._sessions.clear()

    def _get(self, url: str, expect_json: bool = True) -> Any:
        last_err: Exception | None = None
        session = self._get_session()
        for attempt in range(3):
            try:
                resp = session.get(url, timeout=self.timeout)
                if resp.status_code in (429, 500, 502, 503, 504):
                    time.sleep(0.5 * (2**attempt))
                    last_err = requests.HTTPError(f"HTTP {resp.status_code} for {url}", response=resp)
                    continue
                resp.raise_for_status()
                return resp.json() if expect_json else resp.text.strip()
            except (requests.RequestException, ValueError) as exc:
                last_err = exc
                if attempt < 2:
                    time.sleep(0.4 * (2**attempt))
        raise RuntimeError(f"Failed to fetch {url}: {last_err}")

    def _get_esplora(self, path: str, expect_json: bool = True) -> Any:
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
        block_hash = self._get_esplora(f"/block-height/{height}", expect_json=False)
        self.cache.set_block_hash(height, block_hash)
        return block_hash

    def fetch_block_header(self, block_hash: str) -> dict[str, Any]:
        cached = self.cache.get_block(block_hash)
        if cached:
            return cached
        data = self._get_esplora(f"/block/{block_hash}", expect_json=True)
        self.cache.set_block(block_hash, data)
        if "height" in data:
            self.cache.set_block_hash(int(data["height"]), block_hash)
        return data

    def fetch_coinbase_tx(self, block_hash: str, header: dict[str, Any] | None = None) -> dict[str, Any]:
        cached = self.cache.get_coinbase_tx(block_hash)
        if cached:
            return cached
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

    def build_block_record(
        self,
        block_hash: str | None = None,
        height: int | None = None,
        fetch_prev_timestamp: bool = True,
    ) -> BlockRecord:
        if block_hash is None:
            if height is None:
                raise ValueError("Either block_hash or height must be provided")
            block_hash = self.fetch_block_hash(height)

        header = self.fetch_block_header(block_hash)
        blk_height = int(header["height"])
        coinbase_tx = self.fetch_coinbase_tx(block_hash, header=header)
        coinbase_info = build_coinbase_info(coinbase_tx, blk_height)

        prev_hash = header.get("previousblockhash")
        prev_ts: int | None = None
        if fetch_prev_timestamp and prev_hash and blk_height > 0:
            try:
                prev_header = self.fetch_block_header(prev_hash)
                prev_ts = int(prev_header["timestamp"])
            except Exception:
                prev_ts = None

        payout_addresses: list[str] = []
        for out in coinbase_tx.get("vout") or []:
            addr = out.get("scriptpubkey_address")
            if addr and addr not in payout_addresses:
                payout_addresses.append(addr)

        return BlockRecord(
            block_hash=str(header["id"]),
            height=blk_height,
            version=int(header["version"]),
            timestamp=int(header["timestamp"]),
            mediantime=int(header["mediantime"]),
            prev_block_timestamp=prev_ts,
            nonce=int(header["nonce"]),
            bits=int(header["bits"]),
            difficulty=float(header.get("difficulty") or 0.0),
            tx_count=int(header.get("tx_count") or 0),
            size=int(header.get("size") or 0),
            weight=int(header.get("weight") or 0),
            merkle_root=str(header.get("merkle_root") or ""),
            previousblockhash=prev_hash,
            coinbase=coinbase_info,
            payout_addresses=payout_addresses,
        )

    def _fetch_blockchain_info_page(self, address: str, limit: int, offset: int) -> dict[str, Any]:
        cache_key = f"bc_rawaddr:{address}:{limit}:{offset}"
        cached = self.cache.get_address_data(cache_key)
        if cached is not None:
            return cached
        data = self._get(
            f"{BLOCKCHAIN_INFO_API}/rawaddr/{address}?limit={limit}&offset={offset}",
            expect_json=True,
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

            # Optional intermediate pages if max_txs > 100
            next_offset = page_limit
            while len(raw_txs_by_hash) < self.max_txs and next_offset < oldest_offset:
                mid_page = self._fetch_blockchain_info_page(address, page_limit, next_offset)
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

    def _fetch_address_tx_count(self, address: str) -> int | None:
        """Fetch lightweight address tx_count with SQLite caching for hub/freshness checks."""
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

    def fetch_hop1_profiles(
        self,
        wallet_addr: str,
        txs: list[TxRecord],
        max_candidates: int = 5,
        max_hub_txs: int = 10,
    ) -> dict[str, dict[str, Any]]:
        """Trace up to `max_candidates` low-degree Hop-1 change/sweep addresses for 2-hop peel analysis."""
        best_by_addr: dict[str, tuple[int, int, str, str]] = {}
        for tx in txs:
            if tx.is_coinbase or not any(inp.address == wallet_addr for inp in tx.inputs):
                continue
            in_addrs = {inp.address for inp in tx.inputs if inp.address}
            val_counts = Counter(out.value for out in tx.outputs if out.value > 0)
            if len(in_addrs) >= 10 and val_counts and max(val_counts.values()) >= 3:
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
            h1_total_tx = self._fetch_address_tx_count(h1_addr)
            if h1_total_tx is not None and h1_total_tx > max_hub_txs:
                profiles[h1_addr] = {
                    "source_txid": src_txid,
                    "hop1_kind": h1_kind,
                    "tx_count": h1_total_tx,
                    "hub_blocked": True,
                    "outgoing_txs": [],
                    "dest_tx_counts": {},
                }
                continue

            h1_txs: list[TxRecord] = []
            try:
                if h1_addr.startswith("1"):
                    h1_total, h1_txs, _ = self._fetch_legacy_address_txs(h1_addr)
                else:
                    h1_total, h1_txs, _ = self._fetch_esplora_address_txs(h1_addr)
                if h1_total_tx is None:
                    h1_total_tx = h1_total
            except Exception:
                h1_txs = []

            if h1_total_tx is not None and h1_total_tx > max_hub_txs:
                profiles[h1_addr] = {
                    "source_txid": src_txid,
                    "hop1_kind": h1_kind,
                    "tx_count": h1_total_tx,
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
                hin = {inp.address for inp in htx.inputs if inp.address}
                hvc = Counter(out.value for out in htx.outputs if out.value > 0)
                if len(hin) >= 10 and hvc and max(hvc.values()) >= 3:
                    continue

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
                "tx_count": h1_total_tx if h1_total_tx is not None else len(h1_txs),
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

        return profiles

    def fetch_neighbor_window(
        self,
        target_heights: list[int],
        window: int = 50,
        max_total: int = 150,
    ) -> list[BlockRecord]:
        """Fetch surrounding pre-BIP34 blocks around `target_heights` for RANSAC slope context."""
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

        # Batch-fetch missing headers 10 at a time from descending top heights
        missing = [
            h
            for h in candidates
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

        neighbors: list[BlockRecord] = []
        with ThreadPoolExecutor(max_workers=max(self.max_workers, 6)) as pool:
            futures = [
                pool.submit(
                    self.build_block_record,
                    height=h,
                    fetch_prev_timestamp=False,
                )
                for h in candidates
            ]
            for fut in as_completed(futures):
                try:
                    neighbors.append(fut.result())
                except Exception:
                    continue

        neighbors.sort(key=lambda b: b.height)
        return neighbors

    def fetch_target(
        self,
        target: str,
        neighbor_window: int = 0,
        check_forks: bool = False,
        trace_hops: int = 1,
    ) -> WalletProfile:
        """Fetch full wallet or block profile including mined blocks, neighbor context, fork activity, and 2-hop traces."""
        kind, normalized = validate_target(target)
        if kind == "block":
            height = int(normalized)
            block_rec = self.build_block_record(height=height, fetch_prev_timestamp=True)
            payout_hint = ", ".join(block_rec.payout_addresses[:2]) if block_rec.payout_addresses else "unparsed"
            neighbors = (
                self.fetch_neighbor_window([height], window=neighbor_window)
                if neighbor_window > 0 and height < BIP34_ACTIVATION_HEIGHT
                else []
            )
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
        if kind == "p2pkh_or_p2pk":
            try:
                total_tx, txs, addr_notes = self._fetch_legacy_address_txs(normalized)
                notes.extend(addr_notes)
            except Exception as bc_err:
                notes.append(f"blockchain.info failed ({bc_err}); fell back to Blockstream/Mempool.")
                total_tx, txs, addr_notes = self._fetch_esplora_address_txs(normalized)
                notes.extend(addr_notes)
        else:
            total_tx, txs, addr_notes = self._fetch_esplora_address_txs(normalized)
            notes.extend(addr_notes)

        coinbase_refs: list[tuple[int | None, str | None]] = []
        seen_refs: set[tuple[int | None, str | None]] = set()
        for tx in txs:
            if tx.is_coinbase and tx.confirmed:
                ref = (tx.block_height, tx.block_hash)
                if ref not in seen_refs and (tx.block_height is not None or tx.block_hash is not None):
                    seen_refs.add(ref)
                    coinbase_refs.append(ref)

        # Sort chronologically by block height before sampling
        coinbase_refs.sort(key=lambda r: (r[0] is None, r[0] or 0))
        if len(coinbase_refs) > self.max_blocks:
            notes.append(
                f"Found {len(coinbase_refs)} mined blocks in fetched window; sampled {self.max_blocks} evenly."
            )
            coinbase_refs = _sample_chronological(coinbase_refs, self.max_blocks)

        fetch_prev = len(coinbase_refs) <= 25
        mined_blocks: list[BlockRecord] = []
        if coinbase_refs:
            with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
                futures = [
                    pool.submit(
                        self.build_block_record,
                        block_hash=bhash,
                        height=bheight,
                        fetch_prev_timestamp=fetch_prev,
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
                    notes.append(
                        f"Fetched {len(neighbors)} pre-BIP34 neighbor blocks (+-{neighbor_window}) for RANSAC slope context."
                    )

        fork_activity: dict[str, Any] = {}
        if check_forks:
            fork_activity = self._fork_fetcher.check_address(normalized, kind)
            if fork_activity.get("errors"):
                notes.append("Cross-chain note: " + "; ".join(fork_activity["errors"]))

        hop1_profiles: dict[str, dict[str, Any]] = {}
        if trace_hops >= 2 and txs:
            hop1_profiles = self.fetch_hop1_profiles(normalized, txs)
            if hop1_profiles:
                blocked_cnt = sum(1 for v in hop1_profiles.values() if v.get("hub_blocked"))
                notes.append(
                    f"Traced {len(hop1_profiles)} Hop-1 sweep/change candidate(s) "
                    f"({blocked_cnt} hub-blocked) for 2-hop peel-chain analysis."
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
        )
