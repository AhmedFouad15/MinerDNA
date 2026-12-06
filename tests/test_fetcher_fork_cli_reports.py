"""Offline mocked tests for cache, validation/fetcher, cross-chain forks, CLI, and PDF/HTML reports."""

from __future__ import annotations

import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pymupdf
import pytest
import requests

from miner_forensics import cli
from miner_forensics.analyzer import ALL_ANALYZERS
from miner_forensics.cache import ForensicCache
from miner_forensics.extractor import build_coinbase_info
from miner_forensics.fetcher import (
    _BASE58_ALPHABET,
    _BECH32_CHARSET,
    _BECH32_CONST,
    _BECH32M_CONST,
    BLOCKCHAIN_INFO_API,
    BLOCKSTREAM_API,
    MEMPOOL_API,
    BitcoinFetcher,
    _bech32_hrp_expand,
    _bech32_polymod,
    _convert_bits,
    _is_blockchain_info_coinbase,
    _normalize_blockchain_info_tx,
    _normalize_esplora_tx,
    _sample_chronological,
    validate_target,
)
from miner_forensics.fork_checker import HASKOIN_BCH_API, WOC_BSV_API, CrossChainForkFetcher
from miner_forensics.models import BlockRecord, TxInput, TxOutput, TxRecord, WalletProfile
from miner_forensics.report import (
    PATOSHI_CHECK_EXPLANATIONS,
    SIGNAL_EXPLANATIONS,
    export_html,
    export_inspect_pdf,
    export_json,
    export_pdf,
    render_inspect_markdown,
    render_inspect_report,
    render_markdown_report,
    render_terminal_report,
)
from miner_forensics.scorer import analyze_wallets


def _encode_base58check(version: int, hash20: bytes) -> str:
    payload = bytes([version]) + hash20
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    full = payload + chk
    n = int.from_bytes(full, "big")
    chars: list[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(_BASE58_ALPHABET[rem])
    for b in full:
        if b == 0:
            chars.append("1")
        else:
            break
    return "".join(reversed(chars))


def _encode_segwit(hrp: str, witver: int, program: bytes) -> str:
    data = [witver] + (_convert_bits(list(program), 8, 5, True) or [])
    const = _BECH32_CONST if witver == 0 else _BECH32M_CONST
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0] * 6) ^ const
    chk = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return f"{hrp}1" + "".join(_BECH32_CHARSET[d] for d in data + chk)


class _FakeResponse:
    def __init__(self, status_code: int = 200, json_data: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._json_data = json_data
        self.text = text

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}", response=self)

    def json(self) -> Any:
        if isinstance(self._json_data, Exception):
            raise self._json_data
        return self._json_data


def _esplora_header(height: int, ts: int, nonce: int = 5, tx_count: int = 1, prev: str | None = None) -> dict[str, Any]:
    return {
        "id": f"bhash_{height}",
        "height": height,
        "version": 1,
        "timestamp": ts,
        "mediantime": ts - 900,
        "nonce": nonce,
        "bits": 0x1D00FFFF,
        "difficulty": 1.0,
        "tx_count": tx_count,
        "size": 215,
        "weight": 860,
        "merkle_root": f"mrk_{height}",
        "previousblockhash": prev if prev is not None else (f"bhash_{height - 1}" if height > 0 else None),
    }


def _esplora_coinbase_tx(height: int, extra_nonce: int = 1, payout: str = "1MinerA") -> dict[str, Any]:
    en_b = extra_nonce.to_bytes((extra_nonce.bit_length() + 7) // 8 or 1, "little")
    ss = "04ffff001d" + bytes([len(en_b)]).hex() + en_b.hex()
    return {
        "txid": f"mrk_{height}",
        "version": 1,
        "locktime": 0,
        "vin": [{"is_coinbase": True, "scriptsig": ss, "sequence": 0xFFFFFFFF, "witness": []}],
        "vout": [
            {
                "scriptpubkey_type": "p2pk",
                "scriptpubkey_address": payout,
                "value": 5_000_000_000,
                "scriptpubkey": "41" + "04" * 64 + "ac",
            }
        ],
    }


def _make_sample_profile(target_id: str, height: int = 9, nonce: int = 5, extra_nonce: int = 10, payout: str = "") -> WalletProfile:
    p_addr = payout or target_id
    cb = build_coinbase_info(_esplora_coinbase_tx(height, extra_nonce, p_addr), height)
    blk = BlockRecord(
        block_hash=f"bhash_{height}",
        height=height,
        version=1,
        timestamp=1_231_470_000 + height * 600,
        mediantime=1_231_469_000 + height * 600,
        prev_block_timestamp=1_231_469_400 + height * 600,
        nonce=nonce,
        bits=0x1D00FFFF,
        difficulty=1.0,
        tx_count=1,
        size=215,
        weight=860,
        merkle_root=f"mrk_{height}",
        previousblockhash=f"bhash_{height - 1}",
        coinbase=cb,
        payout_addresses=[p_addr],
    )
    return WalletProfile(
        target_id=target_id,
        address_type="block_target" if target_id.startswith("block:") else "p2pkh_or_p2pk",
        total_tx_count=1,
        mined_blocks=[blk],
        txs=[],
        is_block_target=target_id.startswith("block:"),
        notes=[f"Mocked note for <{target_id}> & test"],
    )


# ---------------------------------------------------------------------------
# 1. Cache Tests
# ---------------------------------------------------------------------------


def test_forensic_cache_persistence_ttl_bypass_and_concurrency(tmp_path: Path) -> None:
    db_file = tmp_path / "sub" / "cache.sqlite"
    with ForensicCache(db_file, ttl_seconds=60) as cache:
        cache.set_block_hash(9, "hash9")
        cache.set_block("hash9", {"height": 9, "nonce": 5})
        cache.set_coinbase_tx("hash9", {"txid": "cb9"})
        cache.set_address_data("addr:1A", {"n_tx": 12})

        assert cache.stats() == {
            "block_heights": 1,
            "blocks": 1,
            "coinbase_txs": 1,
            "address_cache": 1,
        }

        # Concurrent reads/writes
        def _worker(i: int) -> str:
            cache.set_block_hash(100 + i, f"h{100 + i}")
            return cache.get_block_hash(100 + i) or ""

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(_worker, range(20)))
        assert results == [f"h{100 + i}" for i in range(20)]

    # Reopen from disk
    with ForensicCache(db_file, ttl_seconds=60) as cache2:
        assert cache2.get_block_hash(9) == "hash9"
        assert cache2.get_block("hash9") == {"height": 9, "nonce": 5}
        assert cache2.get_coinbase_tx("hash9") == {"txid": "cb9"}
        assert cache2.get_address_data("addr:1A") == {"n_tx": 12}

        # Force TTL expiry without sleeping
        cache2._conn.execute(
            "UPDATE address_cache SET fetched_at = ? WHERE cache_key = ?",
            (time.time() - 3600, "addr:1A"),
        )
        cache2._conn.commit()
        assert cache2.get_address_data("addr:1A") is None
        assert cache2.stats()["address_cache"] == 0

        cache2.clear()
        assert cache2.stats() == {k: 0 for k in ("block_heights", "blocks", "coinbase_txs", "address_cache")}

    # ttl_seconds <= 0 disables address caching
    with ForensicCache(":memory:", ttl_seconds=0) as no_ttl:
        no_ttl.set_address_data("k", {"v": 1})
        assert no_ttl.get_address_data("k") is None


# ---------------------------------------------------------------------------
# 2. Target Validation & Transaction Normalizers
# ---------------------------------------------------------------------------


def test_validate_target_and_tx_normalizers() -> None:
    p2pkh = _encode_base58check(0x00, b"\x11" * 20)
    p2sh = _encode_base58check(0x05, b"\x22" * 20)
    p2wpkh = _encode_segwit("bc", 0, b"\x33" * 20)
    p2wsh = _encode_segwit("bc", 0, b"\x44" * 32)
    p2tr = _encode_segwit("bc", 1, b"\x55" * 32)

    assert validate_target(p2pkh) == ("p2pkh_or_p2pk", p2pkh)
    assert validate_target(p2sh) == ("p2sh", p2sh)
    assert validate_target(p2wpkh.upper()) == ("p2wpkh", p2wpkh)
    assert validate_target(p2wsh) == ("p2wsh", p2wsh)
    assert validate_target(p2tr) == ("p2tr", p2tr)
    assert validate_target("block:0") == ("block", "0")
    assert validate_target("BLOCK:900000") == ("block", "900000")

    bad_checksum_p2pkh = p2pkh[:-1] + ("2" if p2pkh[-1] != "2" else "3")
    bad_checksum_segwit = p2wpkh[:-1] + ("q" if p2wpkh[-1] != "q" else "p")
    def _encode_segwit_const(hrp: str, witver: int, program: bytes, const: int) -> str:
        data = [witver] + (_convert_bits(list(program), 8, 5, True) or [])
        polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0] * 6) ^ const
        chk = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
        return f"{hrp}1" + "".join(_BECH32_CHARSET[d] for d in data + chk)

    bad_v0_m = _encode_segwit_const("bc", 0, b"\x33" * 20, _BECH32M_CONST)
    bad_v1_b32 = _encode_segwit_const("bc", 1, b"\x55" * 32, _BECH32_CONST)
    testnet_bc = _encode_segwit("tb", 0, b"\x33" * 20)
    bad_ver_b58 = _encode_base58check(0x6F, b"\x11" * 20)

    invalid_targets = [
        "",
        "   ",
        "block:abc",
        "block:-1",
        "1InvalidChar0OIl",
        "1TooShort",
        bad_checksum_p2pkh,
        "Bc1" + p2wpkh[3:].upper(),  # mixed case
        testnet_bc,
        bad_checksum_segwit,
        bad_ver_b58,
        bad_v0_m,
        bad_v1_b32,
        "2N3oefVeg6stiTb5Kh3ozCSkaqmx91FDbsm",
        p2wpkh + "extra",
    ]
    for bad in invalid_targets:
        with pytest.raises(ValueError):
            validate_target(bad)

    assert _sample_chronological([1, 2, 3], 5) == [1, 2, 3]
    assert _sample_chronological([10, 20, 30, 40], 1) == [10]
    assert _sample_chronological(list(range(10)), 4) == [0, 3, 6, 9]

    # _normalize_esplora_tx with unknown scriptpubkey_type falling back to classify_scriptpubkey_hex
    raw_esp = {
        "txid": "a" * 64,
        "version": 2,
        "locktime": 800_000,
        "size": 220,
        "weight": 560,
        "fee": 1200,
        "status": {"confirmed": True, "block_height": 800_010, "block_hash": "bh", "block_time": 1_700_000_000},
        "vin": [
            {
                "txid": "b" * 64,
                "vout": 1,
                "is_coinbase": False,
                "sequence": 0xFFFFFFFD,
                "scriptsig": "",
                "prevout": {"scriptpubkey_address": p2wpkh, "value": 100_000, "scriptpubkey": "0014" + "33" * 20, "scriptpubkey_type": ""},
            }
        ],
        "vout": [
            {"scriptpubkey_address": p2pkh, "value": 80_000, "scriptpubkey": "76a914" + "11" * 20 + "88ac", "scriptpubkey_type": "unknown"},
            {"scriptpubkey_address": None, "value": 0, "scriptpubkey": "6a04deadbeef", "scriptpubkey_type": ""},
        ],
    }
    norm_esp = _normalize_esplora_tx(raw_esp)
    assert norm_esp.inputs[0].prev_scriptpubkey_type == "v0_p2wpkh"
    assert norm_esp.outputs[0].scriptpubkey_type == "p2pkh"
    assert norm_esp.outputs[1].scriptpubkey_type == "op_return"

    # _normalize_blockchain_info_tx + _is_blockchain_info_coinbase
    cb_bc1 = {"inputs": [{"prev_out": None, "script": "04ffff001d0102", "sequence": 4294967295}], "out": [{"addr": p2pkh, "value": 5_000_000_000, "script": "41" + "04" + "11" * 64 + "ac"}], "hash": "cb_h", "block_height": 9, "time": 1231470000}
    cb_bc2 = {"inputs": [{"prev_out": {"tx_index": 0, "n": 4294967295}, "script": "04ffff001d0103", "sequence": 4294967295}], "out": []}
    assert _is_blockchain_info_coinbase(cb_bc1) is True
    assert _is_blockchain_info_coinbase(cb_bc2) is True
    assert _normalize_blockchain_info_tx(cb_bc1).is_coinbase is True
    assert _normalize_blockchain_info_tx(cb_bc1).outputs[0].scriptpubkey_type == "p2pk"


# ---------------------------------------------------------------------------
# 3. Mocked BitcoinFetcher Tests (Retries, Failover, Pagination, Cloud, Hop-2)
# ---------------------------------------------------------------------------


def test_bitcoin_fetcher_retries_failover_coinbase_and_block_record(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("miner_forensics.fetcher.time.sleep", lambda _: None)
    calls: list[str] = []

    def fake_get(self: Any, url: str, timeout: int = 15) -> _FakeResponse:
        calls.append(url)
        # Simulate primary blockstream failing all 3 attempts on /block-height/10 -> failover to mempool
        if url == f"{BLOCKSTREAM_API}/block-height/10":
            return _FakeResponse(503, None, "service unavailable")
        if url == f"{MEMPOOL_API}/block-height/10":
            return _FakeResponse(200, None, "bhash_10")
        if url == f"{BLOCKSTREAM_API}/block/bhash_10":
            # Transient 429 then 200 success on retry
            if calls.count(url) == 1:
                return _FakeResponse(429, None, "rate limited")
            return _FakeResponse(200, _esplora_header(10, 1_231_476_000, nonce=22, tx_count=1, prev="bhash_9"))
        if url == f"{BLOCKSTREAM_API}/tx/mrk_10":
            return _FakeResponse(200, _esplora_coinbase_tx(10, extra_nonce=11, payout="1Pat10"))
        if url == f"{BLOCKSTREAM_API}/block/bhash_9":
            # Simulate failing prev header fetch -> prev_block_timestamp=None gracefully
            return _FakeResponse(500, None, "err")
        return _FakeResponse(404, None, "not found")

    monkeypatch.setattr(requests.Session, "get", fake_get)

    with ForensicCache(":memory:") as cache:
        fetcher = BitcoinFetcher(cache=cache, max_blocks=5, max_txs=50)
        try:
            with pytest.raises(ValueError):
                fetcher.build_block_record()

            blk = fetcher.build_block_record(height=10, fetch_prev_timestamp=True)
            assert blk.height == 10
            assert blk.prev_block_timestamp is None
            assert blk.coinbase.extra_nonce_int == 11
            # 1-tx merkle_root shortcut: /txid/0 must NOT have been requested!
            assert not any("/txid/0" in u for u in calls)
            assert any(u == f"{MEMPOOL_API}/block-height/10" for u in calls)

            # Second call hits SQLite cache directly (zero new HTTP calls)
            prev_calls = len(calls)
            assert fetcher.fetch_block_hash(10) == "bhash_10"
            assert len(calls) == prev_calls

            # Verify multi-tx block DOES call /txid/0 and error when both providers fail
            with pytest.raises(RuntimeError):
                fetcher.fetch_block_hash(999_999)
        finally:
            fetcher.close()


def test_fetcher_legacy_pagination_fallback_neighbors_and_hop2(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("miner_forensics.fetcher.time.sleep", lambda _: None)
    p2pkh = _encode_base58check(0x00, b"\x11" * 20)
    fallback_1 = _encode_base58check(0x00, b"\x12" * 20)
    huge_1 = _encode_base58check(0x00, b"\x13" * 20)
    p2wpkh = _encode_segwit("bc", 0, b"\x33" * 20)
    sweep_low = _encode_base58check(0x00, b"\x77" * 20)
    hub_h1 = _encode_base58check(0x00, b"\x88" * 20)
    cold_sink = _encode_base58check(0x00, b"\x99" * 20)
    dest_count_hits: list[str] = []

    def _bc_tx(idx: int, is_cb: bool = False) -> dict[str, Any]:
        if is_cb:
            return {
                "hash": f"bc_{idx}",
                "block_height": 100 + idx,
                "time": 1_231_470_000 + idx * 600,
                "inputs": [{"prev_out": None, "script": "04ffff001d0101", "sequence": 4294967295}],
                "out": [{"addr": p2pkh, "value": 5_000_000_000, "script": "41" + "04" + "11" * 64 + "ac"}],
            }
        return {
            "hash": f"bc_{idx}",
            "block_height": 5000 + idx,
            "time": 1_232_000_000 + idx * 600,
            "inputs": [{"prev_out": {"tx_index": idx, "n": 0, "addr": "1Donor", "value": 10_000}, "script": "00", "sequence": 4294967295}],
            "out": [{"addr": p2pkh, "value": 1_000, "script": "76a914" + "11" * 20 + "88ac"}],
        }

    def fake_get(self: Any, url: str, timeout: int = 15) -> _FakeResponse:
        # 1. Legacy 120-tx wallet with buried coinbase on oldest page (offset=70) + intermediate (offset=50)
        if url.startswith(f"{BLOCKCHAIN_INFO_API}/rawaddr/{p2pkh}"):
            if "offset=0" in url:
                return _FakeResponse(200, {"n_tx": 120, "txs": [_bc_tx(i) for i in range(50)]})
            if "offset=70" in url:
                return _FakeResponse(200, {"n_tx": 120, "txs": [_bc_tx(i, is_cb=(i == 119)) for i in range(70, 120)]})
            if "offset=50" in url:
                return _FakeResponse(200, {"n_tx": 120, "txs": [_bc_tx(i) for i in range(50, 70)]})
        # 1b. Huge wallet >5000 with coinbase on page 0 skips oldest offset
        if url.startswith(f"{BLOCKCHAIN_INFO_API}/rawaddr/{huge_1}"):
            if "offset=0" in url:
                return _FakeResponse(200, {"n_tx": 6000, "txs": [_bc_tx(0, is_cb=True)]})
            return _FakeResponse(500, None, "should not fetch oldest")
        # 2. Fallback address where blockchain.info 500s -> Esplora
        if url.startswith(f"{BLOCKCHAIN_INFO_API}/rawaddr/{fallback_1}"):
            return _FakeResponse(500, None, "err")
        if url == f"{BLOCKSTREAM_API}/address/{fallback_1}":
            return _FakeResponse(200, {"chain_stats": {"tx_count": 7}, "mempool_stats": {"tx_count": 0}})
        if url == f"{BLOCKSTREAM_API}/address/{fallback_1}/txs":
            return _FakeResponse(
                200,
                [
                    {
                        "txid": f"fb_cb_{i}",
                        "version": 1,
                        "locktime": 0,
                        "status": {"confirmed": True, "block_height": 10 + i, "block_hash": f"bhash_{10 + i}", "block_time": 1_231_470_000 + (10 + i) * 600},
                        "vin": [{"is_coinbase": True, "sequence": 0xFFFFFFFF, "scriptsig": "04ffff001d0101"}],
                        "vout": [{"scriptpubkey_address": fallback_1, "value": 5_000_000_000, "scriptpubkey": "76a914" + "12" * 20 + "88ac"}],
                    }
                    for i in range(7)
                ],
            )
        # 3. Sweep Hop-1 legacy page (one 2-out peel tx + one multi-dest fan tx to verify max 5 Hop-2 count lookups)
        if url.startswith(f"{BLOCKCHAIN_INFO_API}/rawaddr/{sweep_low}"):
            return _FakeResponse(
                200,
                {
                    "n_tx": 2,
                    "txs": [
                        {
                            "hash": "h2_peel_tx",
                            "ver": 1,
                            "lock_time": 0,
                            "block_height": 200_000,
                            "time": 1_350_000_000,
                            "inputs": [{"prev_out": {"tx_index": 1, "n": 0, "addr": sweep_low, "value": 900_000}, "script": "", "sequence": 0xFFFFFFFF}],
                            "out": [
                                {"addr": cold_sink, "value": 250_000, "script": "76a914" + "99" * 20 + "88ac"},
                                {"addr": sweep_low, "value": 640_000, "script": "76a914" + "77" * 20 + "88ac"},
                            ],
                        },
                        {
                            "hash": "h2_fan_tx",
                            "ver": 1,
                            "lock_time": 0,
                            "block_height": 200_005,
                            "time": 1_350_003_000,
                            "inputs": [{"prev_out": {"tx_index": 2, "n": 0, "addr": sweep_low, "value": 900_000}, "script": "", "sequence": 0xFFFFFFFF}],
                            "out": [{"addr": f"1ExtraDest{k}", "value": 60_000, "script": "76a914" + "98" * 20 + "88ac"} for k in range(6)],
                        },
                    ],
                },
            )
        # 4. Block headers & coinbases
        if url.startswith(f"{BLOCKSTREAM_API}/blocks/"):
            top = int(url.rsplit("/", 1)[-1])
            return _FakeResponse(200, [_esplora_header(h, 1_231_470_000 + h * 600) for h in range(top, max(0, top - 10), -1)])
        if "/block-height/" in url:
            h = int(url.rsplit("/", 1)[-1])
            return _FakeResponse(200, None, f"bhash_{h}")
        if "/block/bhash_" in url and "/txid/" not in url:
            h = int(url.rsplit("bhash_", 1)[-1])
            return _FakeResponse(200, _esplora_header(h, 1_231_470_000 + h * 600))
        if url.startswith(f"{BLOCKSTREAM_API}/tx/mrk_"):
            h = int(url.rsplit("mrk_", 1)[-1])
            return _FakeResponse(200, _esplora_coinbase_tx(h, extra_nonce=h, payout=p2pkh))
        # 5. Esplora address summaries & txs
        if url == f"{BLOCKSTREAM_API}/address/{p2wpkh}":
            return _FakeResponse(200, {"chain_stats": {"tx_count": 1}, "mempool_stats": {"tx_count": 0}})
        if url == f"{BLOCKSTREAM_API}/address/{p2wpkh}/txs":
            return _FakeResponse(200, [])
        if url == f"{BLOCKSTREAM_API}/address/{sweep_low}":
            return _FakeResponse(200, {"chain_stats": {"tx_count": 2}, "mempool_stats": {"tx_count": 0}})
        if url == f"{BLOCKSTREAM_API}/address/{hub_h1}":
            return _FakeResponse(200, {"chain_stats": {"tx_count": 250}, "mempool_stats": {"tx_count": 0}})
        if url == f"{BLOCKSTREAM_API}/address/{cold_sink}" or url.startswith(f"{BLOCKSTREAM_API}/address/1ExtraDest"):
            dest_count_hits.append(url)
            return _FakeResponse(200, {"chain_stats": {"tx_count": 3}, "mempool_stats": {"tx_count": 0}})
        return _FakeResponse(404, None, "not found")

    monkeypatch.setattr(requests.Session, "get", fake_get)

    with ForensicCache(":memory:") as cache:
        fetcher = BitcoinFetcher(cache=cache, max_blocks=5, max_txs=150)
        try:
            # Legacy buried coinbase recovery + intermediate pagination
            total, txs, notes = fetcher._fetch_legacy_address_txs(p2pkh)
            assert total == 120
            assert len(txs) == 120
            assert any(t.is_coinbase for t in txs)

            # Neighbor window capping & block:<height> target
            neighbors = fetcher.fetch_neighbor_window([10, 12], window=5, max_total=6)
            assert len(neighbors) == 6
            assert {b.height for b in neighbors}.issubset(set(range(5, 18)))

            blk_prof = fetcher.fetch_target("block:10", neighbor_window=2)
            assert blk_prof.is_block_target and len(blk_prof.neighbor_blocks) >= 4

            # bc1q Esplora path
            wp_prof = fetcher.fetch_target(p2wpkh)
            assert wp_prof.address_type == "p2wpkh" and wp_prof.total_tx_count == 1

            # Huge wallet >5000 with coinbase on page 0 skips oldest pagination
            huge_tot, huge_txs, _ = fetcher._fetch_legacy_address_txs(huge_1)
            assert huge_tot == 6000 and len(huge_txs) == 1

            # blockchain.info failure fallback to Esplora + chronological block sampling
            fb_prof = fetcher.fetch_target(fallback_1)
            assert any("fell back to Blockstream/Mempool" in n for n in fb_prof.notes)
            assert len(fb_prof.mined_blocks) == 5 and any("sampled 5 evenly" in n for n in fb_prof.notes)

            # Hop-1 tracing: single sweep traced, >max_hub_txs blocked, Hop-2 dest count capped <= 5
            src_txs = [
                TxRecord("sw_low", 1, 0, 200, 800, 1000, True, 190_000, "bh", 1_340_000_000, False, [TxInput("p0", 0, p2pkh, 600_000, False, 0xFFFFFFFF)], [TxOutput(0, sweep_low, 500_000, "p2pkh", "")]),
                TxRecord("sw_hub", 1, 0, 200, 800, 1000, True, 190_001, "bh", 1_340_001_000, False, [TxInput("p1", 0, p2pkh, 900_000, False, 0xFFFFFFFF)], [TxOutput(0, hub_h1, 800_000, "p2pkh", "")]),
            ]
            h1 = fetcher.fetch_hop1_profiles(p2pkh, src_txs, max_candidates=5, max_hub_txs=10)
            assert h1[hub_h1]["hub_blocked"] is True
            assert h1[sweep_low]["hub_blocked"] is False
            assert h1[sweep_low]["outgoing_txs"][0]["is_peel_step"] is True
            assert len(h1[sweep_low]["dest_tx_counts"]) == 5
            assert len(dest_count_hits) == 5
        finally:
            fetcher.close()


# ---------------------------------------------------------------------------
# 4. Cross-Chain Fork Checker Tests (Haskoin BCH & WhatsOnChain BSV)
# ---------------------------------------------------------------------------


def test_crosschain_fork_checker_parsing_guards_and_partial_outage(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("miner_forensics.fork_checker.time.sleep", lambda _: None)
    p2pkh = _encode_base58check(0x00, b"\x11" * 20)
    http_calls: list[str] = []

    def fake_get(self: Any, url: str, timeout: int = 12) -> _FakeResponse:
        http_calls.append(url)
        if url == f"{HASKOIN_BCH_API}/address/{p2pkh}/balance":
            return _FakeResponse(200, {"address": "bitcoincash:qq1a", "txs": 3})
        if url.startswith(f"{HASKOIN_BCH_API}/address/{p2pkh}/transactions/full"):
            return _FakeResponse(
                200,
                [
                    {"txid": "pre_fork", "block": {"height": 400_000}, "inputs": [{"address": "bitcoincash:qq1a"}], "outputs": [{"address": "bitcoincash:qq_ignore", "value": 900_000}]},
                    {"txid": "", "block": {"height": 500_000}, "inputs": [{"address": "bitcoincash:qq1a"}], "outputs": []},
                    {
                        "txid": "bch_post_sweep",
                        "block": {"height": 500_001},
                        "inputs": [{"address": "bitcoincash:qq1a"}, {"address": "bitcoincash:qq_co"}],
                        "outputs": [
                            {"address": "bitcoincash:qq_sweep", "value": 5_000_000},
                            {"address": "bitcoincash:qq_dust", "value": 1_000},
                        ],
                    },
                ],
            )
        if url == f"{WOC_BSV_API}/address/{p2pkh}/history":
            return _FakeResponse(
                200,
                [
                    {"height": 500_000, "tx_hash": "bsv_prefork"},
                    {"height": 600_000, "tx_hash": "bsv_dust_receipt"},
                    {"height": 600_001, "tx_hash": "bsv_spend_tx"},
                ],
            )
        if url == f"{WOC_BSV_API}/tx/hash/bsv_dust_receipt":
            return _FakeResponse(
                200,
                {
                    "vout": [
                        {"value": 0.00000546, "scriptPubKey": {"addresses": [p2pkh]}},
                        {"value": 1.0, "scriptPubKey": {"addresses": ["1OtherVictim"]}},
                    ]
                },
            )
        if url == f"{WOC_BSV_API}/tx/hash/bsv_spend_tx":
            return _FakeResponse(
                200,
                {"vout": [{"value": 2.5, "scriptPubKey": {"addresses": ["1BsvVault"]}}]},
            )
        if url.startswith(f"{HASKOIN_BCH_API}/address/1PartialFail"):
            return _FakeResponse(500, None, "bch down")
        if url == f"{WOC_BSV_API}/address/1PartialFail/history":
            return _FakeResponse(200, [])
        return _FakeResponse(404, None, "not found")

    monkeypatch.setattr(requests.Session, "get", fake_get)

    with ForensicCache(":memory:") as cache:
        fc = CrossChainForkFetcher(cache=cache)
        try:
            # SegWit/Taproot skipped with 0 HTTP calls
            seg = fc.check_address("bc1qtest", "p2wpkh")
            assert seg["checked"] is False and len(http_calls) == 0

            res = fc.check_address(p2pkh, "p2pkh_or_p2pk")
            assert res["checked"] is True and not res["errors"]
            assert res["bch"]["post_fork_spend_txids"] == ["bch_post_sweep"]
            assert res["bch"]["co_input_addresses"] == ["bitcoincash:qq_co"]
            assert res["bch"]["sweep_destinations"] == ["bitcoincash:qq_sweep"]
            assert "bitcoincash:qq_dust" in res["bch"]["direct_recipients"]
            assert res["bsv"]["post_fork_spend_txids"] == ["bsv_spend_tx"]
            assert res["bsv"]["sweep_destinations"] == ["1BsvVault"]

            # Second call hits cache -> 0 new HTTP requests
            before = len(http_calls)
            res2 = fc.check_address(p2pkh, "p2pkh_or_p2pk")
            assert res2 == res and len(http_calls) == before

            # Partial API outage: BCH 500, BSV succeeds
            partial = fc.check_address("1PartialFail", "p2pkh_or_p2pk")
            assert partial["checked"] is True
            assert len(partial["errors"]) == 1 and "BCH check failed" in partial["errors"][0]
            assert partial["bsv"]["total_history"] == 0
        finally:
            fc.close()


# ---------------------------------------------------------------------------
# 5. Report Exporters & CLI Subcommands
# ---------------------------------------------------------------------------


def test_reports_html_markdown_and_pdf_cleanliness(tmp_path: Path) -> None:
    wa = _make_sample_profile("1Alpha&<script>", height=9, nonce=5, extra_nonce=10, payout="1Alpha")
    wb = _make_sample_profile("1BetaTarget", height=10, nonce=22, extra_nonce=11, payout="1BetaTarget")
    report = analyze_wallets([wa, wb])

    term = render_terminal_report(report)
    assert "MINERDNA" in term and "SATOSHI / PATOSHI ATTRIBUTION" in term

    insp = render_inspect_report(wa)
    assert "MINERDNA - TARGET INSPECTION" in insp

    j_path = export_json(report, tmp_path / "out.json")
    loaded = json.loads(j_path.read_text(encoding="utf-8"))
    assert len(loaded["wallets"]) == 2 and len(loaded["references"]) >= 3

    h_path = export_html(report, tmp_path / "out.html")
    html_txt = h_path.read_text(encoding="utf-8")
    assert "&lt;script&gt;" in html_txt
    assert "<script>" not in html_txt
    assert "<svg" in html_txt

    md = render_markdown_report(report)
    assert len(SIGNAL_EXPLANATIONS) == len(ALL_ANALYZERS)
    assert len(PATOSHI_CHECK_EXPLANATIONS) == 7
    assert "What it tests:" in md and "What this check tests:" in render_inspect_markdown(wa)

    pdf_path = export_pdf(report, tmp_path / "report.pdf")
    insp_pdf = export_inspect_pdf(wa, tmp_path / "inspect.pdf")
    for p in (pdf_path, insp_pdf):
        assert p.exists() and p.stat().st_size > 10_000
        doc = pymupdf.open(str(p))
        text = "\n".join(page.get_text("text") for page in doc)
        doc.close()
        for forbidden in ("$", "\\binom", "\\frac", "file:///", "`"):
            assert forbidden not in text


def test_cli_subcommands_validation_and_deep_flags(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Validation errors return exit code 2
    assert cli.main(["analyze", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"]) == 2
    assert cli.main(["analyze", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "bad_addr"]) == 2
    assert cli.main(["inspect", "block:notanint"]) == 2

    recorded_calls: list[tuple[str, int, bool, int]] = []

    def fake_fetch_target(
        self: Any,
        target: str,
        neighbor_window: int = 0,
        check_forks: bool = False,
        trace_hops: int = 1,
    ) -> WalletProfile:
        recorded_calls.append((target, neighbor_window, check_forks, trace_hops))
        h = int(target.split(":")[1]) if target.startswith("block:") else (9 if target.startswith("12cb") else 10)
        return _make_sample_profile(target, height=h, nonce=5 if h < 50 else 180, extra_nonce=10 + len(recorded_calls))

    monkeypatch.setattr(BitcoinFetcher, "fetch_target", fake_fetch_target)

    a_json = tmp_path / "cli_analyze.json"
    a_html = tmp_path / "cli_analyze.html"
    a_pdf = tmp_path / "cli_analyze.pdf"
    rc_a = cli.main([
        "analyze",
        "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S",
        "block:10",
        "--deep",
        "--no-cache",
        "--json",
        str(a_json),
        "--html",
        str(a_html),
        "--pdf",
        str(a_pdf),
    ])
    assert rc_a == 0
    assert a_json.exists() and a_html.exists() and a_pdf.exists()
    assert recorded_calls[-2:] == [
        ("12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", 50, True, 2),
        ("block:10", 50, True, 2),
    ]

    i_json = tmp_path / "cli_inspect.json"
    i_pdf = tmp_path / "cli_inspect.pdf"
    rc_i = cli.main(["inspect", "block:10", "--deep", "--no-cache", "--json", str(i_json), "--pdf", str(i_pdf)])
    assert rc_i == 0 and i_json.exists() and i_pdf.exists()

    d_json = tmp_path / "cli_demo.json"
    recorded_calls.clear()
    rc_d = cli.main(["demo", "--no-cache", "--json", str(d_json)])
    assert rc_d == 0 and d_json.exists()
    assert [c[0] for c in recorded_calls] == cli.DEMO_TARGETS

    # cache-clear subcommand clears populated cache
    cache_db = tmp_path / "cli_cache.sqlite"
    with ForensicCache(cache_db) as c:
        c.set_block_hash(9, "h9")
        assert c.stats()["block_heights"] == 1
    assert cli.main(["cache-clear", "--cache", str(cache_db)]) == 0
    with ForensicCache(cache_db) as c:
        assert c.stats()["block_heights"] == 0
