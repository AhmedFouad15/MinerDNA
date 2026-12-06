"""Offline tests for Tier 1 upgrades: rate-limited pluggable backends, pre-BIP34 EraIndex, dust-aware hubs, and 4-hop BFS."""

from __future__ import annotations

import hashlib
import json
import socket
import struct
import threading
from pathlib import Path
from typing import Any

import pytest
import requests

from miner_forensics import cli
from miner_forensics.analyzer import analyze_peel_chain_2hop
from miner_forensics.backends import (
    BitcoinRpcClient,
    HostRateLimiter,
    _pure_ripemd160,
    address_to_scripthash,
    address_to_scriptpubkey_hex,
    bits_to_difficulty,
    derive_p2pk_address,
    hash160,
    normalize_rpc_tx,
    parse_raw_block_header_hex,
    parse_retry_after,
)
from miner_forensics.cache import ForensicCache
from miner_forensics.era_index import EraIndex
from miner_forensics.extractor import build_coinbase_info
from miner_forensics.fetcher import (
    BLOCKCHAIN_INFO_API,
    BLOCKSTREAM_API,
    HASKOIN_BTC_API,
    BitcoinFetcher,
    _normalize_haskoin_btc_tx,
)
from miner_forensics.models import BlockRecord, TxInput, TxOutput, TxRecord, WalletProfile
from miner_forensics.scorer import analyze_wallets, score_pair


class _FakeResponse:
    def __init__(
        self,
        status_code: int = 200,
        json_data: Any = None,
        text: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self._json_data = json_data
        self.text = text
        self.headers = headers or {}

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}", response=self)

    def json(self) -> Any:
        if isinstance(self._json_data, Exception):
            raise self._json_data
        return self._json_data


def _esplora_hdr(height: int, ts: int, nonce: int = 25, tx_count: int = 1, prev: str | None = None) -> dict[str, Any]:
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


def _esplora_cb(height: int, extra_nonce: int, payout: str) -> dict[str, Any]:
    en_b = max(1, extra_nonce).to_bytes((max(1, extra_nonce).bit_length() + 7) // 8, "little")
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


def _make_block_record(height: int, ts: int, nonce: int, extra_nonce: int, payout: str) -> BlockRecord:
    cb = build_coinbase_info(_esplora_cb(height, extra_nonce, payout), height)
    return BlockRecord(
        block_hash=f"bhash_{height}",
        height=height,
        version=1,
        timestamp=ts,
        mediantime=ts - 900,
        prev_block_timestamp=ts - 600 if height > 0 else None,
        nonce=nonce,
        bits=0x1D00FFFF,
        difficulty=1.0,
        tx_count=1,
        size=215,
        weight=860,
        merkle_root=f"mrk_{height}",
        previousblockhash=f"bhash_{height - 1}" if height > 0 else None,
        coinbase=cb,
        payout_addresses=[payout],
    )


def test_host_rate_limiter_token_bucket_cooldown_and_localhost_bypass() -> None:
    now = [100.0]
    sleeps: list[float] = []

    def fake_sleep(dt: float) -> None:
        sleeps.append(round(dt, 4))
        now[0] += dt

    limiter = HostRateLimiter(
        budgets={"example.com": (2.0, 3.0)},
        clock_fn=lambda: now[0],
    )

    # Burst of 3 succeeds immediately with zero sleep
    assert limiter.acquire("https://example.com/a", sleep_fn=fake_sleep) == 0.0
    assert limiter.acquire("https://example.com/b", sleep_fn=fake_sleep) == 0.0
    assert limiter.acquire("https://example.com/c", sleep_fn=fake_sleep) == 0.0
    assert sleeps == []

    # 4th immediate call hits token bucket -> sleeps 0.5s at 2 rps
    wait4 = limiter.acquire("https://example.com/d", sleep_fn=fake_sleep)
    assert abs(wait4 - 0.5) < 1e-6
    assert sleeps == [0.5]

    # record_rate_limit drains tokens and enforces Retry-After cooldown
    assert parse_retry_after("2.5") == 2.5
    assert parse_retry_after("bad") is None
    limiter.record_rate_limit("https://example.com/d", retry_after=2.5)
    wait5 = limiter.acquire("https://example.com/e", sleep_fn=fake_sleep)
    assert wait5 >= 2.5

    # Local loopback endpoints bypass throttling completely even under heavy calls
    local_waits = [
        limiter.acquire("http://127.0.0.1:3002/tx/abc", sleep_fn=fake_sleep)
        + limiter.acquire("http://localhost:8332/", sleep_fn=fake_sleep)
        for _ in range(15)
    ]
    assert all(w == 0.0 for w in local_waits)


def test_address_to_scripthash_header_decode_and_rpc_normalizer() -> None:
    # Known Satoshi Genesis address & SegWit/Taproot/P2SH formats
    genesis_addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    spk = address_to_scriptpubkey_hex(genesis_addr)
    assert spk.startswith("76a914") and spk.endswith("88ac") and len(spk) == 50
    expected_sh = hashlib.sha256(bytes.fromhex(spk)).digest()[::-1].hex()
    assert address_to_scripthash(genesis_addr) == expected_sh

    p2sh_spk = address_to_scriptpubkey_hex("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")
    assert p2sh_spk.startswith("a914") and p2sh_spk.endswith("87")
    p2wpkh_spk = address_to_scriptpubkey_hex("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    assert p2wpkh_spk.startswith("0014") and len(p2wpkh_spk) == 44
    p2tr_spk = address_to_scriptpubkey_hex("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")
    assert p2tr_spk.startswith("5120") and len(p2tr_spk) == 68

    # Raw 80-byte Bitcoin Genesis block header -> exact known hash and difficulty 1.0
    merkle_le = bytes.fromhex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")[::-1]
    raw_genesis_hdr = struct.pack("<I32s32sIII", 1, b"\x00" * 32, merkle_le, 1231006505, 0x1D00FFFF, 2083236893)
    parsed = parse_raw_block_header_hex(raw_genesis_hdr.hex(), height=0)
    assert parsed["id"] == "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    assert parsed["previousblockhash"] is None
    assert parsed["nonce"] == 2083236893
    assert abs(bits_to_difficulty(0x1D00FFFF) - 1.0) < 1e-9

    # RPC transaction float->satoshi precision check (0.29 BTC == 29_000_000 sats)
    raw_prev = {
        "vout": [
            {"n": 0, "value": 0.50, "scriptPubKey": {"address": genesis_addr, "hex": spk}},
        ]
    }
    raw_tx = {
        "txid": "ab" * 32,
        "version": 2,
        "locktime": 0,
        "size": 210,
        "blocktime": 1_700_000_000,
        "vin": [{"txid": "cd" * 32, "vout": 0, "sequence": 0xFFFFFFFD, "scriptSig": {"hex": ""}}],
        "vout": [
            {"n": 0, "value": 0.29, "scriptPubKey": {"addresses": ["3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"], "hex": p2sh_spk}},
            {"n": 1, "value": 0.20, "scriptPubKey": {"address": genesis_addr, "hex": spk}},
        ],
    }
    tx_rec = normalize_rpc_tx(raw_tx, block_height=800_000, prevout_lookup=lambda _t, idx: raw_prev["vout"][idx])
    assert tx_rec.outputs[0].value == 29_000_000
    assert tx_rec.outputs[1].value == 20_000_000
    assert tx_rec.inputs[0].value == 50_000_000
    assert tx_rec.fee == 1_000_000


def test_electrum_client_loopback_oldest_newest_and_rpc_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    target_addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    spk = address_to_scriptpubkey_hex(target_addr)

    # 20 txs across heights 100..119 (oldest cb_0 at height 100, newest sp_19 at height 119)
    hist_items = [{"tx_hash": f"tx_{h}", "height": h} for h in range(119, 99, -1)]
    tx_db: dict[str, dict[str, Any]] = {}
    for h in range(100, 120):
        txid = f"tx_{h}"
        if h == 100:
            tx_db[txid] = {
                "txid": txid,
                "version": 1,
                "locktime": 0,
                "size": 150,
                "blocktime": 1_250_000_000 + h * 600,
                "vin": [{"coinbase": "04ffff001d010a", "sequence": 0xFFFFFFFF}],
                "vout": [{"n": 0, "value": 50.0, "scriptPubKey": {"address": target_addr, "hex": spk}}],
            }
        else:
            tx_db[txid] = {
                "txid": txid,
                "version": 1,
                "locktime": 0,
                "size": 200,
                "blocktime": 1_250_000_000 + h * 600,
                "vin": [{"txid": f"tx_{h - 1}", "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}}],
                "vout": [{"n": 0, "value": 49.9, "scriptPubKey": {"address": target_addr, "hex": spk}}],
            }

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    server.settimeout(5.0)
    port = server.getsockname()[1]
    stop_flag = threading.Event()

    def serve() -> None:
        while not stop_flag.is_set():
            try:
                conn, _ = server.accept()
            except OSError:
                break
            conn.settimeout(3.0)
            try:
                buf = b""
                while not stop_flag.is_set():
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        if not line.strip():
                            continue
                        req = json.loads(line.decode("utf-8"))
                        method = req["method"]
                        params = req.get("params") or []
                        if method == "server.version":
                            res: Any = ["MockElectrum", "1.4"]
                        elif method == "blockchain.scripthash.get_history":
                            res = hist_items
                        elif method == "blockchain.transaction.get":
                            res = tx_db.get(params[0], {})
                        else:
                            res = None
                        resp = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}) + "\n"
                        conn.sendall(resp.encode("utf-8"))
            except OSError:
                pass
            finally:
                conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()

    # Poison HTTP REST endpoints during Electrum run
    def fail_http(self: Any, url: str, timeout: int = 15) -> _FakeResponse:
        raise AssertionError(f"Unexpected REST call to {url} while Electrum backend active")

    monkeypatch.setattr(requests.Session, "get", fail_http)

    try:
        with ForensicCache(":memory:") as cache:
            fetcher = BitcoinFetcher(
                cache=cache,
                max_blocks=2,
                max_txs=6,
                electrum_url=f"tcp://127.0.0.1:{port}",
            )
            try:
                tot, txs, notes = fetcher._fetch_electrum_address_txs(target_addr)
                assert tot == 20
                assert len(txs) == 6
                heights = sorted(tx.block_height for tx in txs if tx.block_height is not None)
                assert heights == [100, 101, 102, 117, 118, 119]
                assert any("preserved oldest and newest" in n for n in notes)
                assert txs[0].is_coinbase is True
            finally:
                fetcher.close()
    finally:
        stop_flag.set()
        server.close()
        t.join(timeout=2.0)

    # Mocked BitcoinRpcClient + Custom Esplora URL test
    rpc_calls: list[tuple[str, str, Any]] = []

    def fake_rpc_post(self: Any, url: str, json: dict[str, Any] | None = None, timeout: int = 20) -> _FakeResponse:
        assert self.auth == ("alice", "secret")
        assert url == "http://127.0.0.1:8332/"
        method = (json or {}).get("method", "")
        params = (json or {}).get("params", [])
        rpc_calls.append((method, url, params))
        if method == "getblockhash":
            return _FakeResponse(200, {"result": f"hash_{params[0]}", "error": None})
        if method == "getblock":
            return _FakeResponse(
                200,
                {
                    "result": {
                        "hash": params[0],
                        "height": 9,
                        "version": 1,
                        "time": 1_231_470_000,
                        "mediantime": 1_231_469_100,
                        "nonce": 25,
                        "bits": "1d00ffff",
                        "difficulty": 1.0,
                        "nTx": 1,
                        "size": 215,
                        "weight": 860,
                        "merkleroot": "mrk_9",
                        "previousblockhash": "hash_8",
                        "tx": [
                            {
                                "txid": "mrk_9",
                                "version": 1,
                                "locktime": 0,
                                "vin": [{"coinbase": "04ffff001d0134", "sequence": 0xFFFFFFFF}],
                                "vout": [{"value": 50.0, "scriptPubKey": {"address": "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", "hex": "41" + "04" * 64 + "ac"}}],
                            }
                        ],
                    },
                    "error": None,
                },
            )
        if method == "getblockheader":
            return _FakeResponse(
                200,
                {
                    "result": {
                        "hash": "hash_8",
                        "height": 8,
                        "version": 1,
                        "time": 1_231_469_400,
                        "mediantime": 1_231_468_500,
                        "nonce": 21,
                        "bits": "1d00ffff",
                        "difficulty": 1.0,
                        "nTx": 1,
                        "size": 215,
                        "weight": 860,
                        "merkleroot": "mrk_8",
                    },
                    "error": None,
                },
            )
        return _FakeResponse(404, {"result": None, "error": "unknown"})

    custom_esplora_hits: list[str] = []

    def fake_esplora_get(self: Any, url: str, timeout: int = 15) -> _FakeResponse:
        assert url.startswith("https://my-esplora.local/api/")
        custom_esplora_hits.append(url)
        if url.endswith("/address/bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"):
            return _FakeResponse(200, {"chain_stats": {"tx_count": 0}, "mempool_stats": {"tx_count": 0}})
        if url.endswith("/address/bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4/txs"):
            return _FakeResponse(200, [])
        return _FakeResponse(404, None, "not found")

    monkeypatch.setattr(requests.Session, "post", fake_rpc_post)
    monkeypatch.setattr(requests.Session, "get", fake_esplora_get)

    with ForensicCache(":memory:") as cache:
        rpc_fetcher = BitcoinFetcher(cache=cache, rpc_url="http://alice:secret@127.0.0.1:8332")
        try:
            blk = rpc_fetcher.build_block_record(height=9)
            assert blk.height == 9 and blk.coinbase.extra_nonce_int == 52
            assert blk.prev_block_timestamp == 1_231_469_400
            assert blk.payout_addresses == ["12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"]
        finally:
            rpc_fetcher.close()

        esp_fetcher = BitcoinFetcher(cache=cache, esplora_url="https://my-esplora.local/api")
        try:
            prof = esp_fetcher.fetch_target("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
            assert prof.total_tx_count == 0
            assert len(custom_esplora_hits) == 2
        finally:
            esp_fetcher.close()


def test_era_index_resumable_ingest_zero_api_neighbors_and_slope_discovery(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("miner_forensics.fetcher.time.sleep", lambda _: None)
    base_ts = 1_231_470_000
    blocks_src: dict[int, tuple[int, int, str]] = {}
    for h in range(1, 26):
        if 2 <= h <= 13:
            blocks_src[h] = (25, 10 + (h - 2) * 2, f"1Patoshi_{h}")
        else:
            blocks_src[h] = (140 + (h % 5), 500 + h * 15, f"1Other_{h}")

    http_calls: list[str] = []

    def fake_get(self: Any, url: str, timeout: int = 15) -> _FakeResponse:
        http_calls.append(url)
        if "/blocks/" in url:
            top = int(url.rsplit("/", 1)[-1])
            return _FakeResponse(
                200,
                [
                    _esplora_hdr(h, base_ts + h * 600, nonce=blocks_src[h][0])
                    for h in range(top, max(0, top - 10), -1)
                    if h in blocks_src
                ],
            )
        if "/block-height/" in url:
            h = int(url.rsplit("/", 1)[-1])
            return _FakeResponse(200, None, f"bhash_{h}")
        if "/block/bhash_" in url:
            h = int(url.rsplit("bhash_", 1)[-1])
            return _FakeResponse(200, _esplora_hdr(h, base_ts + h * 600, nonce=blocks_src[h][0]))
        if "/tx/mrk_" in url:
            h = int(url.rsplit("mrk_", 1)[-1])
            return _FakeResponse(200, _esplora_cb(h, blocks_src[h][1], blocks_src[h][2]))
        return _FakeResponse(404, None, "not found")

    monkeypatch.setattr(requests.Session, "get", fake_get)

    db_path = tmp_path / "test_era.sqlite"
    with EraIndex(db_path) as era_idx:
        with ForensicCache(":memory:") as cache:
            f = BitcoinFetcher(cache=cache, era_index=era_idx, max_workers=2)
            try:
                res1 = era_idx.index_height_range(f, 1, 10, batch_size=4)
                assert res1["newly_indexed"] == 10 and res1["already_indexed"] == 0
                assert era_idx.find_missing_heights(1, 25) == list(range(11, 26))

                # Resumable ingest picks up only 11..25
                res2 = era_idx.index_height_range(f, 1, 25, batch_size=5)
                assert res2["already_indexed"] == 10 and res2["newly_indexed"] == 15
            finally:
                f.close()

        st = era_idx.stats()
        assert st["total_blocks"] == 25
        assert st["patoshi_lsb_blocks"] == 12
        assert era_idx.get_heights_by_payout("1Patoshi_9") == [9]

        # Local RANSAC slope discovery recovers tracks #2..#13 and sibling payout addresses
        slope = era_idx.discover_same_slope_blocks(9, window=20)
        assert slope["matched_track"] is not None
        assert slope["matched_track"]["heights"] == list(range(2, 14))
        sib_addrs = {addr for s in slope["sibling_blocks"] for addr in s["payout_addresses"]}
        assert {"1Patoshi_9", "1Patoshi_10"}.issubset(sib_addrs)

        # Poison ALL HTTP calls -> EraIndex serves blocks & neighbor cloud with ZERO network calls
        def poison_get(self: Any, url: str, timeout: int = 15) -> _FakeResponse:
            raise AssertionError(f"Expected 0 HTTP requests, but called {url}")

        monkeypatch.setattr(requests.Session, "get", poison_get)
        with ForensicCache(":memory:") as empty_cache:
            offline_fetcher = BitcoinFetcher(cache=empty_cache, era_index=era_idx)
            try:
                b9 = offline_fetcher.build_block_record(height=9)
                assert b9.height == 9 and b9.prev_block_timestamp == base_ts + 8 * 600
                nbrs = offline_fetcher.fetch_neighbor_window([9], window=8)
                assert [n.height for n in nbrs] == list(range(1, 18))
            finally:
                offline_fetcher.close()


def test_dust_aware_hub_guard_rescues_dusted_wallet_and_blocks_real_hub(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("miner_forensics.fetcher.time.sleep", lambda _: None)
    src = "1SrcWallet"
    dusted_priv = "1DustedPrivate"
    real_med_hub = "1MediumRealHub"
    giant_exch = "1GiantExchange"

    fetched_tx_endpoints: list[str] = []

    def fake_get(self: Any, url: str, timeout: int = 15) -> _FakeResponse:
        if url == f"https://blockstream.info/api/address/{dusted_priv}":
            return _FakeResponse(200, {"chain_stats": {"tx_count": 85}, "mempool_stats": {"tx_count": 0}})
        if url == f"https://blockstream.info/api/address/{real_med_hub}":
            return _FakeResponse(200, {"chain_stats": {"tx_count": 45}, "mempool_stats": {"tx_count": 0}})
        if url == f"https://blockstream.info/api/address/{giant_exch}":
            return _FakeResponse(200, {"chain_stats": {"tx_count": 500}, "mempool_stats": {"tx_count": 0}})
        if url == f"https://blockstream.info/api/address/{dusted_priv}/txs":
            fetched_tx_endpoints.append(url)
            txs = [
                {
                    "txid": f"dust_{i:02d}",
                    "version": 1,
                    "locktime": 0,
                    "status": {"confirmed": True, "block_height": 700_000 + i, "block_time": 1_650_000_000 + i},
                    "vin": [{"txid": f"spam_{i}", "vout": 0, "is_coinbase": False, "sequence": 0xFFFFFFFF, "prevout": {"scriptpubkey_address": f"1Spammer{i}", "value": 1000, "scriptpubkey_type": "p2pkh"}}],
                    "vout": [{"scriptpubkey_address": dusted_priv, "value": 546, "scriptpubkey_type": "p2pkh", "scriptpubkey": "76a914" + "11" * 20 + "88ac"}],
                }
                for i in range(82)
            ] + [
                {
                    "txid": f"real_{k}",
                    "version": 1,
                    "locktime": 0,
                    "status": {"confirmed": True, "block_height": 700_200 + k, "block_time": 1_650_100_000 + k},
                    "vin": [{"txid": f"utxo_{k}", "vout": 0, "is_coinbase": False, "sequence": 0xFFFFFFFF, "prevout": {"scriptpubkey_address": dusted_priv, "value": 5_000_000, "scriptpubkey_type": "p2pkh"}}],
                    "vout": [{"scriptpubkey_address": "1ColdVaultSink", "value": 4_900_000, "scriptpubkey_type": "p2pkh", "scriptpubkey": "76a914" + "22" * 20 + "88ac"}],
                }
                for k in range(3)
            ]
            return _FakeResponse(200, txs)
        if url == f"https://blockstream.info/api/address/{real_med_hub}/txs":
            fetched_tx_endpoints.append(url)
            txs = [
                {
                    "txid": f"med_{k}",
                    "version": 1,
                    "locktime": 0,
                    "status": {"confirmed": True, "block_height": 710_000 + k, "block_time": 1_660_000_000 + k},
                    "vin": [{"txid": f"mu_{k}", "vout": 0, "is_coinbase": False, "sequence": 0xFFFFFFFF, "prevout": {"scriptpubkey_address": real_med_hub, "value": 2_000_000, "scriptpubkey_type": "p2pkh"}}],
                    "vout": [{"scriptpubkey_address": f"1Cust{k}", "value": 1_900_000, "scriptpubkey_type": "p2pkh", "scriptpubkey": "76a914" + "33" * 20 + "88ac"}],
                }
                for k in range(30)
            ]
            return _FakeResponse(200, txs)
        if url.startswith(f"https://blockstream.info/api/address/{dusted_priv}/txs/chain/"):
            return _FakeResponse(200, [])
        if url.startswith(f"https://blockstream.info/api/address/{real_med_hub}/txs/chain/"):
            return _FakeResponse(200, [])
        if url.startswith(f"https://blockstream.info/api/address/{giant_exch}/txs"):
            fetched_tx_endpoints.append(url)
            return _FakeResponse(200, [])
        if url == "https://blockstream.info/api/address/1ColdVaultSink":
            return _FakeResponse(200, {"chain_stats": {"tx_count": 2}, "mempool_stats": {"tx_count": 0}})
        return _FakeResponse(404, None, "not found")

    monkeypatch.setattr(requests.Session, "get", fake_get)

    src_txs = [
        TxRecord("t1", 1, 0, 200, 800, 1000, True, 699_000, "bh", 1_649_000_000, False, [TxInput("a", 0, src, 6_000_000, False, 0xFFFFFFFF)], [TxOutput(0, dusted_priv, 5_900_000, "p2pkh", "76a914" + "11" * 20 + "88ac")]),
        TxRecord("t2", 1, 0, 200, 800, 1000, True, 699_001, "bh", 1_649_000_600, False, [TxInput("b", 0, src, 4_000_000, False, 0xFFFFFFFF)], [TxOutput(0, real_med_hub, 3_900_000, "p2pkh", "76a914" + "22" * 20 + "88ac")]),
        TxRecord("t3", 1, 0, 200, 800, 1000, True, 699_002, "bh", 1_649_001_200, False, [TxInput("c", 0, src, 3_000_000, False, 0xFFFFFFFF)], [TxOutput(0, giant_exch, 2_900_000, "p2pkh", "76a914" + "33" * 20 + "88ac")]),
    ]

    with ForensicCache(":memory:") as cache:
        fetcher = BitcoinFetcher(cache=cache, max_txs=250, esplora_url="https://blockstream.info/api")
        try:
            h1 = fetcher.fetch_hop1_profiles(src, src_txs, max_candidates=5, max_hub_txs=10, hard_hub_txs=200)
            # Dusted private wallet (82 dust + 3 real = 85 raw, 3 non-dust <= 10) is RESCUED
            assert h1[dusted_priv]["hub_blocked"] is False
            assert h1[dusted_priv]["dust_rescued"] is True
            assert h1[dusted_priv]["non_dust_tx_count"] == 3
            assert h1[dusted_priv]["outgoing_txs"]
            # Real 30-non-dust hub and >200 exchange are both blocked; >200 exchange never fetches txs
            assert h1[real_med_hub]["hub_blocked"] is True
            assert h1[giant_exch]["hub_blocked"] is True
            assert not any(giant_exch in u for u in fetched_tx_endpoints)
        finally:
            fetcher.close()


def _make_chain_tx(txid: str, height: int, src: str, dst: str, val: int = 5_000_000) -> TxRecord:
    return TxRecord(
        txid=txid,
        version=1,
        locktime=0,
        size=200,
        weight=800,
        fee=1000,
        confirmed=True,
        block_height=height,
        block_hash=f"bh_{height}",
        block_time=1_600_000_000 + height * 600,
        is_coinbase=False,
        inputs=[TxInput("p_" + txid, 0, src, val + 1000, False, 0xFFFFFFFF)],
        outputs=[TxOutput(0, dst, val, "p2pkh", "76a914" + "aa" * 20 + "88ac")],
    )


def test_bidirectional_4hop_meet_in_the_middle_paths_and_ancestors(monkeypatch: pytest.MonkeyPatch) -> None:
    # Ledger graph:
    # 1. 4-hop transfer: 1Alpha -> 1H1 -> 1Mid -> 1H2 -> 1Beta
    # 2. 3-hop transfer: 1Alpha -> 1H1 -> 1Mid -> 1Gamma (Wait: 1Mid -> 1Gamma makes 3 hops!)
    # 3. 4-hop forward sweep sink: 1Delta -> 1D1 -> 1ColdSink and 1Alpha -> 1H1 -> 1Mid -> ... also let 1H1 -> 1ColdSink
    # 4. 4-hop backward shared ancestor: 1RootAnc -> 1R1 -> 1Alpha and 1RootAnc -> 1R2 -> 1Eps
    # 5. Blocked Exchange Midpoint: 1HubSrc -> 1HS1 -> 1BinanceMid -> 1HS2 -> 1HubDst
    ledger: dict[str, tuple[int, list[TxRecord]]] = {
        "1Alpha": (
            2,
            [
                _make_chain_tx("tx_r1_a", 500_001, "1R1", "1Alpha"),
                _make_chain_tx("tx_a_h1", 500_010, "1Alpha", "1H1", 8_000_000),
            ],
        ),
        "1H1": (
            3,
            [
                _make_chain_tx("tx_a_h1", 500_010, "1Alpha", "1H1", 8_000_000),
                _make_chain_tx("tx_h1_mid", 500_020, "1H1", "1Mid", 7_000_000),
                _make_chain_tx("tx_h1_sink", 500_021, "1H1", "1ColdSink", 900_000),
            ],
        ),
        "1Mid": (
            3,
            [
                _make_chain_tx("tx_h1_mid", 500_020, "1H1", "1Mid", 7_000_000),
                _make_chain_tx("tx_mid_h2", 500_030, "1Mid", "1H2", 5_000_000),
                _make_chain_tx("tx_mid_gam", 500_031, "1Mid", "1Gamma", 1_900_000),
            ],
        ),
        "1H2": (
            2,
            [
                _make_chain_tx("tx_mid_h2", 500_030, "1Mid", "1H2", 5_000_000),
                _make_chain_tx("tx_h2_b", 500_040, "1H2", "1Beta", 4_900_000),
            ],
        ),
        "1Beta": (1, [_make_chain_tx("tx_h2_b", 500_040, "1H2", "1Beta", 4_900_000)]),
        "1Gamma": (1, [_make_chain_tx("tx_mid_gam", 500_031, "1Mid", "1Gamma", 1_900_000)]),
        "1Delta": (1, [_make_chain_tx("tx_d_d1", 500_050, "1Delta", "1D1", 3_000_000)]),
        "1D1": (
            2,
            [
                _make_chain_tx("tx_d_d1", 500_050, "1Delta", "1D1", 3_000_000),
                _make_chain_tx("tx_d1_sink", 500_055, "1D1", "1ColdSink", 2_900_000),
            ],
        ),
        "1ColdSink": (
            2,
            [
                _make_chain_tx("tx_h1_sink", 500_021, "1H1", "1ColdSink", 900_000),
                _make_chain_tx("tx_d1_sink", 500_055, "1D1", "1ColdSink", 2_900_000),
            ],
        ),
        "1R1": (
            2,
            [
                _make_chain_tx("tx_root_r1", 500_000, "1RootAnc", "1R1", 9_000_000),
                _make_chain_tx("tx_r1_a", 500_001, "1R1", "1Alpha", 8_900_000),
            ],
        ),
        "1RootAnc": (
            2,
            [
                _make_chain_tx("tx_root_r1", 500_000, "1RootAnc", "1R1", 9_000_000),
                _make_chain_tx("tx_root_r2", 500_002, "1RootAnc", "1R2", 9_000_000),
            ],
        ),
        "1R2": (
            2,
            [
                _make_chain_tx("tx_root_r2", 500_002, "1RootAnc", "1R2", 9_000_000),
                _make_chain_tx("tx_r2_e", 500_003, "1R2", "1Eps", 8_900_000),
            ],
        ),
        "1Eps": (1, [_make_chain_tx("tx_r2_e", 500_003, "1R2", "1Eps", 8_900_000)]),
        "1HubSrc": (1, [_make_chain_tx("tx_hs1", 500_100, "1HubSrc", "1HS1", 5_000_000)]),
        "1HS1": (
            2,
            [
                _make_chain_tx("tx_hs1", 500_100, "1HubSrc", "1HS1", 5_000_000),
                _make_chain_tx("tx_hs1_bin", 500_101, "1HS1", "1BinanceMid", 4_900_000),
            ],
        ),
        "1BinanceMid": (500, []),
        "1HS2": (
            2,
            [
                _make_chain_tx("tx_bin_hs2", 500_102, "1BinanceMid", "1HS2", 4_900_000),
                _make_chain_tx("tx_hs2_dst", 500_103, "1HS2", "1HubDst", 4_800_000),
            ],
        ),
        "1HubDst": (1, [_make_chain_tx("tx_hs2_dst", 500_103, "1HS2", "1HubDst", 4_800_000)]),
    }

    with ForensicCache(":memory:") as cache:
        fetcher = BitcoinFetcher(cache=cache)
        monkeypatch.setattr(fetcher, "_fetch_address_tx_count", lambda addr: ledger.get(addr, (0, []))[0])
        monkeypatch.setattr(fetcher, "_fetch_address_txs_for_hop", lambda addr: ledger.get(addr, (0, [])))

        def _build_prof(addr: str) -> WalletProfile:
            tot, txs = ledger[addr]
            h1 = fetcher.fetch_hop1_profiles(addr, txs)
            hg = fetcher.fetch_bidirectional_hop_graph(addr, txs, trace_hops=4, hop1_profiles=h1)
            return WalletProfile(
                target_id=addr,
                address_type="p2pkh_or_p2pk",
                total_tx_count=tot,
                mined_blocks=[],
                txs=txs,
                hop1_profiles=h1,
                hop_graph=hg,
            )

        w_alpha = _build_prof("1Alpha")
        w_beta = _build_prof("1Beta")
        w_gamma = _build_prof("1Gamma")
        w_delta = _build_prof("1Delta")
        w_eps = _build_prof("1Eps")
        w_hub_src = _build_prof("1HubSrc")
        w_hub_dst = _build_prof("1HubDst")
        fetcher.close()

    # 1. 4-hop direct transfer path (1Alpha -> 1H1 -> 1Mid -> 1H2 -> 1Beta)
    sig_4h = analyze_peel_chain_2hop(w_alpha, w_beta)
    assert sig_4h.score == 78.0
    assert sig_4h.evidence["multihop_paths"][0] == "4h: 1Alpha -> 1H1 -> 1Mid -> 1H2 -> 1Beta"
    pair_4h = score_pair(w_alpha, w_beta)
    assert pair_4h.overall_score >= 75.0

    # 2. 3-hop direct transfer path (1Alpha -> 1H1 -> 1Mid -> 1Gamma)
    sig_3h = analyze_peel_chain_2hop(w_alpha, w_gamma)
    assert sig_3h.score == 82.0
    assert sig_3h.evidence["multihop_paths"][0] == "3h: 1Alpha -> 1H1 -> 1Mid -> 1Gamma"

    # 3. Forward convergence on shared low-degree sink (1ColdSink)
    sig_conv = analyze_peel_chain_2hop(w_alpha, w_delta)
    assert sig_conv.score == 80.0
    assert any("1ColdSink" in s for s in sig_conv.evidence["multihop_forward_convergence"])

    # 4. Shared backward ancestor (1RootAnc) -> 68.0 low confidence, capped below strong cluster threshold
    sig_anc = analyze_peel_chain_2hop(w_alpha, w_eps)
    assert sig_anc.score == 68.0 and sig_anc.confidence == "low"
    assert "shared pool or exchange" in sig_anc.summary
    assert any("1RootAnc" in s for s in sig_anc.evidence["multihop_shared_ancestors"])
    pair_anc = score_pair(w_alpha, w_eps)
    assert pair_anc.overall_score <= 55.0

    # 5. Exchange hub midpoint blocked -> zero false multi-hop link
    sig_hub = analyze_peel_chain_2hop(w_hub_src, w_hub_dst)
    assert sig_hub.score is None
    assert "1BinanceMid" in (sig_hub.evidence["hubs_blocked_a"] + sig_hub.evidence["hubs_blocked_b"])


def test_cli_tier1_flags_and_index_era_subcommand(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("miner_forensics.fetcher.time.sleep", lambda _: None)
    idx_db = tmp_path / "cli_era.sqlite"

    # index-era without action fails cleanly with exit 2
    assert cli.main(["index-era", "--era-index", str(idx_db)]) == 2

    base_ts = 1_231_470_000
    seen_urls: list[str] = []

    def fake_get(self: Any, url: str, timeout: int = 15) -> _FakeResponse:
        seen_urls.append(url)
        assert url.startswith("https://custom-esp.local/api/")
        if "/blocks/" in url:
            top = int(url.rsplit("/", 1)[-1])
            return _FakeResponse(
                200,
                [_esplora_hdr(h, base_ts + h * 600, nonce=25) for h in range(top, max(0, top - 10), -1) if 1 <= h <= 5],
            )
        if "/block-height/" in url:
            h = int(url.rsplit("/", 1)[-1])
            return _FakeResponse(200, None, f"bhash_{h}")
        if "/block/bhash_" in url:
            h = int(url.rsplit("bhash_", 1)[-1])
            return _FakeResponse(200, _esplora_hdr(h, base_ts + h * 600, nonce=25))
        if "/tx/mrk_" in url:
            h = int(url.rsplit("mrk_", 1)[-1])
            return _FakeResponse(200, _esplora_cb(h, 10 + (h - 1) * 2, f"1CliMiner{h}"))
        return _FakeResponse(404, None, "not found")

    monkeypatch.setattr(requests.Session, "get", fake_get)

    rc_idx = cli.main([
        "index-era",
        "--era-index",
        str(idx_db),
        "--start",
        "1",
        "--end",
        "5",
        "--esplora-url",
        "https://custom-esp.local/api",
        "--no-cache",
    ])
    assert rc_idx == 0
    out_idx = json.loads(capsys.readouterr().out)
    assert out_idx["index_result"]["newly_indexed"] == 5
    assert out_idx["stats"]["total_blocks"] == 5

    assert cli.main(["index-era", "--era-index", str(idx_db), "--status"]) == 0
    out_status = json.loads(capsys.readouterr().out)
    assert out_status["total_blocks"] == 5

    assert cli.main(["index-era", "--era-index", str(idx_db), "--find-slope", "3", "--window", "10"]) == 0
    out_slope = json.loads(capsys.readouterr().out)
    assert out_slope["matched_track"]["heights"] == [1, 2, 3, 4, 5]

    # Verify analyze accepts --trace-hops 4 + --esplora-url + --era-index cleanly
    recorded: list[tuple[str, int, bool, int]] = []

    def fake_fetch_target(
        self: Any,
        target: str,
        neighbor_window: int = 0,
        check_forks: bool = False,
        trace_hops: int = 1,
    ) -> WalletProfile:
        recorded.append((target, neighbor_window, check_forks, trace_hops))
        h = 1 if target.startswith("12cb") else 2
        return WalletProfile(
            target_id=target,
            address_type="p2pkh_or_p2pk",
            total_tx_count=1,
            mined_blocks=[_make_block_record(h, base_ts + h * 600, 25, 10 + h * 2, target)],
            txs=[],
        )

    monkeypatch.setattr(BitcoinFetcher, "fetch_target", fake_fetch_target)
    rc_an = cli.main([
        "analyze",
        "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S",
        "15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy",
        "--trace-hops",
        "4",
        "--esplora-url",
        "https://custom-esp.local/api",
        "--era-index",
        str(idx_db),
        "--no-cache",
    ])
    assert rc_an == 0
    assert [c[3] for c in recorded] == [4, 4]


def test_p2pk_derivation_ripemd160_and_haskoin_btc_failover(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("miner_forensics.fetcher.time.sleep", lambda _: None)

    # 1. Pure-Python RIPEMD-160 & P2PK address derivation on Genesis Block 0 and Block 9
    for sample in (b"", b"abc", b"MinerDNA-Bitcoin-Forensics"):
        assert _pure_ripemd160(sample) == hashlib.new("ripemd160", sample).digest()

    gen_spk = (
        "4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb"
        "649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac"
    )
    b9_spk = (
        "410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5c"
        "b2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac"
    )
    comp_p2pk = "2102" + ("11" * 32) + "ac"
    assert derive_p2pk_address(gen_spk) == "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    assert derive_p2pk_address(b9_spk) == "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"
    assert derive_p2pk_address(comp_p2pk) is not None and derive_p2pk_address(comp_p2pk).startswith("1")
    assert len(hash160(b"test")) == 20
    assert derive_p2pk_address("76a914" + ("00" * 20) + "88ac") is None
    assert derive_p2pk_address("41zz" + ("00" * 64) + "ac") is None

    # 2. Haskoin BTC normalizer derives P2PK address when `address` is null
    norm_hk = _normalize_haskoin_btc_tx(
        {
            "txid": "0437cd7f8525ceed2324359c2d0ba26006d92d856a9c20fa0241106ee5a597c9",
            "version": 1,
            "locktime": 0,
            "size": 134,
            "weight": 536,
            "fee": 0,
            "time": 1231473279,
            "block": {"height": 9},
            "inputs": [{"coinbase": True, "sigscript": "04ffff001d0134", "sequence": 0xFFFFFFFF}],
            "outputs": [{"address": None, "pkscript": b9_spk, "value": 5_000_000_000}],
        }
    )
    assert norm_hk.is_coinbase and norm_hk.block_height == 9
    assert norm_hk.outputs[0].address == "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"
    assert norm_hk.outputs[0].scriptpubkey_type == "p2pk"

    # 3. blockchain.info 429 on 12cbQLT... fails over cleanly to Haskoin BTC (preserving Block 9 coinbase)
    b9_addr = "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"
    partial_addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"

    def fake_get(self: Any, url: str, timeout: int = 15) -> _FakeResponse:
        if url.startswith(f"{BLOCKCHAIN_INFO_API}/rawaddr/{b9_addr}"):
            return _FakeResponse(429, None, "rate limited")
        if url == f"{HASKOIN_BTC_API}/address/{b9_addr}/balance":
            return _FakeResponse(200, {"address": b9_addr, "txs": 80})
        if url.startswith(f"{HASKOIN_BTC_API}/address/{b9_addr}/transactions/full?limit=50&offset=0"):
            return _FakeResponse(
                200,
                [
                    {
                        "txid": f"recent_{i}",
                        "version": 1,
                        "locktime": 0,
                        "time": 1_700_000_000 - i,
                        "block": {"height": 800_000 - i},
                        "inputs": [{"coinbase": False, "txid": f"in_{i}", "output": 0, "address": "1Spam", "value": 546, "pkscript": ""}],
                        "outputs": [{"address": b9_addr, "pkscript": b9_spk, "value": 546}],
                    }
                    for i in range(5)
                ],
            )
        if url.startswith(f"{HASKOIN_BTC_API}/address/{b9_addr}/transactions/full?limit=50&offset=50"):
            return _FakeResponse(
                200,
                [
                    {
                        "txid": "cb9_tx",
                        "version": 1,
                        "locktime": 0,
                        "time": 1231473279,
                        "block": {"height": 9},
                        "inputs": [{"coinbase": True, "sigscript": "04ffff001d0134", "sequence": 0xFFFFFFFF}],
                        "outputs": [{"address": b9_addr, "pkscript": b9_spk, "value": 5_000_000_000}],
                    }
                ],
            )
        # Esplora block 9 build without P2PK address field -> derived on the fly!
        if url == f"{BLOCKSTREAM_API}/block-height/9":
            return _FakeResponse(200, None, "bhash_9")
        if url == f"{BLOCKSTREAM_API}/block/bhash_9":
            return _FakeResponse(200, _esplora_hdr(9, 1231473279, nonce=40))
        if url == f"{BLOCKSTREAM_API}/block/bhash_8":
            return _FakeResponse(200, _esplora_hdr(8, 1231472743, nonce=28))
        if url == f"{BLOCKSTREAM_API}/tx/mrk_9":
            cb = _esplora_cb(9, 52, "")
            cb["vout"][0]["scriptpubkey_address"] = None
            cb["vout"][0]["scriptpubkey"] = b9_spk
            return _FakeResponse(200, cb)

        # Partial mid-page 429 on legacy endpoint still preserves page 0 + oldest page
        if url == f"{BLOCKCHAIN_INFO_API}/rawaddr/{partial_addr}?limit=50&offset=0":
            return _FakeResponse(
                200,
                {
                    "n_tx": 160,
                    "txs": [{"hash": f"p0_{i}", "ver": 1, "lock_time": 0, "block_height": 700_000, "time": 1650000000, "inputs": [{"prev_out": {"tx_index": 1, "n": 0, "addr": "1D", "value": 1000}}], "out": [{"addr": partial_addr, "value": 546, "script": ""}]} for i in range(50)],
                },
            )
        if url == f"{BLOCKCHAIN_INFO_API}/rawaddr/{partial_addr}?limit=50&offset=110":
            return _FakeResponse(
                200,
                {
                    "n_tx": 160,
                    "txs": [{"hash": "oldest_cb", "ver": 1, "lock_time": 0, "block_height": 1, "time": 1231469000, "inputs": [{"prev_out": None, "script": "04ffff001d0101", "sequence": 0xFFFFFFFF}], "out": [{"addr": partial_addr, "value": 5_000_000_000, "script": gen_spk}]}],
                },
            )
        if url == f"{BLOCKCHAIN_INFO_API}/rawaddr/{partial_addr}?limit=50&offset=50":
            return _FakeResponse(429, None, "mid rate limited")
        return _FakeResponse(404, None, "not found")

    monkeypatch.setattr(requests.Session, "get", fake_get)

    with ForensicCache(":memory:") as cache:
        f = BitcoinFetcher(cache=cache, max_blocks=5, max_txs=250)
        try:
            prof = f.fetch_target(b9_addr)
            assert any("Haskoin BTC" in n for n in prof.notes)
            assert len(prof.mined_blocks) == 1 and prof.mined_blocks[0].height == 9
            assert prof.mined_blocks[0].payout_addresses == [b9_addr]

            tot_p, txs_p, notes_p = f._fetch_legacy_address_txs(partial_addr)
            assert tot_p == 160 and len(txs_p) == 51
            assert any(t.is_coinbase for t in txs_p)
            assert any("pagination stopped early" in n for n in notes_p)
        finally:
            f.close()
