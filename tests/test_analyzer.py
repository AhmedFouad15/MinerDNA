"""Unit and integration tests for forensic analyzers, scoring, clustering, and reports."""

from __future__ import annotations

import json
from pathlib import Path

from miner_forensics.extractor import build_coinbase_info
from miner_forensics.models import BlockRecord, TxInput, TxOutput, TxRecord, WalletProfile
from miner_forensics.report import export_html, export_json, render_terminal_report
from miner_forensics.scorer import analyze_wallets, score_pair


def _make_block(
    height: int,
    timestamp: int,
    nonce: int,
    version: int,
    scriptsig_hex: str,
    payout_addr: str,
    payout_type: str = "p2pk",
    op_returns: list[str] | None = None,
    tx_count: int = 1,
    weight: int = 860,
) -> BlockRecord:
    vouts = [{"scriptpubkey_type": payout_type, "scriptpubkey_address": payout_addr, "scriptpubkey": "00"}]
    for op_hex in op_returns or []:
        vouts.append({"scriptpubkey_type": "op_return", "scriptpubkey": op_hex})
    cb_info = build_coinbase_info(
        {
            "version": 1,
            "locktime": 0,
            "vin": [{"scriptsig": scriptsig_hex, "sequence": 4294967295, "witness": []}],
            "vout": vouts,
        },
        height=height,
    )
    return BlockRecord(
        block_hash=f"hash_{height}",
        height=height,
        version=version,
        timestamp=timestamp,
        mediantime=timestamp - 1200,
        prev_block_timestamp=timestamp - 600,
        nonce=nonce,
        bits=0x1D00FFFF,
        difficulty=1.0,
        tx_count=tx_count,
        size=weight // 4,
        weight=weight,
        merkle_root=f"merkle_{height}",
        previousblockhash=f"hash_{height - 1}" if height > 0 else None,
        coinbase=cb_info,
        payout_addresses=[payout_addr],
    )


def test_patoshi_same_device_two_wallets_strongly_linked() -> None:
    # Real early Patoshi nonces & extraNonce progression split across two different addresses
    wa = WalletProfile(
        target_id="1PatoshiWalletAAAAAAAAAAAAAAAAAA",
        address_type="p2pkh_or_p2pk",
        total_tx_count=3,
        mined_blocks=[
            _make_block(1, 1231469665, 0x9962E301, 1, "04ffff001d0104", "1PatoshiWalletAAAAAAAAAAAAAAAAAA"),
            _make_block(3, 1231469744, 0x6DEDE005, 1, "04ffff001d010e", "1PatoshiWalletAAAAAAAAAAAAAAAAAA"),
            _make_block(10, 1231473952, 0x65E52D1E, 1, "04ffff001d0136", "1PatoshiWalletAAAAAAAAAAAAAAAAAA"),
        ],
    )
    wb = WalletProfile(
        target_id="1PatoshiWalletBBBBBBBBBBBBBBBBBB",
        address_type="p2pkh_or_p2pk",
        total_tx_count=3,
        mined_blocks=[
            _make_block(2, 1231469700, 0x61BDD208, 1, "04ffff001d010b", "1PatoshiWalletBBBBBBBBBBBBBBBBBB"),
            _make_block(9, 1231473279, 0x534F4028, 1, "04ffff001d0134", "1PatoshiWalletBBBBBBBBBBBBBBBBBB"),
            _make_block(14, 1231474888, 0x24ADCB29, 1, "04ffff001d013e", "1PatoshiWalletBBBBBBBBBBBBBBBBBB"),
        ],
    )

    pair = score_pair(wa, wb)
    assert pair.miner_score is not None and pair.miner_score >= 78.0
    assert pair.overall_score >= 78.0
    assert pair.verdict in ("Strongly Linked", "Probably Linked")

    sig_map = {s.name: s for s in pair.signals}
    assert sig_map["nonce_patterns"].score >= 85.0
    assert sig_map["extranonce_continuity"].score >= 82.0
    assert sig_map["extranonce_continuity"].evidence["estimated_hashrate_mhs"] > 1.0


def test_unrelated_modern_pools_score_low() -> None:
    viabtc_ss = (
        "03a0bb0d162f5669614254432f4d696e6564206279206e6476312f081122334455667788"
    )
    sbi_ss = "03a2bb0d1c2f53424943727970746f2e636f6d20506f6f6c2f0c0102030405060708090a0b0c"

    wa = WalletProfile(
        target_id="1ViaBTCAddr",
        address_type="p2pkh_or_p2pk",
        total_tx_count=2,
        mined_blocks=[
            _make_block(
                900000,
                1749188499,
                0x925FD07A,
                0x20ABA000,
                viabtc_ss,
                "1ViaBTCAddr",
                payout_type="p2pkh",
                op_returns=["6a27737973c2", "6a12455853415401", "6a24aa21a9ed0000"],
                tx_count=1500,
                weight=3130335,
            ),
        ],
    )
    wb = WalletProfile(
        target_id="bc1qSBICryptoAddr",
        address_type="p2wpkh",
        total_tx_count=2,
        mined_blocks=[
            _make_block(
                900002,
                1749189100,
                0x535661E3,
                0x3FFF0004,  # non-BIP320 bit 2 rolled
                sbi_ss,
                "bc1qSBICryptoAddr",
                payout_type="p2wpkh",
                op_returns=["6a24aa21a9ed0000"],
                tx_count=1800,
                weight=3900000,
            ),
        ],
    )

    pair = score_pair(wa, wb)
    assert pair.miner_score is not None and pair.miner_score < 25.0
    assert pair.overall_score < 25.0
    assert pair.verdict == "Independent / Unrelated"


def test_same_public_pool_is_moderate_with_caveat() -> None:
    ant_a = "03a1bb0d154d696e656420627920416e74506f6f6c31080102030405060708"
    ant_b = "03a5bb0d154d696e656420627920416e74506f6f6c3208090a0b0c0d0e0f10"
    wa = WalletProfile(
        target_id="3AntPoolA",
        address_type="p2sh",
        total_tx_count=1,
        mined_blocks=[
            _make_block(900001, 1749188800, 0x3BC83D97, 0x2000E000, ant_a, "3AntPoolA", "p2sh", ["6a24aa21a9ed"])
        ],
    )
    wb = WalletProfile(
        target_id="3AntPoolB",
        address_type="p2sh",
        total_tx_count=1,
        mined_blocks=[
            _make_block(900005, 1749190000, 0x7711AA22, 0x20408000, ant_b, "3AntPoolB", "p2sh", ["6a24aa21a9ed"])
        ],
    )

    pair = score_pair(wa, wb)
    assert 40.0 <= pair.overall_score <= 68.0
    assert any("public pool" in c.lower() for c in pair.caveats)


def test_onchain_cioh_and_coinjoin_guard_and_unrelated() -> None:
    co_spend_tx = TxRecord(
        txid="a" * 64,
        version=2,
        locktime=800000,
        size=250,
        weight=600,
        fee=1200,
        confirmed=True,
        block_height=800001,
        block_hash="b" * 64,
        block_time=1700000000,
        is_coinbase=False,
        inputs=[
            TxInput(txid="1" * 64, vout=0, address="bc1qwalletA", value=50000, is_coinbase=False, sequence=0xFFFFFFFD),
            TxInput(txid="2" * 64, vout=1, address="bc1qwalletB", value=50000, is_coinbase=False, sequence=0xFFFFFFFD),
        ],
        outputs=[
            TxOutput(n=0, address="bc1qsweep", value=98800, scriptpubkey_type="p2wpkh", scriptpubkey_hex="0014aa"),
        ],
    )
    wa = WalletProfile(target_id="bc1qwalletA", address_type="p2wpkh", total_tx_count=1, txs=[co_spend_tx])
    wb = WalletProfile(target_id="bc1qwalletB", address_type="p2wpkh", total_tx_count=1, txs=[co_spend_tx])

    pair = score_pair(wa, wb)
    assert pair.miner_score is None
    assert pair.onchain_score is not None and pair.onchain_score >= 90.0
    assert pair.overall_score >= 90.0
    assert pair.verdict == "Strongly Linked"

    # CoinJoin-like multi-party tx must NOT trigger CIOH
    cj_inputs = [
        TxInput(txid=f"{i:064x}", vout=0, address=f"bc1qcj{i}", value=100000, is_coinbase=False, sequence=0xFFFFFFFD)
        for i in range(12)
    ]
    cj_outputs = [
        TxOutput(n=i, address=f"bc1qout{i}", value=99000, scriptpubkey_type="p2wpkh", scriptpubkey_hex="0014bb")
        for i in range(5)
    ]
    cj_tx = TxRecord(
        txid="c" * 64,
        version=2,
        locktime=0,
        size=1000,
        weight=3000,
        fee=5000,
        confirmed=True,
        block_height=800002,
        block_hash="d" * 64,
        block_time=1700001000,
        is_coinbase=False,
        inputs=cj_inputs,
        outputs=cj_outputs,
    )
    wc1 = WalletProfile(target_id="bc1qcj0", address_type="p2wpkh", total_tx_count=1, txs=[cj_tx])
    wc2 = WalletProfile(target_id="bc1qcj1", address_type="p2wpkh", total_tx_count=1, txs=[cj_tx])
    cj_pair = score_pair(wc1, wc2)
    assert cj_pair.overall_score < 35.0

    # Completely unrelated empty wallets
    w_empty_1 = WalletProfile(target_id="bc1qempty1", address_type="p2wpkh", total_tx_count=0)
    w_empty_2 = WalletProfile(target_id="bc1qempty2", address_type="p2wpkh", total_tx_count=0)
    empty_pair = score_pair(w_empty_1, w_empty_2)
    assert empty_pair.overall_score == 0.0
    assert empty_pair.verdict == "Insufficient / No Link Evidence"


def test_clustering_and_report_exports(tmp_path: Path) -> None:
    wa = WalletProfile(
        target_id="1PatA",
        address_type="p2pkh_or_p2pk",
        total_tx_count=2,
        mined_blocks=[
            _make_block(1, 1231469665, 0x9962E301, 1, "04ffff001d0104", "1PatA"),
            _make_block(10, 1231473952, 0x65E52D1E, 1, "04ffff001d0136", "1PatA"),
        ],
    )
    wb = WalletProfile(
        target_id="1PatB",
        address_type="p2pkh_or_p2pk",
        total_tx_count=2,
        mined_blocks=[
            _make_block(2, 1231469700, 0x61BDD208, 1, "04ffff001d010b", "1PatB"),
            _make_block(9, 1231473279, 0x534F4028, 1, "04ffff001d0134", "1PatB"),
        ],
    )
    wc = WalletProfile(
        target_id="1ModC",
        address_type="p2pkh_or_p2pk",
        total_tx_count=1,
        mined_blocks=[
            _make_block(
                900000,
                1749188499,
                0x925FD07A,
                0x20ABA000,
                "03a0bb0d162f5669614254432f",
                "1ModC",
                payout_type="p2pkh",
                op_returns=["6a24aa21a9ed"],
                tx_count=1500,
                weight=3130335,
            )
        ],
    )

    report = analyze_wallets([wa, wb, wc], cluster_threshold=65.0)
    assert any(set(c) == {"1PatA", "1PatB"} for c in report.clusters)
    assert ["1ModC"] in report.clusters

    term = render_terminal_report(report)
    assert "PAIRWISE FORENSIC CORRELATION" in term
    assert "DETECTED CLUSTERS" in term

    json_file = export_json(report, tmp_path / "out.json")
    loaded = json.loads(json_file.read_text(encoding="utf-8"))
    assert len(loaded["wallets"]) == 3
    assert len(loaded["pairs"]) == 3

    html_file = export_html(report, tmp_path / "out.html")
    html_text = html_file.read_text(encoding="utf-8")
    assert "<svg" in html_text
    assert "Nonce LSB Distribution" in html_text
