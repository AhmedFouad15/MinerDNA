"""Tests for Phase 2 forensic detectors and explanatory Tufte Marginalia PDF export."""

from __future__ import annotations

from pathlib import Path

import pymupdf

from miner_forensics.analyzer import (
    analyze_crosschain_fork_reuse,
    analyze_dormant_awakening,
    analyze_ecdsa_signatures,
    analyze_neighbor_ransac_cloud,
    analyze_nonce_nibbles,
    analyze_onchain_graph,
)
from miner_forensics.extractor import (
    SECP256K1_HALF_N,
    build_coinbase_info,
    extract_ecdsa_fingerprint,
    extract_nonce_nibbles,
    is_dust_or_spam_tx,
    parse_der_signature,
)
from miner_forensics.models import BlockRecord, TxInput, TxOutput, TxRecord, WalletProfile
from miner_forensics.report import export_pdf
from miner_forensics.scorer import analyze_wallets, score_pair


def _encode_der_scriptsig(r_int: int, s_int: int, sighash: int = 1) -> str:
    def enc_int(v: int) -> bytes:
        raw = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return bytes([0x02, len(raw)]) + raw

    rb = enc_int(r_int)
    sb = enc_int(s_int)
    seq = bytes([0x30, len(rb) + len(sb)]) + rb + sb + bytes([sighash])
    return (bytes([len(seq)]) + seq).hex()


def _make_block(
    height: int,
    timestamp: int,
    nonce: int,
    extra_nonce: int,
    payout: str = "1Miner",
) -> BlockRecord:
    en_bytes = extra_nonce.to_bytes((extra_nonce.bit_length() + 7) // 8 or 1, "little")
    ss = ("04ffff001d" + bytes([len(en_bytes)]).hex() + en_bytes.hex())
    cb = build_coinbase_info(
        {
            "version": 1,
            "locktime": 0,
            "vin": [{"scriptsig": ss, "sequence": 4294967295, "witness": []}],
            "vout": [{"scriptpubkey_type": "p2pk", "scriptpubkey_address": payout, "scriptpubkey": "00"}],
        },
        height=height,
    )
    return BlockRecord(
        block_hash=f"h_{height}",
        height=height,
        version=1,
        timestamp=timestamp,
        mediantime=timestamp - 1000,
        prev_block_timestamp=timestamp - 600,
        nonce=nonce,
        bits=0x1D00FFFF,
        difficulty=1.0,
        tx_count=1,
        size=215,
        weight=860,
        merkle_root=f"m_{height}",
        previousblockhash=f"h_{height - 1}",
        coinbase=cb,
        payout_addresses=[payout],
    )


def test_dust_hygiene_blocks_shared_funder_false_positive() -> None:
    spam_tx_a = TxRecord(
        txid="d1" * 32,
        version=1,
        locktime=0,
        size=200,
        weight=800,
        fee=500,
        confirmed=True,
        block_height=600_000,
        block_hash=None,
        block_time=1570000000,
        is_coinbase=False,
        inputs=[TxInput("0" * 64, 0, "1SpammerDust", 10000, False, 0xFFFFFFFF)],
        outputs=[TxOutput(0, "1EarlyA", 546, "p2pkh", "00")],
    )
    spam_tx_b = TxRecord(
        txid="d2" * 32,
        version=1,
        locktime=0,
        size=200,
        weight=800,
        fee=500,
        confirmed=True,
        block_height=600_001,
        block_hash=None,
        block_time=1570000600,
        is_coinbase=False,
        inputs=[TxInput("0" * 64, 0, "1SpammerDust", 10000, False, 0xFFFFFFFF)],
        outputs=[TxOutput(0, "1EarlyB", 546, "p2pkh", "00")],
    )
    assert is_dust_or_spam_tx(spam_tx_a, "1EarlyA") is True
    assert is_dust_or_spam_tx(spam_tx_b, "1EarlyB") is True

    wa = WalletProfile("1EarlyA", "p2pkh_or_p2pk", 1, txs=[spam_tx_a])
    wb = WalletProfile("1EarlyB", "p2pkh_or_p2pk", 1, txs=[spam_tx_b])
    sig = analyze_onchain_graph(wa, wb)
    assert sig.score is None
    assert sig.evidence["filtered_dust_txs_a"] == 1
    assert sig.evidence["filtered_dust_txs_b"] == 1

    # Legitimate non-dust shared funder still registers
    real_a = TxRecord(
        txid="r1" * 32,
        version=1,
        locktime=0,
        size=200,
        weight=800,
        fee=500,
        confirmed=True,
        block_height=600_002,
        block_hash=None,
        block_time=1570001000,
        is_coinbase=False,
        inputs=[TxInput("0" * 64, 0, "1RealFunder", 500_000, False, 0xFFFFFFFF)],
        outputs=[TxOutput(0, "1EarlyA", 200_000, "p2pkh", "00")],
    )
    real_b = TxRecord(
        txid="r2" * 32,
        version=1,
        locktime=0,
        size=200,
        weight=800,
        fee=500,
        confirmed=True,
        block_height=600_003,
        block_hash=None,
        block_time=1570001500,
        is_coinbase=False,
        inputs=[TxInput("0" * 64, 0, "1RealFunder", 500_000, False, 0xFFFFFFFF)],
        outputs=[TxOutput(0, "1EarlyB", 200_000, "p2pkh", "00")],
    )
    sig_real = analyze_onchain_graph(
        WalletProfile("1EarlyA", "p2pkh_or_p2pk", 1, txs=[real_a]),
        WalletProfile("1EarlyB", "p2pkh_or_p2pk", 1, txs=[real_b]),
    )
    assert sig_real.score == 65.0


def test_nonce_nibbles_z_and_p_anomalies() -> None:
    # In little-endian, 0x05123456 -> hex '56341205' -> penultimate nibble (idx 6) is '0' (Z-anomaly)
    n_info = extract_nonce_nibbles(0x05123456)
    assert n_info["is_z_anomaly"] is True

    z_blocks_a = [_make_block(100 + i, 1232000000 + i * 600, 0x01111180 + i, 10 + i) for i in range(6)]
    z_blocks_b = [_make_block(110 + i, 1232006000 + i * 600, 0x02222290 + i, 20 + i) for i in range(6)]
    non_z_blocks = [_make_block(120 + i, 1232012000 + i * 600, 0xF5111180 + i, 30 + i) for i in range(6)]

    sig_match = analyze_nonce_nibbles(
        WalletProfile("1ZA", "p2pkh_or_p2pk", 6, z_blocks_a),
        WalletProfile("1ZB", "p2pkh_or_p2pk", 6, z_blocks_b),
    )
    assert sig_match.score is not None and sig_match.score >= 80.0

    sig_diff = analyze_nonce_nibbles(
        WalletProfile("1ZA", "p2pkh_or_p2pk", 6, z_blocks_a),
        WalletProfile("1NonZ", "p2pkh_or_p2pk", 6, non_z_blocks),
    )
    assert sig_diff.score is not None and sig_diff.score <= 25.0


def test_ecdsa_der_parser_and_signature_analyzer() -> None:
    # Real Block 9 spend scriptSig from tx f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16
    b9_ss = (
        "47304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220"
        "181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901"
    )
    parsed = parse_der_signature(b9_ss)
    assert parsed is not None
    assert parsed["der_len"] == 70
    assert parsed["r_len"] == 32 and parsed["s_len"] == 32
    assert parsed["is_high_s"] is False
    assert parsed["is_high_r"] is False
    assert parsed["sighash_type"] == 1

    # High-S signature + repeated r collision across two wallets
    shared_r = 123456789012345678901234567890
    high_s = SECP256K1_HALF_N + 42
    ss_col = _encode_der_scriptsig(shared_r, high_s)
    assert parse_der_signature(ss_col)["is_high_s"] is True

    tx_a = TxRecord(
        "s1" * 32, 1, 0, 200, 800, 0, True, 170, None, 1231731000, False,
        inputs=[TxInput("a" * 64, 0, "1SigA", 5000000000, False, 0xFFFFFFFF, scriptsig_hex=ss_col)],
        outputs=[TxOutput(0, "1DestA", 5000000000, "p2pkh", "00")],
    )
    tx_b = TxRecord(
        "s2" * 32, 1, 0, 200, 800, 0, True, 180, None, 1231735000, False,
        inputs=[TxInput("b" * 64, 0, "1SigB", 5000000000, False, 0xFFFFFFFF, scriptsig_hex=ss_col)],
        outputs=[TxOutput(0, "1DestB", 5000000000, "p2pkh", "00")],
    )
    fp_a = extract_ecdsa_fingerprint([tx_a], "1SigA")
    assert fp_a["signer_profile"] == "legacy_openssl_high_s"

    wa = WalletProfile("1SigA", "p2pkh_or_p2pk", 1, txs=[tx_a])
    wb = WalletProfile("1SigB", "p2pkh_or_p2pk", 1, txs=[tx_b])
    sig_ecdsa = analyze_ecdsa_signatures(wa, wb)
    assert sig_ecdsa.score == 96.0
    assert sig_ecdsa.confidence == "high"
    pair = score_pair(wa, wb)
    assert pair.overall_score >= 85.0


def test_dormant_awakening_synchronized_vs_apart() -> None:
    def make_dormant_wallet(addr: str, cb_h: int, cb_t: int, wake_h: int, wake_t: int) -> WalletProfile:
        cb_tx = TxRecord(
            f"cb_{addr}", 1, 0, 134, 536, 0, True, cb_h, None, cb_t, True,
            inputs=[TxInput("0" * 64, 0xFFFFFFFF, None, 0, True, 0xFFFFFFFF)],
            outputs=[TxOutput(0, addr, 5000000000, "p2pk", "00")],
        )
        sp_tx = TxRecord(
            f"sp_{addr}", 2, wake_h, 200, 600, 1000, True, wake_h, None, wake_t, False,
            inputs=[TxInput(f"cb_{addr}", 0, addr, 5000000000, False, 0xFFFFFFFD)],
            outputs=[TxOutput(0, f"bc1qdest_{addr}", 4999999000, "p2wpkh", "0014aa")],
        )
        return WalletProfile(addr, "p2pkh_or_p2pk", 2, txs=[cb_tx, sp_tx])

    wa = make_dormant_wallet("1DormA", 10, 1231473952, 631_058, 1590000000)
    wb = make_dormant_wallet("1DormB", 15, 1231476952, 631_060, 1590001200)
    wc = make_dormant_wallet("1DormC", 20, 1231479952, 720_000, 1645000000)

    sig_sync = analyze_dormant_awakening(wa, wb)
    assert sig_sync.score == 90.0
    assert sig_sync.confidence == "high"

    sig_apart = analyze_dormant_awakening(wa, wc)
    assert sig_apart.score == 25.0


def test_neighbor_ransac_cloud_separates_non_patoshi_slopes() -> None:
    t_base = 1232000000
    # Slope 1 (extraNonce: 10, 12, 14, 16, 18, non-Patoshi LSB=200)
    s1_blocks = [
        _make_block(50 + i * 2, t_base + i * 1000, 0x010101C8, 10 + i * 2, payout=f"1S1_{i}")
        for i in range(5)
    ]
    # Slope 2 concurrent (extraNonce: 100, 106, 112, 118, 124, non-Patoshi LSB=210)
    s2_blocks = [
        _make_block(51 + i * 2, t_base + 500 + i * 1000, 0x020202D2, 100 + i * 6, payout=f"1S2_{i}")
        for i in range(5)
    ]
    cloud = s1_blocks + s2_blocks

    wa = WalletProfile("1S1_0", "p2pkh_or_p2pk", 1, mined_blocks=[s1_blocks[0]], neighbor_blocks=cloud)
    wb = WalletProfile("1S1_4", "p2pkh_or_p2pk", 1, mined_blocks=[s1_blocks[4]], neighbor_blocks=cloud)
    wc = WalletProfile("1S2_2", "p2pkh_or_p2pk", 1, mined_blocks=[s2_blocks[2]], neighbor_blocks=cloud)

    sig_same = analyze_neighbor_ransac_cloud(wa, wb)
    assert sig_same.score is not None and sig_same.score >= 88.0
    assert sig_same.confidence == "high"

    sig_diff = analyze_neighbor_ransac_cloud(wa, wc)
    assert sig_diff.score is not None and sig_diff.score <= 20.0
    assert sig_diff.confidence == "high"


def test_crosschain_fork_reuse_and_explanatory_pdf_export(tmp_path: Path) -> None:
    wa = WalletProfile(
        "1ForkA",
        "p2pkh_or_p2pk",
        1,
        fork_activity={
            "checked": True,
            "bch": {
                "cashaddr": "bitcoincash:qqaa",
                "post_fork_spend_txids": ["bch_tx_1"],
                "co_input_addresses": [],
                "sweep_destinations": ["bitcoincash:qqsharedsweep"],
                "direct_recipients": ["bitcoincash:qqsharedsweep"],
            },
            "bsv": {"post_fork_spend_txids": [], "sweep_destinations": []},
        },
    )
    wb = WalletProfile(
        "1ForkB",
        "p2pkh_or_p2pk",
        1,
        fork_activity={
            "checked": True,
            "bch": {
                "cashaddr": "bitcoincash:qqbb",
                "post_fork_spend_txids": ["bch_tx_2"],
                "co_input_addresses": [],
                "sweep_destinations": ["bitcoincash:qqsharedsweep"],
                "direct_recipients": ["bitcoincash:qqsharedsweep"],
            },
            "bsv": {"post_fork_spend_txids": [], "sweep_destinations": []},
        },
    )

    sig_fork = analyze_crosschain_fork_reuse(wa, wb)
    assert sig_fork.score == 86.0
    assert sig_fork.confidence == "high"

    report = analyze_wallets([wa, wb])
    assert report.pairs[0].overall_score >= 85.0
    assert report.pairs[0].verdict == "Strongly Linked"

    pdf_out = export_pdf(report, tmp_path / "phase2_report.pdf")
    assert pdf_out.exists()
    doc = pymupdf.open(str(pdf_out))
    assert len(doc) >= 2
    full_text = "\n".join(page.get_text() for page in doc)
    doc.close()

    assert "What it tests:" in full_text
    assert "Why it scored this way:" in full_text
    assert "crosschain_fork_reuse" in full_text
    assert "$" not in full_text
    assert "\\binom" not in full_text
