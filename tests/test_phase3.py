"""Tests for Phase 3 forensic upgrades (Approaches #3, #9, and #11) and live 2010 calibration."""

from __future__ import annotations

from pathlib import Path

import pymupdf
import pytest

from miner_forensics.analyzer import (
    analyze_circadian_sleep,
    analyze_hardware_generation,
    analyze_peel_chain_2hop,
    analyze_tx_behavior,
)
from miner_forensics.cache import ForensicCache
from miner_forensics.extractor import (
    SECP256K1_HALF_N,
    build_coinbase_info,
    classify_scriptpubkey_hex,
    detect_guarded_change_output,
    extract_circadian_profile,
    extract_nonce_scan_profile,
    extract_tx_fingerprint,
    parse_der_signature,
)
from miner_forensics.fetcher import BitcoinFetcher
from miner_forensics.models import BlockRecord, TxInput, TxOutput, TxRecord, WalletProfile
from miner_forensics.report import export_pdf
from miner_forensics.scorer import analyze_wallets, score_pair


def _make_block(
    height: int,
    timestamp: int,
    nonce: int,
    extra_nonce: int,
    difficulty: float = 1.0,
    payout: str = "1Miner",
) -> BlockRecord:
    en_bytes = extra_nonce.to_bytes((extra_nonce.bit_length() + 7) // 8 or 1, "little")
    ss = "04ffff001d" + bytes([len(en_bytes)]).hex() + en_bytes.hex()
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
        difficulty=difficulty,
        tx_count=1,
        size=215,
        weight=860,
        merkle_root=f"m_{height}",
        previousblockhash=f"h_{height - 1}",
        coinbase=cb,
        payout_addresses=[payout],
    )


def _encode_der_with_pubkey(r_int: int, s_int: int, compressed: bool | None = False) -> str:
    def enc_int(v: int) -> bytes:
        raw = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return bytes([0x02, len(raw)]) + raw

    rb = enc_int(r_int)
    sb = enc_int(s_int)
    sig = bytes([0x30, len(rb) + len(sb)]) + rb + sb + b"\x01"
    out = bytes([len(sig)]) + sig
    if compressed is False:
        pk = b"\x04" + (b"\x11" * 64)
        out += bytes([len(pk)]) + pk
    elif compressed is True:
        pk = b"\x02" + (b"\x22" * 32)
        out += bytes([len(pk)]) + pk
    return out.hex()


def test_hardware_generation_cpu_vs_bytereverse_gpu_and_turnover() -> None:
    t0 = 1274300000
    cpu_nonces_a = [0x01234580, 0x04567890, 0x091122A0, 0x0A3344B0, 0x075566C0, 0x037788D0]
    cpu_nonces_b = [0x022233E0, 0x064455F0, 0x08112288, 0x0B334499, 0x055566AA, 0x0C7788BB]
    gpu_nonces = [0x91223304, 0xA855110B, 0xB4662201, 0xC977330E, 0xD2884407, 0xE599550D]

    blks_cpu_a = [_make_block(56_400 + i, t0 + i * 600, cpu_nonces_a[i], 10 + i, 11.85, "1CpuA") for i in range(6)]
    blks_cpu_b = [_make_block(56_410 + i, t0 + 6000 + i * 600, cpu_nonces_b[i], 20 + i, 11.85, "1CpuB") for i in range(6)]
    blks_gpu = [_make_block(85_000 + i, 1287030000 + i * 600, gpu_nonces[i], 30 + i * 2, 1378.03, "1GpuC") for i in range(6)]
    blks_farm = [_make_block(70_500 + i, 1280190000 + i * 600, 0x71000080 + i, 100 + i * 60, 244.21, "1Farm") for i in range(4)]

    p_cpu = extract_nonce_scan_profile(blks_cpu_a)
    p_gpu = extract_nonce_scan_profile(blks_gpu)
    p_farm = extract_nonce_scan_profile(blks_farm)

    assert p_cpu["hardware_tier"] == "stock_cpu_host_le"
    assert p_gpu["hardware_tier"] == "early_gpu_bytereverse"
    assert p_gpu["patoshi_gap_hits"] >= 1
    assert p_farm["hardware_tier"] == "multi_gpu_farm"
    assert p_farm["implied_mhs"] is not None and p_farm["implied_mhs"] >= 350.0

    sig_diff = analyze_hardware_generation(
        WalletProfile("1CpuA", "p2pkh_or_p2pk", 6, blks_cpu_a),
        WalletProfile("1GpuC", "p2pkh_or_p2pk", 6, blks_gpu),
    )
    assert sig_diff.score is not None and sig_diff.score <= 22.0
    assert sig_diff.confidence == "high"

    sig_same = analyze_hardware_generation(
        WalletProfile("1CpuA", "p2pkh_or_p2pk", 6, blks_cpu_a),
        WalletProfile("1CpuB", "p2pkh_or_p2pk", 6, blks_cpu_b),
    )
    assert sig_same.score == 76.0

    # Small sample guard (< 4 blocks in same era) abstains safely
    sig_small = analyze_hardware_generation(
        WalletProfile("1CpuA2", "p2pkh_or_p2pk", 2, blks_cpu_a[:2]),
        WalletProfile("1CpuB2", "p2pkh_or_p2pk", 2, blks_cpu_b[:2]),
    )
    assert sig_small.score is None


def test_circadian_rayleigh_midnight_wrap_and_satoshi_sleep_gap() -> None:
    day0 = 1262304000  # 2010-01-01 00:00:00 UTC

    def make_spend_wallet(addr: str, hour_offsets: list[float]) -> WalletProfile:
        txs = [
            TxRecord(
                txid=f"{addr}_{i:02d}".ljust(64, "a"),
                version=1,
                locktime=0,
                size=225,
                weight=900,
                fee=0,
                confirmed=True,
                block_height=40_000 + i,
                block_hash=None,
                block_time=int(day0 + i * 86_400 + h * 3600.0),
                is_coinbase=False,
                inputs=[TxInput(f"{i:064x}", 0, addr, 5_000_000_000, False, 0xFFFFFFFF)],
                outputs=[TxOutput(0, f"1Dest_{addr}_{i}", 1_000_000_000, "p2pkh", "76a914" + "00" * 20 + "88ac")],
            )
            for i, h in enumerate(hour_offsets)
        ]
        return WalletProfile(addr, "p2pkh_or_p2pk", len(txs), txs=txs)

    # Wallet A active across 23:20..23:55 UTC, Wallet B active across 00:05..00:50 UTC
    hours_a = [23.35 + (i % 4) * 0.14 for i in range(12)]
    hours_b = [0.08 + (i % 4) * 0.16 for i in range(12)]
    hours_antipodal = [12.1 + (i % 4) * 0.25 for i in range(12)]

    wa = make_spend_wallet("1CircA", hours_a)
    wb = make_spend_wallet("1CircB", hours_b)
    wc = make_spend_wallet("1CircC", hours_antipodal)

    prof_a = extract_circadian_profile([int(day0 + i * 86_400 + h * 3600.0) for i, h in enumerate(hours_a)])
    assert prof_a["p_rayleigh"] is not None and prof_a["p_rayleigh"] < 0.01
    assert prof_a["satoshi_05_11_count"] == 0
    assert prof_a["satoshi_05_11_binom_p"] is not None and prof_a["satoshi_05_11_binom_p"] < 0.05

    sig_aligned = analyze_circadian_sleep(wa, wb)
    assert sig_aligned.score is not None and sig_aligned.score >= 70.0
    assert sig_aligned.evidence["mww_p"] >= 0.15 or sig_aligned.evidence["sleep_jaccard"] >= 0.50

    # Weak circadian signal alone must still respect the <= 55.0 overall cap when no strong link exists
    pair_weak = score_pair(wa, wb)
    assert pair_weak.overall_score <= 55.0

    sig_anti = analyze_circadian_sleep(wa, wc)
    assert sig_anti.score is not None and sig_anti.score <= 30.0
    assert sig_anti.evidence["mww_p"] < 0.02

    # 24/7 uniform mining rig vs circadian workstation miner on mined blocks
    rig_blocks = [_make_block(1000 + i, day0 + i * 5400, 0x11223344 + i, 50 + i) for i in range(16)]
    human_blocks = [
        _make_block(2000 + i, day0 + i * 86_400 + (19 + (i % 3)) * 3600, 0x22334455 + i, 60 + i)
        for i in range(16)
    ]
    sig_rig = analyze_circadian_sleep(
        WalletProfile("1Rig247", "p2pkh_or_p2pk", 16, rig_blocks),
        WalletProfile("1HumanMiner", "p2pkh_or_p2pk", 16, human_blocks),
    )
    assert sig_rig.score == 28.0


def test_guarded_change_satoshi_p2pk_trap_and_pubkey_format() -> None:
    p2pkh_hex = "76a914" + ("aa" * 20) + "88ac"
    p2sh_hex = "a914" + ("bb" * 20) + "87"
    p2pk_u_hex = "4104" + ("11" * 64) + "ac"
    p2pk_c_hex = "2102" + ("22" * 32) + "ac"
    p2wpkh_hex = "0014" + ("cc" * 20)
    p2wsh_hex = "0020" + ("dd" * 32)
    p2tr_hex = "5120" + ("ee" * 32)
    assert classify_scriptpubkey_hex(p2pkh_hex) == "p2pkh"
    assert classify_scriptpubkey_hex(p2sh_hex) == "p2sh"
    assert classify_scriptpubkey_hex(p2pk_u_hex) == "p2pk"
    assert classify_scriptpubkey_hex(p2pk_c_hex) == "p2pk"
    assert classify_scriptpubkey_hex(p2wpkh_hex) == "v0_p2wpkh"
    assert classify_scriptpubkey_hex(p2wsh_hex) == "v0_p2wsh"
    assert classify_scriptpubkey_hex(p2tr_hex) == "v1_p2tr"
    assert classify_scriptpubkey_hex("6a04deadbeef") == "op_return"

    # 1. Consensus change: optimal_change + power_of_ten both agree on output 1
    tx_agree = TxRecord(
        txid="c1" * 32, version=1, locktime=0, size=350, weight=1400, fee=45679,
        confirmed=True, block_height=100_000, block_hash=None, block_time=1293000000, is_coinbase=False,
        inputs=[
            TxInput("a" * 64, 0, "1In1", 30_000_000, False, 0xFFFFFFFF, prev_scriptpubkey_type="p2pkh"),
            TxInput("b" * 64, 0, "1In1", 40_000_000, False, 0xFFFFFFFF, prev_scriptpubkey_type="p2pkh"),
        ],
        outputs=[
            TxOutput(0, "1Payee", 50_000_000, "p2pkh", p2pkh_hex),
            TxOutput(1, "1Chg", 19_954_321, "p2pkh", p2pkh_hex),
        ],
    )
    res_agree = detect_guarded_change_output(tx_agree)
    assert res_agree["change_index"] == 1
    assert res_agree["votes"] == {"optimal_change": 1, "power_of_ten": 1}

    # 2. Abstention on whole-coin round split (50 -> 10 + 40 BTC) and P2PK -> P2PKH exemption
    tx_satoshi_p2pk = TxRecord(
        txid="c2" * 32, version=1, locktime=0, size=220, weight=880, fee=0,
        confirmed=True, block_height=170, block_hash=None, block_time=1231731000, is_coinbase=False,
        inputs=[TxInput("a" * 64, 0, "1Miner", 5_000_000_000, False, 0xFFFFFFFF, prev_scriptpubkey_type="p2pk")],
        outputs=[
            TxOutput(0, "1Finney", 1_000_000_000, "p2pkh", p2pkh_hex),
            TxOutput(1, "1MinerChg", 4_000_000_000, "p2pkh", p2pkh_hex),
        ],
    )
    res_p2pk = detect_guarded_change_output(tx_satoshi_p2pk)
    assert res_p2pk["change_index"] is None

    # 3. Conflict abstention: optimal_change points one way while power_of_ten points the other
    tx_conflict = TxRecord(
        txid="c3" * 32, version=1, locktime=0, size=350, weight=1400, fee=10000,
        confirmed=True, block_height=100_001, block_hash=None, block_time=1293001000, is_coinbase=False,
        inputs=[
            TxInput("a" * 64, 0, "1In1", 30_000_000, False, 0xFFFFFFFF, prev_scriptpubkey_type="p2pkh"),
            TxInput("b" * 64, 0, "1In1", 40_000_000, False, 0xFFFFFFFF, prev_scriptpubkey_type="p2pkh"),
        ],
        outputs=[
            TxOutput(0, "1BigUnround", 59_990_000, "p2pkh", p2pkh_hex),
            TxOutput(1, "1SmallRound", 10_000_000, "p2pkh", p2pkh_hex),
        ],
    )
    assert detect_guarded_change_output(tx_conflict)["change_index"] is None

    # 4. Self-address reuse overrides cleanly, plus 65B uncompressed vs 33B compressed pubkeys
    ss_u = _encode_der_with_pubkey(9876543210987654321, SECP256K1_HALF_N - 10, compressed=False)
    ss_c = _encode_der_with_pubkey(1234567890123456789, SECP256K1_HALF_N - 10, compressed=True)
    assert parse_der_signature(ss_u)["pubkey_type"] == "uncompressed_65b"
    assert parse_der_signature(ss_c)["pubkey_type"] == "compressed_33b"

    spends_u = [
        TxRecord(
            txid=f"u{i}".ljust(64, "0"), version=1, locktime=0, size=225, weight=900, fee=0,
            confirmed=True, block_height=80_000 + i, block_hash=None, block_time=1285000000 + i * 600, is_coinbase=False,
            inputs=[TxInput(f"{i:064x}", 0, "1LegacyU", 500_000_000, False, 0xFFFFFFFF, scriptsig_hex=ss_u, prev_scriptpubkey_type="p2pkh")],
            outputs=[
                TxOutput(0, f"1Pay{i}", 100_000_000, "p2pkh", p2pkh_hex),
                TxOutput(1, "1LegacyU", 400_000_000, "p2pkh", p2pkh_hex),
            ],
        )
        for i in range(6)
    ]
    spends_c = [
        TxRecord(
            txid=f"c{i}".ljust(64, "1"), version=1, locktime=0, size=225, weight=900, fee=50000,
            confirmed=True, block_height=200_000 + i, block_hash=None, block_time=1350000000 + i * 600, is_coinbase=False,
            inputs=[TxInput(f"{i:064x}", 0, "1ModernC", 500_000_000, False, 0xFFFFFFFF, scriptsig_hex=ss_c, prev_scriptpubkey_type="p2pkh")],
            outputs=[
                TxOutput(0, "1ModernC" if i % 2 == 0 else f"1PayM{i}", 399_950_000 if i % 2 == 0 else 100_000_000, "p2pkh", p2pkh_hex),
                TxOutput(1, f"1PayM{i}" if i % 2 == 0 else "1ModernC", 100_000_000 if i % 2 == 0 else 399_950_000, "p2pkh", p2pkh_hex),
            ],
        )
        for i in range(6)
    ]
    fp_u = extract_tx_fingerprint(spends_u, "1LegacyU")
    fp_c = extract_tx_fingerprint(spends_c, "1ModernC")
    assert fp_u["change_index_bias"] == "always_last"
    assert fp_u["uncompressed_pubkey_rate"] == 1.0
    assert fp_u["zero_fee_rate"] == 1.0
    assert fp_c["change_index_bias"] == "randomized"
    assert fp_c["uncompressed_pubkey_rate"] == 0.0

    sig_behav = analyze_tx_behavior(
        WalletProfile("1LegacyU", "p2pkh_or_p2pk", 6, txs=spends_u),
        WalletProfile("1ModernC", "p2pkh_or_p2pk", 6, txs=spends_c),
    )
    assert sig_behav.score is not None and sig_behav.score < 50.0


def test_peel_chain_2hop_findnext2_convergence_and_hub_guard(tmp_path: Path) -> None:
    # 1. 2-hop CIOH convergence across non-hub Hop-1 addresses
    wa_cioh = WalletProfile(
        "1SeedA", "p2pkh_or_p2pk", 1,
        hop1_profiles={
            "1Hop1A": {
                "source_txid": "tx_a1",
                "hop1_kind": "single_sweep",
                "tx_count": 2,
                "hub_blocked": False,
                "outgoing_txs": [
                    {
                        "txid": "shared_cioh_hop2_tx",
                        "version": 2,
                        "rbf": True,
                        "locktime_nonzero": True,
                        "co_inputs": ["1Hop1B"],
                        "destinations": ["bc1qconsolidation"],
                        "is_peel_step": False,
                    }
                ],
                "dest_tx_counts": {"bc1qconsolidation": 2},
            }
        },
    )
    wb_cioh = WalletProfile(
        "1SeedB", "p2pkh_or_p2pk", 1,
        hop1_profiles={
            "1Hop1B": {
                "source_txid": "tx_b1",
                "hop1_kind": "guarded_change",
                "tx_count": 2,
                "hub_blocked": False,
                "outgoing_txs": [
                    {
                        "txid": "shared_cioh_hop2_tx",
                        "version": 2,
                        "rbf": True,
                        "locktime_nonzero": True,
                        "co_inputs": ["1Hop1A"],
                        "destinations": ["bc1qconsolidation"],
                        "is_peel_step": False,
                    }
                ],
                "dest_tx_counts": {"bc1qconsolidation": 2},
            }
        },
    )
    sig_cioh = analyze_peel_chain_2hop(wa_cioh, wb_cioh)
    assert sig_cioh.score == 88.0
    assert sig_cioh.confidence == "high"
    pair_cioh = score_pair(wa_cioh, wb_cioh)
    assert pair_cioh.overall_score >= 85.0
    assert pair_cioh.verdict == "Strongly Linked"

    # 2. Low-degree shared Hop-2 sweep sink (<= 20 txs) with matching peel templates
    wa_sink = WalletProfile(
        "1PeelA", "p2pkh_or_p2pk", 1,
        hop1_profiles={
            "1ChgA": {
                "hop1_kind": "guarded_change",
                "tx_count": 2,
                "hub_blocked": False,
                "outgoing_txs": [
                    {
                        "txid": "h2a",
                        "version": 1,
                        "rbf": False,
                        "locktime_nonzero": False,
                        "co_inputs": [],
                        "destinations": ["1LowDegreeSink"],
                        "is_peel_step": True,
                    }
                ],
                "dest_tx_counts": {"1LowDegreeSink": 3},
            }
        },
    )
    wb_sink = WalletProfile(
        "1PeelB", "p2pkh_or_p2pk", 1,
        hop1_profiles={
            "1ChgB": {
                "hop1_kind": "guarded_change",
                "tx_count": 2,
                "hub_blocked": False,
                "outgoing_txs": [
                    {
                        "txid": "h2b",
                        "version": 1,
                        "rbf": False,
                        "locktime_nonzero": False,
                        "co_inputs": [],
                        "destinations": ["1LowDegreeSink"],
                        "is_peel_step": True,
                    }
                ],
                "dest_tx_counts": {"1LowDegreeSink": 3},
            }
        },
    )
    assert analyze_peel_chain_2hop(wa_sink, wb_sink).score == 82.0

    # 3. Hub guard blocks high-degree Hop-1 hubs (>10) AND high-degree Hop-2 sinks (>20)
    wa_hub = WalletProfile(
        "1HubA", "p2pkh_or_p2pk", 1,
        hop1_profiles={
            "1ExchangeHot": {"hub_blocked": True, "tx_count": 5000, "outgoing_txs": [], "dest_tx_counts": {}},
            "1ChgHubDestA": {
                "hub_blocked": False,
                "tx_count": 2,
                "outgoing_txs": [
                    {
                        "txid": "ha_x",
                        "version": 1,
                        "rbf": False,
                        "locktime_nonzero": False,
                        "co_inputs": [],
                        "destinations": ["1SharedExchangeSink"],
                        "is_peel_step": False,
                    }
                ],
                "dest_tx_counts": {"1SharedExchangeSink": 500},
            },
        },
    )
    wb_hub = WalletProfile(
        "1HubB", "p2pkh_or_p2pk", 1,
        hop1_profiles={
            "1ExchangeHot": {"hub_blocked": True, "tx_count": 5000, "outgoing_txs": [], "dest_tx_counts": {}},
            "1ChgHubDestB": {
                "hub_blocked": False,
                "tx_count": 2,
                "outgoing_txs": [
                    {
                        "txid": "hb_x",
                        "version": 1,
                        "rbf": False,
                        "locktime_nonzero": False,
                        "co_inputs": [],
                        "destinations": ["1SharedExchangeSink"],
                        "is_peel_step": False,
                    }
                ],
                "dest_tx_counts": {"1SharedExchangeSink": 500},
            },
        },
    )
    sig_hub = analyze_peel_chain_2hop(wa_hub, wb_hub)
    assert sig_hub.score is None
    assert "1SharedExchangeSink" in sig_hub.evidence["hub_sinks_excluded"]

    # 4. PDF export covers all Phase 3 signals with clean formatting (0 LaTeX / backticks)
    rep = analyze_wallets([wa_cioh, wb_cioh])
    pdf_path = export_pdf(rep, tmp_path / "phase3_report.pdf")
    doc = pymupdf.open(str(pdf_path))
    txt = "\n".join(p.get_text() for p in doc)
    doc.close()
    assert "hardware_generation" in txt
    assert "circadian_sleep" in txt
    assert "peel_chain_2hop" in txt
    assert "What it tests:" in txt
    assert "$" not in txt
    assert "\\binom" not in txt
    assert "`" not in txt


@pytest.mark.live
def test_live_2010_cpu_vs_gpu_mainnet_calibration(tmp_path: Path) -> None:
    cache_path = tmp_path / "live_2010.sqlite"
    with ForensicCache(cache_path) as cache:
        fetcher = BitcoinFetcher(cache=cache, max_blocks=10, max_txs=50)
        try:
            fetcher.fetch_blocks_batch(70_570)
            fetcher.fetch_blocks_batch(97_850)
            jul_blocks = [
                fetcher.build_block_record(height=h, fetch_prev_timestamp=False)
                for h in range(70_563, 70_571)
            ]
            dec_blocks = [
                fetcher.build_block_record(height=h, fetch_prev_timestamp=False)
                for h in range(97_843, 97_851)
            ]
        finally:
            fetcher.close()

    prof_jul = extract_nonce_scan_profile(jul_blocks)
    prof_dec = extract_nonce_scan_profile(dec_blocks)

    assert prof_jul["hardware_tier"] == "stock_cpu_host_le"
    assert prof_jul["msb_lt16_rate"] >= 0.60
    assert prof_dec["hardware_tier"] != "stock_cpu_host_le"
    assert prof_dec["msb_lt16_rate"] <= 0.15

    sig = analyze_hardware_generation(
        WalletProfile("July2010Batch", "p2pkh_or_p2pk", 8, jul_blocks),
        WalletProfile("Dec2010Batch", "p2pkh_or_p2pk", 8, dec_blocks),
    )
    assert sig.score is not None and sig.score <= 25.0
