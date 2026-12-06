"""Realistic Satoshi-era (~200-tx) and adversarial multi-wallet integration scenarios."""

from __future__ import annotations

from datetime import datetime, timezone

from miner_forensics.extractor import (
    BIP34_ACTIVATION_HEIGHT,
    SECP256K1_HALF_N,
    build_coinbase_info,
    extract_nonce_scan_profile,
)
from miner_forensics.models import (
    BlockRecord,
    TxInput,
    TxOutput,
    TxRecord,
    WalletProfile,
)
from miner_forensics.report import export_html, export_json, render_markdown_report, render_terminal_report
from miner_forensics.scorer import analyze_wallets

T0_2009 = 1_231_470_000
T0_MAY10 = 1_274_000_000
T0_JUL10 = 1_279_000_000
T0_OCT10 = 1_287_000_000
T0_2020 = 1_589_500_000
T0_2025 = 1_745_000_000


def _utc_ts(year: int, month: int, day: int, hour: int, minute: int = 0) -> int:
    return int(datetime(year, month, day, hour, minute, tzinfo=timezone.utc).timestamp())


def _der_sig_hex(r_val: int, s_val: int, compressed: bool = False) -> str:
    def enc_int(v: int) -> bytes:
        raw = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return bytes([0x02, len(raw)]) + raw

    seq = enc_int(r_val) + enc_int(s_val)
    sig = bytes([0x30, len(seq)]) + seq + b"\x01"
    pk = (b"\x02" + b"\x22" * 32) if compressed else (b"\x04" + b"\x11" * 64)
    return (bytes([len(sig)]) + sig + bytes([len(pk)]) + pk).hex()


def _blk(
    height: int,
    timestamp: int,
    nonce: int,
    extra_nonce: int,
    payout: str,
    version: int = 1,
    difficulty: float = 1.0,
    pool_tag: str = "",
) -> BlockRecord:
    if height < BIP34_ACTIVATION_HEIGHT:
        en_b = extra_nonce.to_bytes((extra_nonce.bit_length() + 7) // 8 or 1, "little")
        ss_b = bytes([4]) + bytes.fromhex("ffff001d") + bytes([len(en_b)]) + en_b
    else:
        h_b = height.to_bytes((height.bit_length() + 7) // 8 or 1, "little")
        ss_b = bytes([len(h_b)]) + h_b
        if pool_tag:
            tb = pool_tag.encode("ascii")
            ss_b += bytes([len(tb)]) + tb
        en_b = extra_nonce.to_bytes(8, "little")
        ss_b += bytes([8]) + en_b

    cb = build_coinbase_info(
        {
            "version": 1,
            "locktime": 0,
            "vin": [{"scriptsig": ss_b.hex(), "sequence": 0xFFFFFFFF, "witness": []}],
            "vout": [{"scriptpubkey_type": "p2pk", "scriptpubkey_address": payout, "scriptpubkey": "41" + "04" * 64 + "ac"}],
        },
        height=height,
    )
    return BlockRecord(
        block_hash=f"bh_{height}",
        height=height,
        version=version,
        timestamp=timestamp,
        mediantime=timestamp - 1200,
        prev_block_timestamp=timestamp - 600,
        nonce=nonce,
        bits=0x1D00FFFF,
        difficulty=difficulty,
        tx_count=1,
        size=215,
        weight=860,
        merkle_root=f"mrk_{height}",
        previousblockhash=f"bh_{height - 1}",
        coinbase=cb,
        payout_addresses=[payout],
    )


def _dust_storm_txs(spammer: str, victim: str, count: int, prefix: str) -> list[TxRecord]:
    return [
        TxRecord(
            txid=f"{prefix}_{victim}_{i:04d}",
            version=1,
            locktime=0,
            size=225,
            weight=900,
            fee=1000,
            confirmed=True,
            block_height=550_000 + i,
            block_hash=f"b_{550_000 + i}",
            block_time=T0_2020 + i * 600,
            is_coinbase=False,
            inputs=[TxInput(f"sp_{i:061x}", 0, spammer, 10_000, False, 0xFFFFFFFF)],
            outputs=[TxOutput(0, victim, 546, "p2pkh", "76a914" + "11" * 20 + "88ac")],
        )
        for i in range(count)
    ]


# ---------------------------------------------------------------------------
# Scenario 1: ~200-Tx Satoshi-Era Wallets Flooded with 180 Tribute Dust Txs
# ---------------------------------------------------------------------------


def test_scenario_200tx_satoshi_wallets_resist_tribute_dust_storm() -> None:
    pat_lsbs = [5, 22, 33, 44, 6]
    blocks_a = [_blk(200 + i * 2, T0_2009 + i * 1200, (0x04 << 24) | pat_lsbs[i], 10 + i * 2, "1PatoshiA") for i in range(5)]
    blocks_b = [_blk(201 + i * 2, T0_2009 + i * 1200 + 600, (0x05 << 24) | pat_lsbs[i], 11 + i * 2, "1PatoshiB") for i in range(5)]
    # Concurrent non-Patoshi miner at shifted heights / resetting extraNonce & non-Patoshi LSB
    blocks_c = [_blk(1220 + i, T0_2009 + 4000 + i * 600, (0x13 << 24) | (120 + i * 20), 500 if i % 2 == 0 else 2, "1NonPatC") for i in range(5)]

    active_hours = [14, 15, 16, 17, 18, 19, 20, 21, 22, 13, 14, 16, 17, 19, 20]

    def build_200_txs(addr: str, blocks: list[BlockRecord], tag: str, spend_start_height: int, r_seed: int) -> list[TxRecord]:
        txs: list[TxRecord] = []
        for b in blocks:
            txs.append(
                TxRecord(
                    txid=f"cb_{b.height}",
                    version=1,
                    locktime=0,
                    size=135,
                    weight=540,
                    fee=0,
                    confirmed=True,
                    block_height=b.height,
                    block_hash=b.block_hash,
                    block_time=b.timestamp,
                    is_coinbase=True,
                    inputs=[TxInput("", 0xFFFFFFFF, None, 0, True, 0xFFFFFFFF)],
                    outputs=[TxOutput(0, addr, 5_000_000_000, "p2pk", "41" + "04" + "11" * 64 + "ac")],
                )
            )
        txs.extend(_dust_storm_txs("1TributeDustSpammer", addr, 180, f"dust_{tag}"))
        for i, hr in enumerate(active_hours):
            sig = _der_sig_hex((r_seed << 210) + i, SECP256K1_HALF_N + 100 + i, compressed=False)
            sp_h = spend_start_height + i
            txs.append(
                TxRecord(
                    txid=f"sp_{tag}_{i:02d}",
                    version=1,
                    locktime=0,
                    size=258,
                    weight=1032,
                    fee=0,
                    confirmed=True,
                    block_height=sp_h,
                    block_hash=f"bh_{sp_h}",
                    block_time=_utc_ts(2009, 2, 1 + i, hr),
                    is_coinbase=False,
                    inputs=[TxInput(f"{i:064x}", 0, addr, 5_000_000_000, False, 0xFFFFFFFF, sig)],
                    outputs=[
                        TxOutput(0, f"1Pay_{tag}_{i}", 1_000_000_000, "p2pkh", "76a914" + "00" * 20 + "88ac"),
                        TxOutput(1, f"1Chg_{tag}_{i}", 3_999_123_456, "p2pkh", "76a914" + "01" * 20 + "88ac"),
                    ],
                )
            )
        return txs

    wa = WalletProfile("1PatoshiA", "p2pkh_or_p2pk", 200, blocks_a, build_200_txs("1PatoshiA", blocks_a, "A", 300, r_seed=1))
    wb = WalletProfile("1PatoshiB", "p2pkh_or_p2pk", 200, blocks_b, build_200_txs("1PatoshiB", blocks_b, "B", 350, r_seed=2))
    wc = WalletProfile("1NonPatC", "p2pkh_or_p2pk", 200, blocks_c, build_200_txs("1NonPatC", blocks_c, "C", 1800, r_seed=3))

    report = analyze_wallets([wa, wb, wc])
    sa_by_id = {s.target_id: s for s in report.satoshi_assessments}
    assert sa_by_id["1PatoshiA"].classification == "Likely Patoshi (Satoshi)"
    assert sa_by_id["1PatoshiB"].classification == "Likely Patoshi (Satoshi)"
    assert "Non-Patoshi" in sa_by_id["1NonPatC"].classification

    pair_ab = next(p for p in report.pairs if {p.wallet_a, p.wallet_b} == {"1PatoshiA", "1PatoshiB"})
    pair_ac = next(p for p in report.pairs if {p.wallet_a, p.wallet_b} == {"1PatoshiA", "1NonPatC"})

    assert pair_ab.overall_score >= 80.0 and pair_ab.verdict == "Strongly Linked"
    assert pair_ac.overall_score < 55.0
    sig_graph_ac = next(s for s in pair_ac.signals if s.name == "onchain_graph")
    assert sig_graph_ac.score is None  # 180 tribute dust txs must NOT produce shared_funding_sources!
    assert sig_graph_ac.evidence["filtered_dust_txs_a"] >= 180
    assert sig_graph_ac.evidence["filtered_dust_txs_b"] >= 180
    assert [sorted(c) for c in report.clusters] == [["1PatoshiA", "1PatoshiB"], ["1NonPatC"]]


# ---------------------------------------------------------------------------
# Scenario 2: Two 1-Block Non-Patoshi 2009 Wallets Linked via Neighbor Cloud
# ---------------------------------------------------------------------------


def test_scenario_one_block_nonpatoshi_wallets_linked_via_neighbor_cloud() -> None:
    # 30 surrounding blocks (#15,000..#15,029) interleaving 3 distinct miners monotonically in time
    cloud: list[BlockRecord] = []
    idx_a = idx_p = idx_b = 0
    for offset in range(30):
        h = 15_000 + offset
        ts = T0_2009 + 10_000_000 + offset * 600
        mod = h % 3
        if mod == 2:  # Hobbyist A (contains #15,002 for H1 and #15,017 for H2)
            en = 20 + idx_a * 4
            idx_a += 1
            nonce = (0x04 << 24) | 180  # Non-Patoshi LSB
            payout = "1HobA1" if h == 15_002 else ("1HobA2" if h == 15_017 else "1HobAOther")
        elif mod == 0:  # Concurrent Patoshi track
            en = 500 + idx_p * 1
            idx_p += 1
            nonce = (0x03 << 24) | 22
            payout = "1PatConcurrent"
        else:  # Concurrent Hobbyist B (contains #15,004 for H3)
            en = 1200 + idx_b * 9
            idx_b += 1
            nonce = (0x05 << 24) | 210  # Non-Patoshi LSB
            payout = "1HobB"
        cloud.append(_blk(h, ts, nonce, en, payout))

    by_h = {b.height: b for b in cloud}
    w_h1 = WalletProfile("1HobA1", "p2pkh_or_p2pk", 1, [by_h[15_002]], neighbor_blocks=cloud)
    w_h2 = WalletProfile("1HobA2", "p2pkh_or_p2pk", 1, [by_h[15_017]], neighbor_blocks=cloud)
    w_h3 = WalletProfile("1HobB", "p2pkh_or_p2pk", 1, [by_h[15_004]], neighbor_blocks=cloud)

    report = analyze_wallets([w_h1, w_h2, w_h3])
    pair_12 = next(p for p in report.pairs if {p.wallet_a, p.wallet_b} == {"1HobA1", "1HobA2"})
    pair_13 = next(p for p in report.pairs if {p.wallet_a, p.wallet_b} == {"1HobA1", "1HobB"})

    sig_r_12 = next(s for s in pair_12.signals if s.name == "neighbor_ransac_cloud")
    sig_r_13 = next(s for s in pair_13.signals if s.name == "neighbor_ransac_cloud")
    assert sig_r_12.score == 92.0 and sig_r_12.confidence == "high"
    assert sig_r_13.score == 14.0
    assert pair_12.overall_score >= 65.0
    assert pair_13.overall_score < 65.0
    assert [sorted(c) for c in report.clusters] == [["1HobA1", "1HobA2"], ["1HobB"]]


# ---------------------------------------------------------------------------
# Scenario 3: Dormant 2010 Miner Awakening 10 Years Later Without 1-Hop Link
# ---------------------------------------------------------------------------


def test_scenario_dormant_2010_awakening_plus_2hop_and_fork_sweep() -> None:
    gpu_nonces = [(0x55 << 24) | 4, (0x72 << 24) | 9, (0xA1 << 24) | 12, (0xC4 << 24) | 14]
    b1 = [_blk(75_000 + i, T0_JUL10 + i * 600, gpu_nonces[i], 10 + i * 2, "1Dorm1") for i in range(4)]
    b2 = [_blk(75_010 + i, T0_JUL10 + 10 * 600 + i * 600, gpu_nonces[i], 30 + i * 2, "1Dorm2") for i in range(4)]

    cb1 = TxRecord("cb_d1", 1, 0, 135, 540, 0, True, 75_000, "bh", T0_JUL10, True, [TxInput("", 0xFFFFFFFF, None, 0, True, 0xFFFFFFFF)], [TxOutput(0, "1Dorm1", 5_000_000_000, "p2pk", "")])
    cb2 = TxRecord("cb_d2", 1, 0, 135, 540, 0, True, 75_010, "bh", T0_JUL10 + 6000, True, [TxInput("", 0xFFFFFFFF, None, 0, True, 0xFFFFFFFF)], [TxOutput(0, "1Dorm2", 5_000_000_000, "p2pk", "")])

    wake1 = TxRecord("wk1", 2, 629_999, 220, 560, 5000, True, 630_000, "bh", T0_2020, False, [TxInput("cb_d1", 0, "1Dorm1", 5_000_000_000, False, 0xFFFFFFFD)], [TxOutput(0, "1Hop1_A", 4_999_995_000, "p2pkh", "")])
    wake2 = TxRecord("wk2", 2, 630_003, 220, 560, 5000, True, 630_004, "bh", T0_2020 + 2400, False, [TxInput("cb_d2", 0, "1Dorm2", 5_000_000_000, False, 0xFFFFFFFD)], [TxOutput(0, "1Hop1_B", 4_999_995_000, "p2pkh", "")])

    hop1_a = {"1Hop1_A": {"hub_blocked": False, "outgoing_txs": [{"txid": "p2a", "co_inputs": [], "destinations": ["1ColdSink2Hop"], "is_peel_step": True, "version": 2, "rbf": True, "locktime_nonzero": True}], "dest_tx_counts": {"1ColdSink2Hop": 2}}}
    hop1_b = {"1Hop1_B": {"hub_blocked": False, "outgoing_txs": [{"txid": "p2b", "co_inputs": [], "destinations": ["1ColdSink2Hop"], "is_peel_step": True, "version": 2, "rbf": True, "locktime_nonzero": True}], "dest_tx_counts": {"1ColdSink2Hop": 2}}}

    fork_a = {"checked": True, "bch": {"cashaddr": "qq_d1", "post_fork_spend_txids": ["bch_t1"], "co_input_addresses": [], "sweep_destinations": ["bitcoincash:qq_bch_vault"], "direct_recipients": []}, "bsv": {}}
    fork_b = {"checked": True, "bch": {"cashaddr": "qq_d2", "post_fork_spend_txids": ["bch_t2"], "co_input_addresses": [], "sweep_destinations": ["bitcoincash:qq_bch_vault"], "direct_recipients": []}, "bsv": {}}

    w1 = WalletProfile("1Dorm1", "p2pkh_or_p2pk", 2, b1, [cb1, wake1], fork_activity=fork_a, hop1_profiles=hop1_a)
    w2 = WalletProfile("1Dorm2", "p2pkh_or_p2pk", 2, b2, [cb2, wake2], fork_activity=fork_b, hop1_profiles=hop1_b)

    report = analyze_wallets([w1, w2])
    pair = report.pairs[0]
    sigs = {s.name: s for s in pair.signals}
    assert sigs["dormant_awakening"].score == 90.0
    assert sigs["peel_chain_2hop"].score == 82.0
    assert sigs["crosschain_fork_reuse"].score == 86.0
    assert pair.overall_score >= 80.0
    assert pair.verdict == "Strongly Linked"
    assert pair.confidence == "high"
    assert [sorted(c) for c in report.clusters] == [["1Dorm1", "1Dorm2"]]


# ---------------------------------------------------------------------------
# Scenario 4: Adversarial False-Positive Stress Test
# ---------------------------------------------------------------------------


def test_scenario_adversarial_false_positive_resilience() -> None:
    cpu_blocks = [_blk(56_400 + i, T0_MAY10 + i * 600, (0x04 << 24) | (150 + i), 10 + i, "1AdvA") for i in range(6)]
    gpu_blocks = [_blk(92_000 + i, T0_OCT10 + i * 600, (0x55 << 24) | (3 + i), 500 + i * 3, "1AdvB") for i in range(6)]

    # Shared CoinJoin (12 inputs, 4 equal outputs)
    cj_tx = TxRecord(
        txid="shared_coinjoin",
        version=1,
        locktime=0,
        size=1800,
        weight=7200,
        fee=20_000,
        confirmed=True,
        block_height=180_000,
        block_hash="bh_cj",
        block_time=T0_OCT10 + 1_000_000,
        is_coinbase=False,
        inputs=[TxInput(f"ci_{i}", 0, a, 100_000, False, 0xFFFFFFFF) for i, a in enumerate(["1AdvA", "1AdvB"] + [f"1Peer{k}" for k in range(10)])],
        outputs=[TxOutput(i, f"1CJOut{i}", 200_000, "p2pkh", "") for i in range(4)],
    )

    # Identical UTC spending schedule + randomized change + same dust spammer + Hop-1 exchange hub
    def spend_txs(addr: str, tag: str) -> list[TxRecord]:
        txs = _dust_storm_txs("1EvilSpammer", addr, 25, f"adv_{tag}") + [cj_tx]
        for i in range(8):
            ch_first = (i % 2 == 0)
            out0 = TxOutput(0, addr if ch_first else f"1Pay{tag}{i}", 123_456 if ch_first else 500_000, "p2pkh", "")
            out1 = TxOutput(1, f"1Pay{tag}{i}" if ch_first else addr, 500_000 if ch_first else 123_456, "p2pkh", "")
            txs.append(
                TxRecord(
                    txid=f"sp_{tag}_{i}",
                    version=1,
                    locktime=0,
                    size=250,
                    weight=1000,
                    fee=10_000,
                    confirmed=True,
                    block_height=185_000 + i,
                    block_hash="bh",
                    block_time=_utc_ts(2011, 2, 1 + i, 14 + (i % 6)),
                    is_coinbase=False,
                    inputs=[TxInput(f"in_{tag}_{i}", 0, addr, 633_456, False, 0xFFFFFFFF)],
                    outputs=[out0, out1],
                )
            )
        return txs

    hub_hop1_a = {"1ExchangeHub": {"hub_blocked": True, "tx_count": 5000, "outgoing_txs": [], "dest_tx_counts": {}}, "1PrivA": {"hub_blocked": False, "outgoing_txs": [{"txid": "ha", "co_inputs": [], "destinations": ["1MegaExchange"], "is_peel_step": False, "version": 1, "rbf": False, "locktime_nonzero": False}], "dest_tx_counts": {"1MegaExchange": 5000}}}
    hub_hop1_b = {"1ExchangeHub": {"hub_blocked": True, "tx_count": 5000, "outgoing_txs": [], "dest_tx_counts": {}}, "1PrivB": {"hub_blocked": False, "outgoing_txs": [{"txid": "hb", "co_inputs": [], "destinations": ["1MegaExchange"], "is_peel_step": False, "version": 1, "rbf": False, "locktime_nonzero": False}], "dest_tx_counts": {"1MegaExchange": 5000}}}

    wa = WalletProfile("1AdvA", "p2pkh_or_p2pk", 34, cpu_blocks, spend_txs("1AdvA", "A"), hop1_profiles=hub_hop1_a)
    wb = WalletProfile("1AdvB", "p2pkh_or_p2pk", 34, gpu_blocks, spend_txs("1AdvB", "B"), hop1_profiles=hub_hop1_b)

    report = analyze_wallets([wa, wb])
    pair = report.pairs[0]
    sigs = {s.name: s for s in pair.signals}
    assert sigs["onchain_graph"].score == 20.0
    assert sigs["onchain_graph"].evidence["filtered_dust_txs_a"] >= 25
    assert sigs["peel_chain_2hop"].score is None
    assert sigs["hardware_generation"].score == 18.0
    assert pair.overall_score < 55.0
    assert len(report.clusters) == 2


# ---------------------------------------------------------------------------
# Scenario 5: 5-Era Multi-Wallet Matrix, Reporting & Transitive Clustering
# ---------------------------------------------------------------------------


def test_scenario_five_era_matrix_and_transitive_clustering(tmp_path: object) -> None:
    from pathlib import Path

    tmp = Path(str(tmp_path))
    w_pat = WalletProfile("1Era1Pat", "p2pkh_or_p2pk", 4, [_blk(1000 + i, T0_2009 + i * 600, (0x04 << 24) | (20 + i), 1 + i, "1Era1Pat") for i in range(4)])
    w_cpu = WalletProfile("1Era2CPU", "p2pkh_or_p2pk", 4, [_blk(56_500 + i, T0_MAY10 + i * 600, (0x03 << 24) | (150 + i), 10 + i, "1Era2CPU") for i in range(4)])
    w_farm = WalletProfile("1Era3Farm", "p2pkh_or_p2pk", 5, [_blk(71_000 + i, T0_JUL10 + i * 600, (0x66 << 24) | (120 + i), 1 + i * 60, "1Era3Farm") for i in range(5)])
    w_gpu = WalletProfile("1Era4GPU", "p2pkh_or_p2pk", 4, [_blk(86_000 + i, T0_OCT10 + i * 600, (0x55 << 24) | (2 + i), 1 + i, "1Era4GPU", difficulty=1500.0) for i in range(4)])
    w_asic = WalletProfile("1Era5Via", "p2pkh_or_p2pk", 4, [_blk(900_000 + i, T0_2025 + i * 600, (0x44 << 24) | (120 + i), 1 + i, "1Era5Via", version=0x20004000, difficulty=120e12, pool_tag="/ViaBTC/") for i in range(4)])

    assert extract_nonce_scan_profile(w_pat.mined_blocks)["hardware_tier"] == "patoshi_custom_cpu"
    assert extract_nonce_scan_profile(w_cpu.mined_blocks)["hardware_tier"] == "stock_cpu_host_le"
    assert extract_nonce_scan_profile(w_farm.mined_blocks)["hardware_tier"] == "multi_gpu_farm"
    assert extract_nonce_scan_profile(w_gpu.mined_blocks)["hardware_tier"] == "early_gpu_bytereverse"
    assert extract_nonce_scan_profile(w_asic.mined_blocks)["hardware_tier"] == "modern_asic_or_pool"

    report = analyze_wallets([w_pat, w_cpu, w_farm, w_gpu, w_asic])
    assert len(report.pairs) == 10  # 5 choose 2
    assert len(report.clusters) == 5  # All 5 cleanly separated across eras/hardware!

    assert "Detected Clusters" not in render_terminal_report(report) or "DETECTED CLUSTERS" in render_terminal_report(report)
    assert len(render_markdown_report(report)) > 500
    assert export_json(report, tmp / "matrix.json").exists()
    assert export_html(report, tmp / "matrix.html").exists()

    # End-to-end transitive clustering (T1 <-> T2 via CIOH, T2 <-> T3 via BCH co-spend, T1 <-> T3 unlinked directly)
    cioh_12 = TxRecord("c12", 1, 0, 250, 1000, 5000, True, 200_000, "bh", T0_OCT10 + 10_000_000, False, [TxInput("p1", 0, "1TransA", 500_000, False, 0xFFFFFFFF), TxInput("p2", 0, "1TransB", 500_000, False, 0xFFFFFFFF)], [TxOutput(0, "1Out12", 995_000, "p2pkh", "")])
    fork_t2 = {"checked": True, "bch": {"cashaddr": "qq2", "post_fork_spend_txids": ["shared_bch_23"], "co_input_addresses": [], "sweep_destinations": [], "direct_recipients": []}, "bsv": {}}
    fork_t3 = {"checked": True, "bch": {"cashaddr": "qq3", "post_fork_spend_txids": ["shared_bch_23"], "co_input_addresses": [], "sweep_destinations": [], "direct_recipients": []}, "bsv": {}}

    t1 = WalletProfile("1TransA", "p2pkh_or_p2pk", 1, [], [cioh_12], fork_activity={"checked": True, "bch": {}, "bsv": {}})
    t2 = WalletProfile("1TransB", "p2pkh_or_p2pk", 1, [], [cioh_12], fork_activity=fork_t2)
    t3 = WalletProfile("1TransC", "p2pkh_or_p2pk", 0, [], [], fork_activity=fork_t3)

    rep_trans = analyze_wallets([t1, t2, t3])
    assert [sorted(c) for c in rep_trans.clusters] == [["1TransA", "1TransB", "1TransC"]]
