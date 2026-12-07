"""Unit tests for single-block / zero-transaction (unspent coinbase) forensic upgrades."""

from __future__ import annotations

import hashlib
from typing import Any

from miner_forensics.analyzer import (
    analyze_block_policy,
    analyze_clock_skew_and_era,
    analyze_coinbase_outputs,
    analyze_coinbase_structure,
    analyze_crosschain_fork_reuse,
    analyze_neighbor_ransac_cloud,
    analyze_nonce_patterns,
    analyze_version_rolling,
)
from miner_forensics.era_index import EraIndex
from miner_forensics.extractor import (
    build_coinbase_info,
    compute_two_sided_clock_residual,
    extract_block_template_fingerprint,
    fit_clock_drift_ppm,
    parse_scriptsig,
)
from miner_forensics.fork_checker import (
    XEC_FORK_HEIGHT,
    btc_to_btg_address,
    btc_to_clam_address,
    decode_chronik_xec_history,
    encode_base58check,
)
from miner_forensics.models import BlockRecord, CoinbaseInfo, WalletProfile
from miner_forensics.scorer import score_pair

T0_2009 = 1_231_800_000


def _make_block(
    height: int,
    ts: int,
    nonce: int,
    extra_nonce: int,
    *,
    mediantime: int | None = None,
    version: int = 1,
    tx_count: int = 1,
    size: int = 215,
    weight: int = 860,
    coinbase: CoinbaseInfo | None = None,
    block_template: dict[str, Any] | None = None,
) -> BlockRecord:
    cb = coinbase or CoinbaseInfo(
        bip34_height=None,
        push_tokens=["ffff001d", f"{extra_nonce:02x}"],
        ascii_tags=[],
        detected_pool=None,
        has_auxpow=False,
        auxpow_hash=None,
        extra_nonce_int=extra_nonce,
        extra_nonce_hex=f"{extra_nonce:02x}",
        extra_nonce_len=1,
        tx_version=1,
        tx_locktime=0,
        sequence=0xFFFFFFFF,
        witness_hex="",
        op_return_protocols=[],
        payout_script_types=["p2pk"],
        vout_count=1,
    )
    return BlockRecord(
        block_hash=f"blk_{height:06d}",
        height=height,
        version=version,
        timestamp=ts,
        mediantime=mediantime if mediantime is not None else ts - 300,
        prev_block_timestamp=ts - 600,
        nonce=nonce,
        bits=0x1D00FFFF,
        difficulty=1.0,
        tx_count=tx_count,
        size=size,
        weight=weight,
        merkle_root="00" * 32,
        previousblockhash=f"blk_{height - 1:06d}",
        coinbase=cb,
        payout_addresses=[f"1Addr{height}"],
        block_template=block_template or {},
    )


def _pb_varint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_field_bytes(fn: int, data: bytes) -> bytes:
    return _pb_varint((fn << 3) | 2) + _pb_varint(len(data)) + data


def _pb_field_varint(fn: int, val: int) -> bytes:
    return _pb_varint((fn << 3) | 0) + _pb_varint(val)


# ---------------------------------------------------------------------------
# 1. Track-Level Cohort Expansion (N=1 -> N=20+ across reboots)
# ---------------------------------------------------------------------------


def test_track_level_cohort_expansion_links_rebooted_single_block_wallets() -> None:
    """Two 1-block unspent wallets separated by a reboot link via expanded sibling track cohorts."""
    # Track A (Week 1): 8 blocks, ~6.2 MH/s, Patoshi LSBs, +120s clock skew
    pat_lsbs = [2, 5, 22, 27, 31, 35, 41, 49]
    track_a = [
        _make_block(
            height=1000 + i * 5,
            ts=T0_2009 + i * 3600,
            nonce=(0x12000000 + i * 0x01000000) | pat_lsbs[i],
            extra_nonce=10 + i * 5,
            mediantime=T0_2009 + i * 3600 - 120,
        )
        for i in range(8)
    ]
    # Track B (Week 4 — 21 days later after machine reboot): 8 blocks, same ~6.2 MH/s, Patoshi LSBs, +135s clock skew
    t_reboot = T0_2009 + 21 * 86_400
    pat_lsbs_b = [3, 7, 21, 25, 33, 39, 44, 52]
    track_b = [
        _make_block(
            height=4000 + i * 5,
            ts=t_reboot + i * 3600,
            nonce=(0x22000000 + i * 0x01000000) | pat_lsbs_b[i],
            extra_nonce=12 + i * 5,
            mediantime=t_reboot + i * 3600 - 135,
        )
        for i in range(8)
    ]

    wa = WalletProfile("1SinglePatA", "p2pkh_or_p2pk", 1, mined_blocks=[track_a[2]], neighbor_blocks=track_a)
    wb = WalletProfile("1SinglePatB", "p2pkh_or_p2pk", 1, mined_blocks=[track_b[3]], neighbor_blocks=track_b)

    sig = analyze_neighbor_ransac_cloud(wa, wb)
    assert sig.score is not None and sig.score >= 74.0
    assert sig.evidence.get("cohort_expanded") is True
    assert sig.evidence["inliers_a"] == 8 and sig.evidence["inliers_b"] == 8
    assert sig.evidence["hashrate_ratio"] <= 1.2

    # Separate Patoshi track vs non-Patoshi uniform track 21 days later -> hard contradiction (12.0)
    non_pat_lsbs = [77, 112, 145, 189, 203, 219, 234, 248]
    track_c = [
        _make_block(
            height=4200 + i * 5,
            ts=t_reboot + i * 3600,
            nonce=(0x55000000 + i * 0x10000000) | non_pat_lsbs[i],
            extra_nonce=12 + i * 5,
            mediantime=t_reboot + i * 3600 - 120,
        )
        for i in range(8)
    ]
    wc = WalletProfile("1SingleNonPatC", "p2pkh_or_p2pk", 1, mined_blocks=[track_c[2]], neighbor_blocks=track_c)
    sig_diff = analyze_neighbor_ransac_cloud(wa, wc)
    assert sig_diff.score == 12.0
    assert sig_diff.confidence == "high"
    assert sig_diff.evidence.get("cohort_expanded") is True


# ---------------------------------------------------------------------------
# 2. Intra-Block Transaction Selection & Ordering Forensics
# ---------------------------------------------------------------------------


def test_intra_block_template_fingerprint_and_policy_analyzer() -> None:
    """Extract fee-rate ordering, priority-mixed sorting, soft-cap tier, and fee-forfeiture quirks."""
    cb_tx = {"vin": [{"is_coinbase": True}], "vout": [{"value": 5_000_000_000}]}

    # Modern strictly descending fee-rate ordering (100, 80, 60, 40, 20 sat/vB)
    desc_txs = [cb_tx] + [
        {"vin": [{"is_coinbase": False}], "vout": [{"scriptpubkey_type": "p2wpkh"}], "fee": (100 - i * 18) * 200, "weight": 800, "size": 200}
        for i in range(6)
    ]
    tpl_desc = extract_block_template_fingerprint(
        desc_txs, height=650_000, block_size=990_000, block_weight=3_950_000, tx_count=2000, coinbase_payout_sats=625_000_000 + 200_000
    )
    assert tpl_desc["ordering_mode"] == "feerate_desc"
    assert tpl_desc["soft_cap_tier"] == "segwit_full"
    assert tpl_desc["includes_zero_fee"] is False

    # Legacy 0.3.20-0.12 priority_mixed (zero-fee high-priority front, fee-sorted tail) + 250KB soft-cap
    prio_txs = (
        [cb_tx]
        + [{"vin": [{"is_coinbase": False}], "vout": [{"scriptpubkey_type": "p2pkh"}], "fee": 0, "weight": 800, "size": 200} for _ in range(2)]
        + [
            {"vin": [{"is_coinbase": False}], "vout": [{"scriptpubkey_type": "p2pkh"}], "fee": (50 - i * 10) * 200, "weight": 800, "size": 200}
            for i in range(4)
        ]
    )
    tpl_prio = extract_block_template_fingerprint(
        prio_txs, height=180_000, block_size=248_000, block_weight=992_000, tx_count=350, coinbase_payout_sats=5_000_000_000 + 40_000
    )
    assert tpl_prio["ordering_mode"] == "priority_mixed"
    assert tpl_prio["soft_cap_tier"] == "cap_250kb"
    assert tpl_prio["includes_zero_fee"] is True

    # Fee-forfeiture quirk (coinbase claims exact subsidy even though txs paid fees)
    tpl_forfeit = extract_block_template_fingerprint(
        desc_txs, height=180_000, block_size=248_000, block_weight=992_000, tx_count=7, coinbase_payout_sats=5_000_000_000
    )
    assert tpl_forfeit["fee_claim_status"] == "forfeited_tx_fees"

    wa = WalletProfile("1TplA", "p2pkh_or_p2pk", 1, mined_blocks=[_make_block(180_000, T0_2009 + 100_000, 123, 5, tx_count=350, block_template=tpl_prio)])
    wb = WalletProfile("1TplB", "p2pkh_or_p2pk", 1, mined_blocks=[_make_block(180_010, T0_2009 + 106_000, 456, 6, tx_count=340, block_template=tpl_prio)])
    wc = WalletProfile("1TplC", "p2pkh_or_p2pk", 1, mined_blocks=[_make_block(180_020, T0_2009 + 112_000, 789, 7, tx_count=2000, block_template=tpl_desc)])
    wf1 = WalletProfile("1ForfA", "p2pkh_or_p2pk", 1, mined_blocks=[_make_block(180_001, T0_2009 + 100_500, 111, 5, tx_count=7, block_template=tpl_forfeit)])
    wf2 = WalletProfile("1ForfB", "p2pkh_or_p2pk", 1, mined_blocks=[_make_block(180_005, T0_2009 + 102_500, 222, 6, tx_count=7, block_template=tpl_forfeit)])

    assert (analyze_block_policy(wa, wb).score or 0.0) >= 80.0
    assert (analyze_block_policy(wa, wc).score or 100.0) <= 30.0
    assert analyze_block_policy(wf1, wf2).score == 82.0
    assert analyze_block_policy(wf1, wa).score == 22.0


# ---------------------------------------------------------------------------
# 3. Expanded Cross-Chain Airdrop & Historical Fork Forensics (XEC + CLAM + BTG)
# ---------------------------------------------------------------------------


def test_crosschain_xec_protobuf_and_clam_btg_forensics() -> None:
    """Verify deterministic CLAM/BTG derivation, Chronik XEC protobuf decoding, and multi-chain fork scoring."""
    h160_a = bytes.fromhex("119b098e2e980a229e139a9ed01a469e518e6f26")
    h160_b = bytes.fromhex("62e907b15cbf27d5425399ebf6f0fb50ebb88f18")
    h160_vault = bytes.fromhex("aa" * 20)
    addr_a = encode_base58check(0x00, h160_a)
    addr_b = encode_base58check(0x00, h160_b)
    addr_vault = encode_base58check(0x00, h160_vault)

    clam_a = btc_to_clam_address(addr_a)
    btg_a = btc_to_btg_address(addr_a)
    assert clam_a is not None and clam_a.startswith("x")
    assert btg_a is not None and btg_a.startswith("G")

    # Build valid Chronik protobuf TxHistoryPage where addr_a and addr_b co-spend to addr_vault post-XEC fork
    txid_le = bytes.fromhex("ef" * 32)
    spk_a = b"\x76\xa9\x14" + h160_a + b"\x88\xac"
    spk_b = b"\x76\xa9\x14" + h160_b + b"\x88\xac"
    spk_vault = b"\x76\xa9\x14" + h160_vault + b"\x88\xac"
    tx_msg = (
        _pb_field_bytes(1, txid_le)
        + _pb_field_bytes(3, _pb_field_bytes(3, spk_a) + _pb_field_varint(4, 1_000_000))
        + _pb_field_bytes(3, _pb_field_bytes(3, spk_b) + _pb_field_varint(4, 1_000_000))
        + _pb_field_bytes(4, _pb_field_varint(1, 1_900_000) + _pb_field_bytes(2, spk_vault))
        + _pb_field_bytes(8, _pb_field_varint(1, XEC_FORK_HEIGHT + 500))
    )
    page_blob = _pb_field_bytes(1, tx_msg) + _pb_field_varint(2, 1) + _pb_field_varint(3, 1)

    parsed_a = decode_chronik_xec_history(page_blob, addr_a)
    parsed_b = decode_chronik_xec_history(page_blob, addr_b)
    assert parsed_a["post_fork_spend_txids"] == [txid_le[::-1].hex()]
    assert addr_b in parsed_a["co_input_addresses"]
    assert addr_vault in parsed_a["sweep_destinations"]

    wa = WalletProfile(addr_a, "p2pkh_or_p2pk", 1, fork_activity={"checked": True, "xec": parsed_a})
    wb = WalletProfile(addr_b, "p2pkh_or_p2pk", 1, fork_activity={"checked": True, "xec": parsed_b})
    sig_xec = analyze_crosschain_fork_reuse(wa, wb)
    assert sig_xec.score == 96.0 and "XEC" in sig_xec.summary

    # May 2014 CLAM airdrop sweep into shared CLAM consolidation wallet
    wa_clam = WalletProfile(addr_a, "p2pkh_or_p2pk", 1, fork_activity={"checked": True, "clam": {"sweep_destinations": ["xSharedClamVault"]}})
    wb_clam = WalletProfile(addr_b, "p2pkh_or_p2pk", 1, fork_activity={"checked": True, "clam": {"sweep_destinations": ["xSharedClamVault"]}})
    sig_clam = analyze_crosschain_fork_reuse(wa_clam, wb_clam)
    assert sig_clam.score == 86.0 and "CLAM" in sig_clam.summary


# ---------------------------------------------------------------------------
# 4 & 5. AuxPoW Geometry, Non-Minimal Push, Witness Reserved & Unspent P2PK Micro-Forensics
# ---------------------------------------------------------------------------


def test_coinbase_byte_level_auxpow_witness_and_unspent_p2pk() -> None:
    """Verify AuxPoW tree parsing, non-minimal push, witness reserved value, and unspent P2PK key checks."""
    # AuxPoW scriptSig: height push + fabe6d6d + 32B root + merkle_size=8 + merkle_nonce=0x1337c0de
    aux_payload = bytes.fromhex("fabe6d6d") + (b"\xab" * 32) + (8).to_bytes(4, "little") + (0x1337C0DE).to_bytes(4, "little")
    ss_aux = (bytes([3, 0x10, 0x80, 0x03]) + bytes([len(aux_payload)]) + aux_payload).hex()
    parsed = parse_scriptsig(ss_aux, height=230_000)
    assert parsed["has_auxpow"] is True
    assert parsed["auxpow_merkle_size"] == 8
    assert parsed["auxpow_merkle_nonce"] == 0x1337C0DE

    # Non-minimal OP_PUSHDATA1 (4c 02 aa bb -> length 2 pushed with OP_PUSHDATA1 instead of direct push 02)
    ss_nonmin = "04ffff001d4c02aabb"
    assert parse_scriptsig(ss_nonmin, height=100)["non_minimal_push"] is True

    # Unspent P2PK 65B uncompressed vs 33B compressed extraction directly from coinbase vout
    pk65 = "04" + "11" * 64
    pk33 = "02" + "22" * 32
    cb_u = build_coinbase_info(
        {"version": 1, "locktime": 0, "vin": [{"scriptsig": "04ffff001d0105", "sequence": 0xFFFFFFFF}], "vout": [{"value": 5_000_000_000, "scriptpubkey_type": "p2pk", "scriptpubkey": f"41{pk65}ac"}]},
        height=170_000,
    )
    cb_c = build_coinbase_info(
        {"version": 1, "locktime": 0, "vin": [{"scriptsig": "04ffff001d0106", "sequence": 0xFFFFFFFF}], "vout": [{"value": 5_000_000_000, "scriptpubkey_type": "p2pk", "scriptpubkey": f"21{pk33}ac"}]},
        height=170_010,
    )
    assert cb_u.coinbase_pubkey_format == "p2pk_uncompressed_65b"
    assert cb_c.coinbase_pubkey_format == "p2pk_compressed_33b"

    wu1 = WalletProfile("block:170000", "block_target", 1, mined_blocks=[_make_block(170_000, T0_2009 + 90_000_000, 100, 5, coinbase=cb_u)])
    wu2 = WalletProfile("block:170001", "block_target", 1, mined_blocks=[_make_block(170_001, T0_2009 + 90_000_600, 200, 6, coinbase=cb_u)])
    wc1 = WalletProfile("block:170010", "block_target", 1, mined_blocks=[_make_block(170_010, T0_2009 + 90_006_000, 300, 7, coinbase=cb_c)])

    # Exact unspent P2PK public key reuse -> 98.0
    assert analyze_coinbase_outputs(wu1, wu2).score == 98.0
    # 65B uncompressed vs 33B compressed mismatch -> 22.0
    assert analyze_coinbase_outputs(wu1, wc1).score == 22.0

    # Non-zero BIP141 SegWit witness reserved value matching (84.0) vs standard all-zeros (20.0)
    cb_wit_custom = build_coinbase_info(
        {"version": 2, "locktime": 0, "vin": [{"scriptsig": "0300a009", "sequence": 0xFFFFFFFF, "witness": ["deadbeef" + "00" * 28]}], "vout": [{"value": 625_000_000, "scriptpubkey_type": "v0_p2wpkh", "scriptpubkey": "0014" + "aa" * 20}]},
        height=630_000,
    )
    cb_wit_zero = build_coinbase_info(
        {"version": 2, "locktime": 0, "vin": [{"scriptsig": "0301a009", "sequence": 0xFFFFFFFF, "witness": ["00" * 32]}], "vout": [{"value": 625_000_000, "scriptpubkey_type": "v0_p2wpkh", "scriptpubkey": "0014" + "bb" * 20}]},
        height=630_001,
    )
    assert cb_wit_custom.witness_reserved_nonzero is True
    assert cb_wit_zero.witness_reserved_nonzero is False
    ww1 = WalletProfile("1WitA", "p2wpkh", 1, mined_blocks=[_make_block(630_000, 1_589_000_000, 11, 1, version=0x20000000, coinbase=cb_wit_custom)])
    ww2 = WalletProfile("1WitB", "p2wpkh", 1, mined_blocks=[_make_block(630_001, 1_589_000_600, 22, 2, version=0x20000000, coinbase=cb_wit_custom)])
    wwz = WalletProfile("1WitZ", "p2wpkh", 1, mined_blocks=[_make_block(630_002, 1_589_001_200, 33, 3, version=0x20000000, coinbase=cb_wit_zero)])
    assert analyze_coinbase_structure(ww1, ww2).score == 84.0
    assert analyze_coinbase_structure(ww1, wwz).score == 20.0


# ---------------------------------------------------------------------------
# 6. Bayesian LR, BIP320 Mask Exclusion, Single-Block Information Ceiling & EraIndex Round-Trip
# ---------------------------------------------------------------------------


def test_bayesian_lr_disjoint_bip320_and_single_block_ceiling() -> None:
    """Verify Bayesian Patoshi LR, disjoint BIP320 mask exclusion, and single-block information ceiling."""
    # Bayesian LR attached to nonce_patterns evidence
    b_pat = _make_block(100, T0_2009 + 1000, 0x12340005, 4)  # LSB=5 (Patoshi)
    b_gap = _make_block(101, T0_2009 + 1600, 0x1234000E, 5)  # LSB=14 (GAP 10..18)
    w_pat = WalletProfile("1PatLR", "p2pkh_or_p2pk", 1, mined_blocks=[b_pat])
    w_gap = WalletProfile("1GapLR", "p2pkh_or_p2pk", 1, mined_blocks=[b_gap])
    nsig = analyze_nonce_patterns(w_pat, w_gap)
    assert nsig.evidence["bayesian_patoshi_lr_a"] > 4.5
    assert nsig.evidence["bayesian_patoshi_lr_b"] < 0.05

    # Disjoint BIP320 version-rolling bitmasks across >=4 blocks -> exclusion (26.0)
    blks_m1 = [_make_block(700_000 + i, 1_630_000_000 + i * 600, i, i, version=0x20000000 | (1 << (13 + i))) for i in range(4)]
    blks_m2 = [_make_block(700_010 + i, 1_630_006_000 + i * 600, i, i, version=0x20000000 | (1 << (20 + i))) for i in range(4)]
    wm1 = WalletProfile("bc1qm1", "p2wpkh", 4, mined_blocks=blks_m1)
    wm2 = WalletProfile("bc1qm2", "p2wpkh", 4, mined_blocks=blks_m2)
    vsig = analyze_version_rolling(wm1, wm2)
    assert vsig.score == 26.0

    # Single-Block Information Ceiling Guardrail:
    # Two uncorroborated generic 1-block unspent wallets (0 outgoing txs, non-Patoshi, far apart in extraNonce)
    # must NOT falsely cross the 65.0 clustering threshold!
    b_gen_a = _make_block(60_000, T0_2009 + 30_000_000, 0x778899AA, 50)
    b_gen_b = _make_block(60_500, T0_2009 + 30_300_000, 0x665544BB, 52)
    wg_a = WalletProfile("1GenericA", "p2pkh_or_p2pk", 1, mined_blocks=[b_gen_a], txs=[])
    wg_b = WalletProfile("1GenericB", "p2pkh_or_p2pk", 1, mined_blocks=[b_gen_b], txs=[])
    pair = score_pair(wg_a, wg_b)
    assert pair.overall_score <= 62.0
    assert pair.confidence == "low"

    # EraIndex round-trip preserves all new CoinbaseInfo & block_template fields
    cb_rich = CoinbaseInfo(
        bip34_height=None,
        push_tokens=["ffff001d", "05"],
        ascii_tags=[],
        detected_pool=None,
        has_auxpow=True,
        auxpow_hash="ab" * 32,
        auxpow_merkle_size=4,
        auxpow_merkle_nonce=0xCAFEBABE,
        extra_nonce_int=5,
        extra_nonce_hex="05",
        extra_nonce_len=1,
        tx_version=1,
        tx_locktime=0,
        sequence=0xFFFFFFFF,
        witness_hex="",
        op_return_protocols=[],
        payout_script_types=["p2pk"],
        vout_count=1,
        coinbase_pubkey_format="p2pk_uncompressed_65b",
        coinbase_pubkey_hex="04" + "33" * 64,
        non_minimal_push=True,
        extra_nonce_offset=5,
        witness_reserved_nonzero=False,
        output_order_signature="p2pk",
        coinbase_payout_sats=5_000_000_000,
    )
    blk_rich = _make_block(12345, T0_2009 + 50_000, 42, 5, coinbase=cb_rich, block_template={"ordering_mode": "priority_mixed"})
    blk_rich.next_block_timestamp = T0_2009 + 50_600
    with EraIndex(":memory:") as idx:
        idx.put_block(blk_rich)
        got = idx.get_block(12345)
        assert got is not None
        assert got.coinbase.auxpow_merkle_size == 4
        assert got.coinbase.auxpow_merkle_nonce == 0xCAFEBABE
        assert got.coinbase.coinbase_pubkey_format == "p2pk_uncompressed_65b"
        assert got.coinbase.non_minimal_push is True
        assert got.coinbase.extra_nonce_offset == 5
        assert got.block_template == {"ordering_mode": "priority_mixed"}
        assert got.next_block_timestamp == T0_2009 + 50_600


# ---------------------------------------------------------------------------
# 7. Two-Sided Neighbor-Bracket Clock Outliers & Unsynced RTC Crystal Drift
# ---------------------------------------------------------------------------


def test_two_sided_clock_bracket_fast_spike_slow_dip_and_synced_deadzone() -> None:
    """Verify two-sided fast-clock spikes, slow-clock dips, outlier exclusion, and synced dead-zone neutrality."""
    # Block A: PC clock is +1,000s fast -> parent is 600s earlier in true time, next block reverses backward by 400s!
    b_fast_a = _make_block(5000, T0_2009 + 10_000 + 1000, 0x11223344, 10)
    b_fast_a.prev_block_timestamp = T0_2009 + 10_000 - 600
    b_fast_a.next_block_timestamp = T0_2009 + 10_000 + 600  # < b_fast_a.timestamp (reversal!)

    res_fa = compute_two_sided_clock_residual(b_fast_a)
    assert res_fa["is_fast_spike"] is True
    assert res_fa["outlier_confirmed"] is True
    assert res_fa["residual_sec"] == 1000.0
    assert res_fa["clock_class"] == "fast_outlier_spike"

    # Block B (3 days later): Same unsynced PC (+1,040s fast)
    b_fast_b = _make_block(5430, T0_2009 + 270_000 + 1040, 0x22334455, 12)
    b_fast_b.prev_block_timestamp = T0_2009 + 270_000 - 600
    b_fast_b.next_block_timestamp = T0_2009 + 270_000 + 600

    # Block C (same week): Slow-clock PC (-950s slow -> reverses backward against parent!)
    b_slow_c = _make_block(5200, T0_2009 + 130_000 - 950, 0x33445566, 15)
    b_slow_c.prev_block_timestamp = T0_2009 + 130_000 - 600  # > b_slow_c.timestamp (reversal!)
    b_slow_c.next_block_timestamp = T0_2009 + 130_000 + 600
    res_sc = compute_two_sided_clock_residual(b_slow_c)
    assert res_sc["is_slow_dip"] is True
    assert res_sc["clock_class"] == "slow_outlier_dip"

    # Block D & E: Normal NTP-synced PCs (+30s and -25s) -> must stay in neutral dead-zone!
    b_sync_d = _make_block(5100, T0_2009 + 70_000 + 30, 0x44556677, 20)
    b_sync_d.prev_block_timestamp = T0_2009 + 70_000 - 600
    b_sync_d.next_block_timestamp = T0_2009 + 70_000 + 600
    b_sync_e = _make_block(5150, T0_2009 + 100_000 - 25, 0x55667788, 22)
    b_sync_e.prev_block_timestamp = T0_2009 + 100_000 - 600
    b_sync_e.next_block_timestamp = T0_2009 + 100_000 + 600
    assert compute_two_sided_clock_residual(b_sync_d)["clock_class"] == "normal_synced"

    wa = WalletProfile("1FastA", "p2pkh_or_p2pk", 1, mined_blocks=[b_fast_a])
    wb = WalletProfile("1FastB", "p2pkh_or_p2pk", 1, mined_blocks=[b_fast_b])
    wc = WalletProfile("1SlowC", "p2pkh_or_p2pk", 1, mined_blocks=[b_slow_c])
    wd = WalletProfile("1SyncD", "p2pkh_or_p2pk", 1, mined_blocks=[b_sync_d])
    we = WalletProfile("1SyncE", "p2pkh_or_p2pk", 1, mined_blocks=[b_sync_e])

    # Matching extreme fast-clock spikes -> corroboration (78.0)
    sig_match = analyze_clock_skew_and_era(wa, wb)
    assert sig_match.score == 78.0
    assert sig_match.evidence["two_sided_confirmed_spikes"] == [1, 1]

    # Fast-clock outlier vs slow-clock outlier OR synced PC -> strong exclusion (16.0)
    assert analyze_clock_skew_and_era(wa, wc).score == 16.0
    assert analyze_clock_skew_and_era(wa, wd).score == 16.0

    # Two normal synced PCs -> strictly neutral small-sample score (60.0, low confidence)
    sig_sync = analyze_clock_skew_and_era(wd, we)
    assert sig_sync.score == 60.0 and sig_sync.confidence == "low"


def test_rtc_crystal_drift_ppm_fit_and_ransac_extrapolation() -> None:
    """Fit +100 ppm unsynced crystal clock drift on Track A and extrapolate to rebooted Track B."""
    # True UTC timeline: 1 block every 600s. Competing miners are NTP-synced (0s offset).
    # Unsynced miner PC starts +600s fast at T0 and drifts at +100 ppm (+8.64 s/day).
    ppm = 100.0
    t_origin = T0_2009 + 1_000_000

    def _build_window(start_h: int, n_miner: int, step_h: int, offset_fn: Any, extra_start: int) -> tuple[list[BlockRecord], list[BlockRecord]]:
        miner_blks: list[BlockRecord] = []
        nbr_blks: list[BlockRecord] = []
        for i in range(n_miner):
            mh = start_h + i * step_h
            true_t = t_origin + (mh - 10_000) * 600
            off = int(round(offset_fn(true_t)))
            mb = _make_block(
                height=mh,
                ts=true_t + off,
                nonce=0x11000000 | (20 + (i % 8)),  # Patoshi band
                extra_nonce=extra_start + i * 12,
                mediantime=true_t - 3300,
            )
            mb.prev_block_timestamp = true_t - 600
            mb.next_block_timestamp = true_t + 600
            miner_blks.append(mb)
            # Add synced competing neighbors at mh-2, mh-1, mh+1, mh+2
            for dh in (-2, -1, 1, 2):
                nh = mh + dh
                nt = true_t + dh * 600
                nbr_blks.append(_make_block(height=nh, ts=nt, nonce=0x88990000 + nh, extra_nonce=9000 + (nh % 17), mediantime=nt - 3300))
        return miner_blks, nbr_blks

    # Track A: 8 miner blocks spanning ~4.2 days (step 85 blocks = ~14.2h each)
    drift_fn = lambda t: 600.0 + (ppm * 1e-6) * (t - t_origin)
    m_a, n_a = _build_window(10_000, 8, 85, drift_fn, extra_start=10)
    # Track B: 14 days later (~2016 blocks later), same PC after reboot, drifted to ~+755s
    m_b, n_b = _build_window(12_100, 8, 85, drift_fn, extra_start=15)
    # Track C: 14 days later, DIFFERENT synced PC (0s offset) with same hashrate
    m_c, n_c = _build_window(12_100, 8, 85, lambda _t: 0.0, extra_start=15)

    # Verify direct Theil-Sen ppm fit on Track A
    nbr_map_a = {b.height: b.timestamp for b in n_a}
    fit_a = fit_clock_drift_ppm(m_a, nbr_map_a)
    assert fit_a["significant_clock_signal"] is True
    assert fit_a["drift_ppm"] is not None and 85.0 <= fit_a["drift_ppm"] <= 115.0

    # Verify RANSAC cohort extrapolation matches Track A -> Track B (drifted PC)
    wa = WalletProfile("1DriftA", "p2pkh_or_p2pk", 1, mined_blocks=[m_a[2]], neighbor_blocks=m_a + n_a)
    wb = WalletProfile("1DriftB", "p2pkh_or_p2pk", 1, mined_blocks=[m_b[3]], neighbor_blocks=m_b + n_b)
    wc = WalletProfile("1SyncedC", "p2pkh_or_p2pk", 1, mined_blocks=[m_c[3]], neighbor_blocks=m_c + n_c)

    sig_same = analyze_neighbor_ransac_cloud(wa, wb)
    assert sig_same.evidence.get("rtc_drift_match") is True
    assert (sig_same.score or 0.0) >= 80.0

    sig_diff = analyze_neighbor_ransac_cloud(wa, wc)
    assert sig_diff.evidence.get("rtc_drift_match") is False
    assert (sig_diff.score or 100.0) < (sig_same.score or 0.0)
