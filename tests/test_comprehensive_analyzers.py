"""Comprehensive unit and branch-coverage tests across all MinerDNA analyzers, extractors, patoshi, and scorer."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from miner_forensics.analyzer import (
    ALL_ANALYZERS,
    analyze_block_policy,
    analyze_block_time_differences,
    analyze_circadian_sleep,
    analyze_clock_skew_and_era,
    analyze_coinbase_outputs,
    analyze_coinbase_structure,
    analyze_crosschain_fork_reuse,
    analyze_dormant_awakening,
    analyze_ecdsa_signatures,
    analyze_extranonce_continuity,
    analyze_hardware_generation,
    analyze_neighbor_ransac_cloud,
    analyze_nonce_nibbles,
    analyze_nonce_patterns,
    analyze_onchain_graph,
    analyze_peel_chain_2hop,
    analyze_tx_behavior,
    analyze_version_rolling,
)
from miner_forensics.citations import CITATIONS, format_short_cites, resolve_citations
from miner_forensics.context_cloud import fit_ransac_extranonce_tracks
from miner_forensics.extractor import (
    BIP34_ACTIVATION_HEIGHT,
    SECP256K1_HALF_N,
    _decode_cscript_num,
    _read_push_tokens,
    build_coinbase_info,
    classify_scriptpubkey_hex,
    decode_op_returns,
    detect_guarded_change_output,
    detect_pool_from_tags,
    extract_circadian_profile,
    extract_ecdsa_fingerprint,
    extract_extranonce_restart_timestamps,
    extract_nonce_nibbles,
    extract_nonce_scan_profile,
    extract_tx_fingerprint,
    extract_version_rolling,
    is_dust_or_spam_tx,
    is_patoshi_lsb,
    parse_der_signature,
    parse_scriptsig,
    patoshi_lsb_subband,
)
from miner_forensics.models import (
    BlockRecord,
    SignalResult,
    TxInput,
    TxOutput,
    TxRecord,
    WalletProfile,
)
from miner_forensics.patoshi import assess_satoshi_attribution
from miner_forensics.report import PATOSHI_CHECK_EXPLANATIONS, SIGNAL_EXPLANATIONS
from miner_forensics.scorer import analyze_wallets, cluster_wallets, score_pair

T0_2009 = 1_231_470_000  # Jan 2009 UTC base
T0_2010 = 1_274_000_000  # May 2010 UTC base
T0_2020 = 1_589_500_000  # May 2020 UTC base
T0_2025 = 1_745_000_000  # Apr 2025 UTC base


def _encode_int_cscript(val: int) -> bytes:
    return val.to_bytes((val.bit_length() + 7) // 8 or 1, "little")


def _push_item(data: bytes) -> bytes:
    return bytes([len(data)]) + data


def _make_der_scriptsig(
    r_int: int,
    s_int: int,
    pubkey_mode: str = "uncompressed_65b",
    sighash: int | None = 0x01,
    non_strict_r: bool = False,
) -> str:
    def enc_der_int(v: int, force_pad: bool = False) -> bytes:
        raw = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if force_pad:
            raw = b"\x00" + (raw[0:1] if (raw[0] & 0x7F) == raw[0] else raw)
            if raw[1] & 0x80:
                raw = b"\x00" + bytes([raw[1] & 0x7F]) + raw[2:]
        elif raw[0] & 0x80:
            raw = b"\x00" + raw
        return bytes([0x02, len(raw)]) + raw

    rb = enc_der_int(r_int, force_pad=non_strict_r)
    sb = enc_der_int(s_int, force_pad=False)
    seq = rb + sb
    sig_tok = bytes([0x30, len(seq)]) + seq
    if sighash is not None:
        sig_tok += bytes([sighash])

    payload = _push_item(sig_tok)
    if pubkey_mode == "uncompressed_65b":
        pk = b"\x04" + b"\x11" * 64
        payload += _push_item(pk)
    elif pubkey_mode == "compressed_33b":
        pk = b"\x02" + b"\x22" * 32
        payload += _push_item(pk)
    elif pubkey_mode == "p2pk_implicit":
        pass
    return payload.hex()


def _make_block(
    height: int,
    timestamp: int,
    nonce: int,
    extra_nonce: int | None = 1,
    version: int = 1,
    mediantime: int | None = None,
    prev_block_timestamp: int | None = None,
    difficulty: float = 1.0,
    tx_count: int = 1,
    weight: int = 860,
    payout: str = "1MinerA",
    payout_type: str = "p2pk",
    pool_tag: str = "",
    extra_op_returns: list[dict[str, str]] | None = None,
    cb_tx_version: int = 1,
    cb_sequence: int = 0xFFFFFFFF,
    has_auxpow: bool = False,
    scriptsig_override: str | None = None,
) -> BlockRecord:
    if scriptsig_override is not None:
        ss = scriptsig_override
    elif height < BIP34_ACTIVATION_HEIGHT:
        ss_bytes = _push_item(bytes.fromhex("ffff001d"))
        if extra_nonce is not None:
            en_b = _encode_int_cscript(extra_nonce)
            ss_bytes += _push_item(en_b)
        if pool_tag:
            ss_bytes += _push_item(pool_tag.encode("ascii"))
        if has_auxpow:
            ss_bytes += bytes.fromhex("fabe6d6d") + (b"\xaa" * 32)
        ss = ss_bytes.hex()
    else:
        h_b = _encode_int_cscript(height)
        ss_bytes = _push_item(h_b)
        if pool_tag:
            ss_bytes += _push_item(pool_tag.encode("ascii"))
        if extra_nonce is not None:
            en_b = int(extra_nonce).to_bytes(8, "little", signed=False)
            ss_bytes += _push_item(en_b)
        if has_auxpow:
            ss_bytes += bytes.fromhex("fabe6d6d") + (b"\xaa" * 32)
        ss = ss_bytes.hex()

    vouts: list[dict[str, object]] = [
        {
            "scriptpubkey_type": payout_type,
            "scriptpubkey_address": payout,
            "scriptpubkey": "41" + "04" * 64 + "ac" if payout_type == "p2pk" else "76a914" + "11" * 20 + "88ac",
        }
    ]
    for op_item in extra_op_returns or []:
        vouts.append(op_item)

    cb = build_coinbase_info(
        {
            "version": cb_tx_version,
            "locktime": 0,
            "vin": [{"scriptsig": ss, "sequence": cb_sequence, "witness": []}],
            "vout": vouts,
        },
        height=height,
    )
    mt = mediantime if mediantime is not None else (timestamp - 1200)
    prev_ts = prev_block_timestamp if prev_block_timestamp is not None else (timestamp - 600)
    return BlockRecord(
        block_hash=f"bhash_{height}",
        height=height,
        version=version,
        timestamp=timestamp,
        mediantime=mt,
        prev_block_timestamp=prev_ts,
        nonce=nonce,
        bits=0x1D00FFFF,
        difficulty=difficulty,
        tx_count=tx_count,
        size=max(200, weight // 4),
        weight=weight,
        merkle_root=f"mrk_{height}",
        previousblockhash=f"bhash_{height - 1}" if height > 0 else None,
        coinbase=cb,
        payout_addresses=[payout],
    )


def _make_tx(
    txid: str,
    inputs: list[TxInput],
    outputs: list[TxOutput],
    version: int = 1,
    locktime: int = 0,
    size: int = 225,
    weight: int = 900,
    fee: int = 10_000,
    confirmed: bool = True,
    block_height: int | None = 1000,
    block_time: int | None = T0_2009 + 86_400,
    is_coinbase: bool = False,
) -> TxRecord:
    return TxRecord(
        txid=txid,
        version=version,
        locktime=locktime,
        size=size,
        weight=weight,
        fee=fee,
        confirmed=confirmed,
        block_height=block_height,
        block_hash=f"blk_{block_height}" if block_height is not None else None,
        block_time=block_time,
        is_coinbase=is_coinbase,
        inputs=inputs,
        outputs=outputs,
    )


def _make_wallet(
    target_id: str,
    blocks: list[BlockRecord] | None = None,
    txs: list[TxRecord] | None = None,
    address_type: str = "p2pkh_or_p2pk",
    is_block_target: bool = False,
    neighbor_blocks: list[BlockRecord] | None = None,
    fork_activity: dict | None = None,
    hop1_profiles: dict | None = None,
    notes: list[str] | None = None,
) -> WalletProfile:
    blks = blocks or []
    tx_list = txs or []
    return WalletProfile(
        target_id=target_id,
        address_type=address_type,
        total_tx_count=len(tx_list),
        mined_blocks=blks,
        txs=tx_list,
        is_block_target=is_block_target,
        notes=notes or [],
        neighbor_blocks=neighbor_blocks or [],
        fork_activity=fork_activity or {},
        hop1_profiles=hop1_profiles or {},
    )


def _utc_ts(year: int, month: int, day: int, hour: int, minute: int = 0) -> int:
    return int(datetime(year, month, day, hour, minute, tzinfo=timezone.utc).timestamp())


# ---------------------------------------------------------------------------
# 1. Citations
# ---------------------------------------------------------------------------


def test_citations_registry_and_helpers() -> None:
    assert len(CITATIONS) == 30
    for key, ref in CITATIONS.items():
        assert ref.key == key
        assert ref.authors
        assert ref.short_cite
        assert 1950 <= ref.year <= 2030
        assert ref.title and ref.venue and ref.url and ref.contribution

    resolved = resolve_citations(["noncontinuous_2025", "lerner_2013", "lerner_2013", "unknown_key", "mardia_1972"])
    assert [r.key for r in resolved] == ["mardia_1972", "lerner_2013", "noncontinuous_2025"]

    assert format_short_cites([]) == ""
    assert format_short_cites(["unknown_xyz"]) == ""
    formatted = format_short_cites(["whale_alert_2020", "lerner_2013"])
    assert formatted == "[Lerner 2013; Whale Alert 2020]"

    assert len(SIGNAL_EXPLANATIONS) == len(ALL_ANALYZERS)
    assert len(PATOSHI_CHECK_EXPLANATIONS) == 7


# ---------------------------------------------------------------------------
# 2. Extractor Edge Cases & Phase 1/2/3 Helpers
# ---------------------------------------------------------------------------


def test_read_push_tokens_and_scriptsig_variants() -> None:
    # OP_0 + OP_16 + OP_PUSHDATA1 (4c) + OP_PUSHDATA2 (4d) + OP_PUSHDATA4 (4e) + trailing opcode
    p1 = b"\x4c\x03abc"
    p2 = b"\x4d\x02\x00de"
    p4 = b"\x4e\x02\x00\x00\x00fg"
    raw = b"\x00\x60" + p1 + p2 + p4 + b"\xac"
    tokens, rem = _read_push_tokens(raw)
    assert tokens == [b"", b"\x10", b"abc", b"de", b"fg"]
    assert rem == b"\xac"

    # Truncated pushes exit safely without raising
    for truncated in (b"\x05\x01\x02", b"\x4c", b"\x4c\x05ab", b"\x4d\x01", b"\x4d\x05\x00ab", b"\x4e\x01\x00", b"\x4e\x05\x00\x00\x00a"):
        t_out, r_out = _read_push_tokens(truncated)
        assert isinstance(t_out, list) and len(r_out) >= 1

    assert _decode_cscript_num(b"") == 0
    assert _decode_cscript_num(b"\x05") == 5
    assert _decode_cscript_num(b"\x85") == -5

    # Pre-BIP34 OP_5 extraNonce shortcut & AuxPoW without full 32B root
    ss_op5 = "04ffff001d" + "55" + "fabe6d6d" + "11223344"
    parsed_op5 = parse_scriptsig(ss_op5, height=100)
    assert parsed_op5["extra_nonce_int"] == 5
    assert parsed_op5["has_auxpow"] is True
    assert parsed_op5["auxpow_hash"] is None

    # Pre-BIP34 oversized >8B candidate keeps extra_nonce_int=None
    ss_huge = "04ffff001d" + "0a" + ("aa" * 10)
    parsed_huge = parse_scriptsig(ss_huge, height=100)
    assert parsed_huge["extra_nonce_int"] is None
    assert parsed_huge["extra_nonce_len"] == 10

    # Post-BIP34 OP_0 height + remainder fallback for extraNonce
    ss_post_rem = "00" + "08" + b"/ViaBTC/".hex() + "ac01020304"
    parsed_rem = parse_scriptsig(ss_post_rem, height=BIP34_ACTIVATION_HEIGHT + 10)
    assert parsed_rem["bip34_height"] == 0
    assert parsed_rem["detected_pool"] == "ViaBTC"
    assert parsed_rem["extra_nonce_hex"] == "ac01020304"
    assert detect_pool_from_tags([]) is None


def test_op_returns_script_types_subbands_and_dust() -> None:
    vouts = [
        {"scriptpubkey_type": "op_return", "scriptpubkey": "6a24aa21a9ed" + "00" * 32},
        {"scriptpubkey_type": "op_return", "scriptpubkey": "6a4c0c52534b424c4f434b" + "11" * 4},
        {"scriptpubkey_type": "op_return", "scriptpubkey": "6a07737973" + "22" * 4},
        {"scriptpubkey_type": "op_return", "scriptpubkey": "6a094558534154" + "33" * 4},
        {"scriptpubkey_type": "op_return", "scriptpubkey": "6a08434f5245" + "44" * 4},
        {"scriptpubkey_type": "op_return", "scriptpubkey": "6a086f6d6e69" + "55" * 4},
        {"scriptpubkey_type": "op_return", "scriptpubkey": "6a04deadbeef"},
        {"scriptpubkey_type": "op_return", "scriptpubkey": "6a"},
    ]
    assert decode_op_returns(vouts) == [
        "witness_commitment",
        "RSKBLOCK",
        "syscoin",
        "EXSAT",
        "COREDAO",
        "omni",
        "op_return:deadbeef",
        "op_return:empty",
    ]

    assert classify_scriptpubkey_hex("") == "unknown"
    assert classify_scriptpubkey_hex("6a0401020304") == "op_return"
    assert classify_scriptpubkey_hex("76a914" + "aa" * 20 + "88ac") == "p2pkh"
    assert classify_scriptpubkey_hex("a914" + "bb" * 20 + "87") == "p2sh"
    assert classify_scriptpubkey_hex("41" + "04" + "cc" * 64 + "ac") == "p2pk"
    assert classify_scriptpubkey_hex("21" + "02" + "dd" * 32 + "ac") == "p2pk"
    assert classify_scriptpubkey_hex("0014" + "ee" * 20) == "v0_p2wpkh"
    assert classify_scriptpubkey_hex("0020" + "ff" * 32) == "v0_p2wsh"
    assert classify_scriptpubkey_hex("5120" + "12" * 32) == "v1_p2tr"
    assert classify_scriptpubkey_hex("deadbeef") == "unknown"

    expected_bands = [
        (0, "B0 (0..9)", True),
        (9, "B0 (0..9)", True),
        (10, "GAP (10..18)", False),
        (18, "GAP (10..18)", False),
        (19, "B1 (19..28)", True),
        (29, "B2 (29..38)", True),
        (39, "B3 (39..48)", True),
        (49, "B4 (49..58)", True),
        (58, "B4 (49..58)", True),
        (59, "OUT (59..255)", False),
        (255, "OUT (59..255)", False),
    ]
    for lsb, band_lbl, pat_ok in expected_bands:
        assert patoshi_lsb_subband(lsb) == band_lbl
        assert is_patoshi_lsb(lsb) is pat_ok

    vr_legacy = extract_version_rolling(2)
    assert vr_legacy == {"base": 2, "rolled_bits": 0, "bip320_bits": 0, "non_bip320_bits": 0}
    vr_bip320 = extract_version_rolling(0x20002000)
    assert vr_bip320["bip320_bits"] == 0x2000 and vr_bip320["non_bip320_bits"] == 0
    vr_non_std = extract_version_rolling(0x20000004)
    assert vr_non_std["non_bip320_bits"] == 4

    # is_dust_or_spam_tx cases
    cb_tx = _make_tx("cb", [TxInput("", 0, None, 5_000_000_000, True, 0)], [TxOutput(0, "1A", 5_000_000_000, "p2pkh", "")], is_coinbase=True)
    assert is_dust_or_spam_tx(cb_tx, "1A") is False
    out_tx = _make_tx("out", [TxInput("t", 0, "1A", 100_000, False, 0)], [TxOutput(0, "1A", 1_000, "p2pkh", "")])
    assert is_dust_or_spam_tx(out_tx, "1A") is False
    unrelated_tx = _make_tx("unrel", [TxInput("t", 0, "1X", 100_000, False, 0)], [TxOutput(0, "1Y", 100, "p2pkh", "")])
    assert is_dust_or_spam_tx(unrelated_tx, "1A") is False
    exact_50k = _make_tx("ok50k", [TxInput("t", 0, "1X", 60_000, False, 0)], [TxOutput(0, "1A", 50_000, "p2pkh", ""), TxOutput(1, "1Y", 9_000, "p2pkh", "")])
    assert is_dust_or_spam_tx(exact_50k, "1A") is False
    spam_batch = _make_tx("spam10", [TxInput("t", 0, "1X", 900_000, False, 0)], [TxOutput(i, "1A" if i == 0 else f"1R{i}", 75_000, "p2pkh", "") for i in range(10)])
    assert is_dust_or_spam_tx(spam_batch, "1A") is True
    large_batch = _make_tx("ok100k", [TxInput("t", 0, "1X", 2_000_000, False, 0)], [TxOutput(i, "1A" if i == 0 else f"1R{i}", 100_000, "p2pkh", "") for i in range(10)])
    assert is_dust_or_spam_tx(large_batch, "1A") is False


def test_der_signature_and_change_heuristics() -> None:
    assert parse_der_signature("") is None
    assert parse_der_signature("zzzz") is None
    assert parse_der_signature("0430010203") is None

    # p2pk_implicit (only 1 push token in scriptSig)
    ss_p2pk = _make_der_scriptsig(12345, SECP256K1_HALF_N + 50, pubkey_mode="p2pk_implicit")
    sig_p2pk = parse_der_signature(ss_p2pk)
    assert sig_p2pk is not None
    assert sig_p2pk["pubkey_type"] == "p2pk_implicit"
    assert sig_p2pk["is_high_s"] is True

    # Non-strict DER (extra leading zero in r) & compressed pubkey
    ss_ns = _make_der_scriptsig(0x20, 0x30, pubkey_mode="compressed_33b", non_strict_r=True)
    sig_ns = parse_der_signature(ss_ns)
    assert sig_ns is not None
    assert sig_ns["non_strict_der"] is True
    assert sig_ns["pubkey_type"] == "compressed_33b"

    # ECDSA signer profiles: standard_low_s_non_grinding vs small_sample_low_s vs none
    assert extract_ecdsa_fingerprint([], "1A")["signer_profile"] == "none"
    low_r_high_r = _make_tx(
        "t_std",
        [TxInput("p1", 0, "1A", 1_000_000, False, 0xFFFFFFFF, _make_der_scriptsig((1 << 255) + 5, 100, "compressed_33b"))],
        [TxOutput(0, "1B", 900_000, "p2pkh", "")],
    )
    assert extract_ecdsa_fingerprint([low_r_high_r], "1A")["signer_profile"] == "standard_low_s_non_grinding"
    small_low = _make_tx(
        "t_sm",
        [TxInput("p2", 0, "1A", 1_000_000, False, 0xFFFFFFFF, _make_der_scriptsig(1 << 200, 1 << 190, "compressed_33b"))],
        [TxOutput(0, "1B", 900_000, "p2pkh", "")],
    )
    assert extract_ecdsa_fingerprint([small_low], "1A")["signer_profile"] == "small_sample_low_s"

    # detect_guarded_change_output branches
    assert detect_guarded_change_output(_make_tx("cb", [], [TxOutput(0, "1A", 5000, "p2pkh", "")], is_coinbase=True))["reason"] == "coinbase"
    sw = detect_guarded_change_output(_make_tx("sw", [TxInput("a", 0, "1A", 100000, False, 0)], [TxOutput(0, "1Sink", 90000, "p2pkh", ""), TxOutput(1, None, 0, "op_return", "6a")]))
    assert sw["is_single_output_sweep"] is True and sw["sweep_address"] == "1Sink"

    cj_tx = _make_tx(
        "cj",
        [TxInput(f"in{i}", 0, f"1In{i}", 100_000, False, 0) for i in range(10)],
        [TxOutput(i, f"1Out{i}", 50_000, "p2pkh", "") for i in range(4)],
    )
    assert detect_guarded_change_output(cj_tx)["reason"] == "coinjoin"

    multi3 = _make_tx("m3", [TxInput("a", 0, "1A", 500_000, False, 0)], [TxOutput(i, f"1O{i}", 100_000 + i, "p2pkh", "") for i in range(3)])
    assert detect_guarded_change_output(multi3)["reason"] == "multi_output_not_2"

    eq_dust = _make_tx("eq", [TxInput("a", 0, "1A", 200_000, False, 0)], [TxOutput(0, "1B", 90_000, "p2pkh", ""), TxOutput(1, "1C", 90_000, "p2pkh", "")])
    assert detect_guarded_change_output(eq_dust)["reason"] == "equal_or_dust"

    reuse0 = _make_tx("r0", [TxInput("a", 0, "1Self", 500_000, False, 0)], [TxOutput(0, "1Self", 200_000, "p2pkh", ""), TxOutput(1, "1Pay", 290_000, "p2pkh", "")])
    res_r0 = detect_guarded_change_output(reuse0)
    assert res_r0["change_pos_01"] == 0 and res_r0["confidence"] == "high"

    # Consensus: optimal_change + power_of_ten + fresh_address (pos 0 vs pos 1)
    cons0 = _make_tx(
        "c0",
        [TxInput("a", 0, "1A", 500_000, False, 0), TxInput("b", 0, "1A", 600_000, False, 0)],
        [TxOutput(0, "1Fresh", 123_456, "v0_p2wpkh", ""), TxOutput(1, "1Exch", 900_000, "p2pkh", "")],
    )
    res_c0 = detect_guarded_change_output(cons0, known_addr_tx_counts={"1Fresh": 1, "1Exch": 25})
    assert res_c0["change_pos_01"] == 0 and set(res_c0["votes"]) == {"optimal_change", "power_of_ten", "fresh_address"}

    # Script type match (v0_p2wpkh normalization) + p2pk exemption
    script_cons = _make_tx(
        "sc",
        [
            TxInput("a", 0, "bc1q_a", 500_000, False, 0, prev_scriptpubkey_type="v0_p2wpkh"),
            TxInput("b", 0, "bc1q_a", 500_000, False, 0, prev_scriptpubkey_type="v0_p2wpkh"),
        ],
        [TxOutput(0, "1Dest", 800_000, "p2pkh", ""), TxOutput(1, "bc1q_chg", 123_456, "v0_p2wpkh", "")],
    )
    res_sc = detect_guarded_change_output(script_cons)
    assert res_sc["change_pos_01"] == 1 and "script_type_match" in res_sc["votes"]

    p2pk_exempt = _make_tx(
        "pkex",
        [TxInput("a", 0, "1Old", 500_000, False, 0, prev_scriptpubkey_type="p2pk")],
        [TxOutput(0, "1Pay", 400_000, "p2pkh", ""), TxOutput(1, "1Chg", 90_123, "p2pk", "")],
    )
    assert "script_type_match" not in detect_guarded_change_output(p2pk_exempt)["votes"]

    # Conflicting votes abstain
    conflict = _make_tx(
        "conf",
        [TxInput("a", 0, "bc1q_a", 500_000, False, 0, prev_scriptpubkey_type="p2wpkh")],
        [TxOutput(0, "1Pay", 400_000, "p2pkh", ""), TxOutput(1, "bc1q_x", 99_123, "v0_p2wpkh", "")],
    )
    res_conf = detect_guarded_change_output(conflict, known_addr_tx_counts={"1Pay": 1, "bc1q_x": 50})
    assert res_conf["change_index"] is None and res_conf["votes"]["script_type_match"] == 1 and res_conf["votes"]["fresh_address"] == 0


def test_tx_fingerprint_change_bias_and_scan_profiles() -> None:
    # Build 5 txs: 4 change_first + 1 change_last -> mixed (4/5 = 0.80)
    mixed_txs = [
        _make_tx(
            f"m{i}",
            [TxInput(f"{i:064x}", 0, "1W", 500_000, False, 0xFFFFFFFD, _make_der_scriptsig((1 << 200) + i, (1 << 190) + i, "compressed_33b"))],
            [
                TxOutput(0, "1W" if i < 4 else "1Dst", 123_456 if i < 4 else 200_000, "p2pkh", "76a9" + "00" * 21),
                TxOutput(1, "1Dst" if i < 4 else "1W", 200_000 if i < 4 else 123_456, "p2pkh", "76a9" + "01" * 21),
            ],
            version=2,
            locktime=995,
            block_height=1000,
            fee=0 if i == 0 else 50_000,
        )
        for i in range(5)
    ]
    fp = extract_tx_fingerprint(mixed_txs, "1W")
    assert fp["change_index_bias"] == "mixed"
    assert fp["rbf_rate"] == 1.0
    assert fp["anti_fee_sniping_rate"] == 1.0
    assert fp["zero_fee_rate"] == 0.2
    assert fp["legacy_fixed_fee_rate"] == 0.8
    assert fp["uncompressed_pubkey_rate"] == 0.0

    # extract_nonce_scan_profile tiers
    assert extract_nonce_scan_profile([])["hardware_tier"] == "none"

    rev_blocks = [_make_block(60_000 + i, T0_2010 + i * 600, (0xF5 << 24) | 100, i + 1) for i in range(4)]
    assert extract_nonce_scan_profile(rev_blocks)["hardware_tier"] == "reverse_scan_miner"

    split_blocks = [
        _make_block(61_000, T0_2010, (0x04 << 24) | 90, 1),
        _make_block(61_001, T0_2010 + 600, (0x82 << 24) | 90, 2),
        _make_block(61_002, T0_2010 + 1200, (0x06 << 24) | 90, 3),
        _make_block(61_003, T0_2010 + 1800, (0x85 << 24) | 90, 4),
        _make_block(61_004, T0_2010 + 2400, (0x81 << 24) | 90, 5),
    ]
    assert extract_nonce_scan_profile(split_blocks)["hardware_tier"] == "multithread_split_range"

    gpu_farm_blocks = [
        _make_block(70_000 + i, T0_2010 + i * 600, (0x44 << 24) | (80 + i), 1 + i * 50)
        for i in range(5)
    ]
    assert extract_nonce_scan_profile(gpu_farm_blocks)["hardware_tier"] == "multi_gpu_farm"

    # If extraNonce reverses once in mixed blocks, do not misclassify as multi_gpu_farm
    mixed_en = [
        _make_block(71_000, T0_2010, (0x44 << 24) | 80, 10),
        _make_block(71_001, T0_2010 + 600, (0x55 << 24) | 81, 60),
        _make_block(71_002, T0_2010 + 1200, (0x66 << 24) | 82, 5),
        _make_block(71_003, T0_2010 + 1800, (0x77 << 24) | 83, 60),
    ]
    assert extract_nonce_scan_profile(mixed_en)["hardware_tier"] != "multi_gpu_farm"

    slow_cpu = [
        _make_block(65_000, T0_2010, (0x44 << 24) | 80, 10),
        _make_block(65_001, T0_2010 + 5000, (0x55 << 24) | 81, 11),
    ]
    assert extract_nonce_scan_profile(slow_cpu)["hardware_tier"] == "stock_cpu_host_le"

    fast_gpu = [
        _make_block(80_000 + i, T0_2010 + i * 600, (0x44 << 24) | (80 + i), 1 + i * 6)
        for i in range(4)
    ]
    assert extract_nonce_scan_profile(fast_gpu)["hardware_tier"] == "early_gpu_fast"


def test_restarts_and_circadian_profile_edge_cases() -> None:
    empty = extract_circadian_profile([])
    assert empty["n"] == 0 and empty["p_rayleigh"] is None

    one = extract_circadian_profile([_utc_ts(2009, 2, 1, 18)])
    assert one["p_rayleigh"] is None and one["p_sleep_scan_6h"] is None

    seven = extract_circadian_profile([_utc_ts(2009, 2, 1 + i, 18) for i in range(7)])
    assert seven["p_rayleigh"] is not None and seven["p_sleep_scan_6h"] is None

    # DST test: Winter at 15:00 UTC vs Summer at 14:00 UTC -> dst_shift_hours ~ -1.0
    dst_ts = [_utc_ts(2009, 1, 1 + i, 15) for i in range(6)] + [_utc_ts(2009, 7, 1 + i, 14) for i in range(6)]
    prof_dst = extract_circadian_profile(dst_ts, seed=123)
    assert prof_dst["dst_shift_hours"] == pytest.approx(-1.0, abs=0.1)

    restarts = extract_extranonce_restart_timestamps([
        _make_block(100, T0_2009, 1, 25),
        _make_block(101, T0_2009 + 600, 1, 2),
        _make_block(102, T0_2009 + 1200, 1, 15),
        _make_block(103, T0_2009 + 1800, 1, 1),  # 15 <= 20 so ignored
    ])
    assert restarts == [T0_2009 + 600]


# ---------------------------------------------------------------------------
# 3. Context Cloud RANSAC
# ---------------------------------------------------------------------------


def test_context_cloud_ransac_edge_cases() -> None:
    assert fit_ransac_extranonce_tracks([]) == []

    # Post-BIP34 ignored
    post_only = [_make_block(BIP34_ACTIVATION_HEIGHT + i, T0_2025 + i * 600, 100 + i, i + 1) for i in range(6)]
    assert fit_ransac_extranonce_tracks(post_only) == []

    # Flat identical timestamps
    flat_ts = [_make_block(1000 + i, T0_2009, 100 + i, 10 + i) for i in range(5)]
    assert fit_ransac_extranonce_tracks(flat_ts) == []

    # Reboot/reset >3 day gap splits cleanly into 2 separate tracks
    run1 = [_make_block(2000 + i, T0_2009 + i * 600, 10, 5 + i * 2) for i in range(4)]
    run2 = [_make_block(2010 + i, T0_2009 + 4 * 86_400 + i * 600, 10, 1 + i * 2) for i in range(4)]
    tracks = fit_ransac_extranonce_tracks(run1 + run2, min_inliers=4)
    assert len(tracks) == 2
    assert set(tracks[0]["heights"]).isdisjoint(set(tracks[1]["heights"]))

    # Degenerate noisy subset exits cleanly without infinite loop
    noisy = [_make_block(3000 + i, T0_2009 + i * 600, 100, 5 if i % 2 == 0 else 50) for i in range(6)]
    res_noisy = fit_ransac_extranonce_tracks(noisy, min_inliers=4)
    assert isinstance(res_noisy, list)


# ---------------------------------------------------------------------------
# 4. Patoshi Assessment Branches
# ---------------------------------------------------------------------------


def test_patoshi_attribution_all_branches() -> None:
    # 0 mined blocks: early recipient vs modern
    w_early_recip = _make_wallet("1Recip", txs=[_make_tx("r1", [TxInput("x", 0, "1S", 100_000, False, 0)], [TxOutput(0, "1Recip", 90_000, "p2pkh", "")], block_height=500)])
    sa_recip = assess_satoshi_attribution(w_early_recip)
    assert sa_recip.satoshi_score is None and "earliest tx" in sa_recip.checks[0].detail

    w_empty = _make_wallet("1Empty")
    assert "0 direct mined blocks" in assess_satoshi_attribution(w_empty).checks[0].detail

    # Post-Satoshi only
    w_post = _make_wallet("1Post", blocks=[_make_block(60_000, T0_2010, 100, 1)])
    assert assess_satoshi_attribution(w_post).satoshi_score == 0.0

    # Mixed pre + post #54,316
    w_mixed = _make_wallet("1Mix", blocks=[_make_block(100, T0_2009, 5, 1), _make_block(55_000, T0_2010, 5, 2)])
    sa_mix = assess_satoshi_attribution(w_mixed)
    assert any(c.name == "patoshi_height_window" and c.passed is False for c in sa_mix.checks)
    assert sa_mix.confidence == "high"

    # Extended tail (#36,289..#54,316) + 6/7 with GAP(12) hit
    tail_nonces = [5, 22, 33, 44, 55, 6, 12]
    w_tail = _make_wallet(
        "1Tail",
        blocks=[_make_block(40_000 + i * 10, T0_2010 + i * 600, tail_nonces[i], i + 1) for i in range(7)],
    )
    sa_tail = assess_satoshi_attribution(w_tail)
    assert any("noise increases" in c for c in sa_tail.caveats)
    assert any("forbidden" in c for c in sa_tail.caveats)

    # <50% LSB (1/3) hard cap <= 48.0 + non-standard template + internal timestamp inversion
    w_partial = _make_wallet(
        "1Part",
        blocks=[
            _make_block(1000, T0_2009 + 2000, 5, 1, prev_block_timestamp=T0_2009 + 1600, version=2),
            _make_block(1001, T0_2009 + 1000, 120, 2, prev_block_timestamp=T0_2009 + 900, payout_type="p2pkh"),
            _make_block(1002, T0_2009 + 3000, 130, 3, prev_block_timestamp=T0_2009 + 2600, pool_tag="AntPool"),
        ],
    )
    sa_part = assess_satoshi_attribution(w_partial)
    assert (sa_part.satoshi_score or 0) <= 48.0
    assert sa_part.inversion_count >= 1

    # Spend statuses: test_spend <=1000, spent_2009_2010, unconfirmed -> spent_post_satoshi
    w_test_spend = _make_wallet(
        "1TestSp",
        blocks=[_make_block(9, T0_2009, 5, 1)],
        txs=[_make_tx("sp", [TxInput("p", 0, "1TestSp", 5_000_000_000, False, 0)], [TxOutput(0, "1Hal", 1_000_000_000, "p2pk", "")], block_height=170)],
    )
    assert assess_satoshi_attribution(w_test_spend).coinbase_spend_status == "early_2009_test_spend"

    w_sp10 = _make_wallet(
        "1Sp10",
        blocks=[_make_block(5000, T0_2009 + 5000, 5, 1)],
        txs=[_make_tx("sp10", [TxInput("p", 0, "1Sp10", 5_000_000_000, False, 0)], [TxOutput(0, "1X", 1_000_000, "p2pkh", "")], block_height=40_000)],
    )
    assert assess_satoshi_attribution(w_sp10).coinbase_spend_status == "spent_2009_2010"

    w_unconf = _make_wallet(
        "1Unconf",
        blocks=[_make_block(5001, T0_2009 + 5000, 5, 1)],
        txs=[_make_tx("u1", [TxInput("p", 0, "1Unconf", 5_000_000_000, False, 0)], [TxOutput(0, "1X", 1_000_000, "p2pkh", "")], confirmed=False, block_height=None)],
    )
    assert assess_satoshi_attribution(w_unconf).coinbase_spend_status == "spent_post_satoshi"

    # 300s rule 75% vs <75%
    w_300_partial = _make_wallet(
        "1300p",
        blocks=[
            _make_block(600, T0_2009 + 1000, 5, 1, prev_block_timestamp=T0_2009 + 600),
            _make_block(601, T0_2009 + 2000, 5, 2, prev_block_timestamp=T0_2009 + 1600),
            _make_block(602, T0_2009 + 3000, 5, 3, prev_block_timestamp=T0_2009 + 2600),
            _make_block(603, T0_2009 + 4000, 5, 4, prev_block_timestamp=T0_2009 + 3900),
        ],
    )
    chk_300p = next(c for c in assess_satoshi_attribution(w_300_partial).checks if c.name == "patoshi_300s_gap_rule")
    assert chk_300p.passed is True

    w_300_fail = _make_wallet(
        "1300f",
        blocks=[
            _make_block(700, T0_2009 + 1000, 5, 1, prev_block_timestamp=T0_2009 + 950),
            _make_block(701, T0_2009 + 2000, 5, 2, prev_block_timestamp=T0_2009 + 1950),
        ],
    )
    chk_300f = next(c for c in assess_satoshi_attribution(w_300_fail).checks if c.name == "patoshi_300s_gap_rule")
    assert chk_300f.passed is False

    # Direct block target spend status & internal inversion without prev_block_timestamp
    w_blk_target = _make_wallet("block:9", blocks=[_make_block(9, T0_2009, 5, 1)], is_block_target=True)
    sa_blk = assess_satoshi_attribution(w_blk_target)
    assert sa_blk.coinbase_spend_status == "unknown (block target)"

    b_int_a = _make_block(200, T0_2009 + 1200, 5, 1)
    b_int_a.prev_block_timestamp = None
    b_int_b = _make_block(201, T0_2009 + 600, 5, 2)
    b_int_b.prev_block_timestamp = None
    sa_int_inv = assess_satoshi_attribution(_make_wallet("1IntInv", blocks=[b_int_a, b_int_b]))
    assert sa_int_inv.inversion_count >= 1


# ---------------------------------------------------------------------------
# 5. All 18 Analyzers Branch Coverage
# ---------------------------------------------------------------------------


def test_nonce_patterns_and_nibbles_all_branches() -> None:
    empty = _make_wallet("1Empty")
    pat_1 = _make_wallet("1P1", blocks=[_make_block(100, T0_2009, 5, 1)])
    assert analyze_nonce_patterns(empty, pat_1).score is None
    assert analyze_nonce_nibbles(empty, pat_1).score is None

    # Patoshi p >= 0.01 (1+1 blocks -> 82.0) and GAP note on 6/7
    pat_1b = _make_wallet("1P1b", blocks=[_make_block(101, T0_2009 + 600, 22, 2)])
    assert analyze_nonce_patterns(pat_1, pat_1b).score == 82.0

    # Patoshi 0.001 <= p < 0.01 (2+2 blocks -> 88.0)
    pat_2a = _make_wallet("1P2a", blocks=[_make_block(100 + i, T0_2009 + i * 600, 5 + i * 16, i + 1) for i in range(2)])
    pat_2b = _make_wallet("1P2b", blocks=[_make_block(110 + i, T0_2009 + i * 600, 5 + i * 16, i + 3) for i in range(2)])
    assert analyze_nonce_patterns(pat_2a, pat_2b).score == 88.0

    # GAP hit warning in summary
    pat_6a = _make_wallet("1P6a", blocks=[_make_block(200 + i, T0_2009 + i * 600, 5, i + 1) for i in range(6)])
    pat_gap = _make_wallet("1Pgap", blocks=[_make_block(220 + i, T0_2009 + i * 600, 12 if i == 0 else 25, i + 1) for i in range(7)])
    res_gap = analyze_nonce_patterns(pat_6a, pat_gap)
    assert res_gap.score == 94.0 and "gap" in res_gap.summary

    # Mismatch Patoshi vs non-Patoshi (14.0)
    non_pat_e = _make_wallet("1NP", blocks=[_make_block(300 + i, T0_2009 + i * 600, 180 + i, i + 1) for i in range(4)])
    assert analyze_nonce_patterns(pat_6a, non_pat_e).score == 14.0

    # >=5 blocks modern KS: distinct (18.0), matching non-uniform (78.0), uniform (50.0)
    w_low_msb = _make_wallet("1KSLow", blocks=[_make_block(100_000 + i, T0_2010 + i * 600, 0x05000080 + i, i + 1) for i in range(6)])
    w_low_msb_b = _make_wallet("1KSLowB", blocks=[_make_block(100_010 + i, T0_2010 + i * 600, 0x05000080 + i, i + 1) for i in range(6)])
    w_high_msb = _make_wallet("1KSHigh", blocks=[_make_block(100_020 + i, T0_2010 + i * 600, 0xE5000090 + i, i + 1) for i in range(6)])
    assert analyze_nonce_patterns(w_low_msb, w_high_msb).score == 18.0
    assert analyze_nonce_patterns(w_low_msb, w_low_msb_b).score == 78.0

    u_vals = [0x15_00_00_90, 0x45_00_00_A0, 0x75_00_00_B0, 0xA5_00_00_C0, 0xD5_00_00_D0, 0xF5_00_00_E0]
    w_uni_a = _make_wallet("1UniA", blocks=[_make_block(250_000 + i, T0_2025 + i * 600, u_vals[i], i + 1) for i in range(6)])
    w_uni_b = _make_wallet("1UniB", blocks=[_make_block(250_010 + i, T0_2025 + i * 600, u_vals[i] + 0x02010101, i + 1) for i in range(6)])
    assert analyze_nonce_patterns(w_uni_a, w_uni_b).score == 50.0

    # Nibbles: small sample, Z match/mismatch, P match/mismatch, normal
    assert analyze_nonce_nibbles(pat_1, w_uni_a).score == 50.0
    z_nonce = int.from_bytes(bytes.fromhex("78563401"), "little")  # le_hex[6] == '0', first != 0..3 ('7')
    nz_nonce = int.from_bytes(bytes.fromhex("78563412"), "little")
    w_z1 = _make_wallet("1Z1", blocks=[_make_block(90_000 + i, T0_2010 + i * 600, z_nonce, i + 1) for i in range(4)])
    w_z2 = _make_wallet("1Z2", blocks=[_make_block(90_010 + i, T0_2010 + i * 600, z_nonce, i + 1) for i in range(4)])
    w_nz = _make_wallet("1NZ", blocks=[_make_block(90_020 + i, T0_2010 + i * 600, nz_nonce, i + 1) for i in range(4)])
    assert analyze_nonce_nibbles(w_z1, w_z2).score == 82.0
    assert analyze_nonce_nibbles(w_z1, w_nz).score == 20.0

    p_nonce = int.from_bytes(bytes.fromhex("18563412"), "little")  # first nibble '1' (in 0..3), penultimate '1' != 0
    w_p1 = _make_wallet("1P1n", blocks=[_make_block(90_030 + i, T0_2010 + i * 600, p_nonce, i + 1) for i in range(4)])
    w_p2 = _make_wallet("1P2n", blocks=[_make_block(90_040 + i, T0_2010 + i * 600, p_nonce, i + 1) for i in range(4)])
    assert analyze_nonce_nibbles(w_p1, w_p2).score == 78.0
    assert analyze_nonce_nibbles(w_p1, w_nz).score == 22.0
    assert analyze_nonce_nibbles(w_nz, w_uni_a).score == 50.0


def test_hardware_generation_extranonce_and_ransac_branches() -> None:
    empty = _make_wallet("1E")
    w_early_2 = _make_wallet("1E2", blocks=[_make_block(100, T0_2009, 5, 1), _make_block(101, T0_2009 + 6000, 6, 2)])
    w_fast_2 = _make_wallet("1F2", blocks=[_make_block(60_000, T0_2010, 0x44000090, 1), _make_block(60_001, T0_2010 + 120, 0x44000091, 4)])
    w_asic = _make_wallet("1Asic", blocks=[_make_block(850_000, T0_2025, 0x80000090, 1, pool_tag="/Foundry USA/", difficulty=80e12)])

    assert analyze_hardware_generation(empty, w_asic).score is None
    assert analyze_hardware_generation(w_early_2, w_asic).score == 16.0
    assert analyze_hardware_generation(w_early_2, w_fast_2).score == 18.0
    assert analyze_hardware_generation(w_early_2, _make_wallet("1S", blocks=[_make_block(60_005, T0_2010, 100, 1)])).score is None

    # >=4 blocks tiers
    w_pat4 = _make_wallet("1Pat4", blocks=[_make_block(200 + i, T0_2009 + i * 600, 5 + i, i + 1) for i in range(4)])
    w_pat4b = _make_wallet("1Pat4b", blocks=[_make_block(210 + i, T0_2009 + i * 600, 22 + i, i + 1) for i in range(4)])
    w_cpu4 = _make_wallet("1Cpu4", blocks=[_make_block(56_000 + i, T0_2010 + i * 600, (0x04 << 24) | 90, i + 1) for i in range(4)])
    w_cpu4b = _make_wallet("1Cpu4b", blocks=[_make_block(56_010 + i, T0_2010 + i * 600, (0x03 << 24) | 91, i + 1) for i in range(4)])
    w_rev4 = _make_wallet("1Rev4", blocks=[_make_block(60_000 + i, T0_2010 + i * 600, (0xF8 << 24) | 90, i + 1) for i in range(4)])
    w_rev4b = _make_wallet("1Rev4b", blocks=[_make_block(60_010 + i, T0_2010 + i * 600, (0xFA << 24) | 91, i + 1) for i in range(4)])
    w_hidiff_uni = _make_wallet("1HiUni", blocks=[_make_block(90_000 + i, T0_2010 + i * 600, 0x55000090 + (i << 24), None, difficulty=2000.0) for i in range(4)])

    assert analyze_hardware_generation(w_pat4, w_cpu4).score == 18.0
    assert analyze_hardware_generation(w_cpu4, w_rev4).score == 18.0
    assert analyze_hardware_generation(w_cpu4, w_hidiff_uni).score == 22.0
    assert analyze_hardware_generation(w_rev4, w_rev4b).score == 82.0
    assert analyze_hardware_generation(w_cpu4, w_cpu4b).score == 76.0
    assert analyze_hardware_generation(w_pat4, w_pat4b).score == 78.0
    assert analyze_hardware_generation(w_hidiff_uni, _make_wallet("1Asic4", blocks=[_make_block(850_000 + i, T0_2025 + i * 600, 0x44000090, i + 1, pool_tag="/ViaBTC/", difficulty=80e12) for i in range(4)])).score == 52.0

    # extranonce_continuity branches
    assert analyze_extranonce_continuity(empty, w_pat4).score is None
    w_far_a = _make_wallet("1FarA", blocks=[_make_block(100, T0_2009, 5, 1)])
    w_far_b = _make_wallet("1FarB", blocks=[_make_block(10000, T0_2009 + 20 * 86_400, 5, 50)])
    assert analyze_extranonce_continuity(w_far_a, w_far_b).score == 18.0

    w_lin_a = _make_wallet("1LinA", blocks=[_make_block(1000, T0_2009, 5, 10), _make_block(1002, T0_2009 + 1200, 6, 14)])
    w_lin_b = _make_wallet("1LinB", blocks=[_make_block(1001, T0_2009 + 600, 7, 12), _make_block(1003, T0_2009 + 1800, 8, 16)])
    assert analyze_extranonce_continuity(w_lin_a, w_lin_b).score >= 82.0

    w_disj = _make_wallet("1Disj", blocks=[_make_block(1001, T0_2009 + 600, 7, 100), _make_block(1003, T0_2009 + 1800, 8, 2)])
    assert analyze_extranonce_continuity(w_lin_a, w_disj).score == 16.0

    # Partial trend (slope >= 0, mono == 1.0, 0.35 <= r2 < 0.85)
    w_part_a = _make_wallet("1PtA", blocks=[_make_block(1100, T0_2009, 5, 10), _make_block(1102, T0_2009 + 6000, 5, 45)])
    w_part_b = _make_wallet("1PtB", blocks=[_make_block(1101, T0_2009 + 300, 5, 40)])
    assert analyze_extranonce_continuity(w_part_a, w_part_b).score == 56.0

    # 2-block sequential match vs incompatible
    w_2a = _make_wallet("1TwoA", blocks=[_make_block(9, T0_2009, 5, 10)])
    w_2b = _make_wallet("1TwoB", blocks=[_make_block(10, T0_2009 + 600, 6, 11)])
    assert analyze_extranonce_continuity(w_2a, w_2b).score == 86.0
    w_2bad = _make_wallet("1TwoBad", blocks=[_make_block(10, T0_2009 + 600, 6, 1)])
    assert analyze_extranonce_continuity(w_2a, w_2bad).score == 18.0

    # Post-BIP34 extraNonce slot comparison (missing, 8B vs 4B, 8B vs 8B, 12B vs 12B)
    w_post_noen = _make_wallet("1Pno", blocks=[_make_block(850_000, T0_2025, 100, None, pool_tag="/ViaBTC/")])
    w_post_8 = _make_wallet("1P8", blocks=[_make_block(850_001, T0_2025 + 600, 100, 1, pool_tag="/ViaBTC/")])
    w_post_8b = _make_wallet("1P8b", blocks=[_make_block(850_002, T0_2025 + 1200, 100, 2, pool_tag="/ViaBTC/")])
    w_post_12 = _make_wallet("1P12", blocks=[_make_block(850_003, T0_2025 + 1800, 100, scriptsig_override="0383f80c0c" + "aa" * 12)])
    w_post_12b = _make_wallet("1P12b", blocks=[_make_block(850_004, T0_2025 + 2400, 100, scriptsig_override="0384f80c0c" + "bb" * 12)])
    assert analyze_extranonce_continuity(w_post_noen, w_post_8).score == 50.0
    assert analyze_extranonce_continuity(w_post_8, w_post_12).score == 22.0
    assert analyze_extranonce_continuity(w_post_8, w_post_8b).score == 52.0
    assert analyze_extranonce_continuity(w_post_12, w_post_12b).score == 68.0

    # neighbor_ransac_cloud branches
    assert analyze_neighbor_ransac_cloud(empty, w_2a).score is None
    assert analyze_neighbor_ransac_cloud(w_2a, w_2b).score is None  # no neighbor_blocks

    nbrs_6 = [_make_block(1000 + i, T0_2009 + i * 600, 120 + i, 10 + i * 2) for i in range(6)]
    wa_r = _make_wallet("1Ra", blocks=[nbrs_6[0]], neighbor_blocks=nbrs_6)
    wb_r = _make_wallet("1Rb", blocks=[nbrs_6[5]], neighbor_blocks=nbrs_6)
    assert analyze_neighbor_ransac_cloud(wa_r, wb_r).score == 92.0

    nbrs_4 = nbrs_6[:4]
    assert analyze_neighbor_ransac_cloud(_make_wallet("1Ra4", blocks=[nbrs_4[0]], neighbor_blocks=nbrs_4), _make_wallet("1Rb4", blocks=[nbrs_4[3]], neighbor_blocks=nbrs_4)).score == 88.0

    nbrs_a = [_make_block(1000 + i * 2, T0_2009 + i * 1200, 120 + i, 10 + i * 4) for i in range(5)]
    # Separate concurrent height-overlapping tracks (even vs odd heights)
    nbrs_t2 = [_make_block(1001 + i * 2, T0_2009 + i * 1200 + 300, 160 + i, 900 + i * 6) for i in range(5)]
    wa_sep = _make_wallet("1SepA", blocks=[nbrs_a[0]], neighbor_blocks=nbrs_a + nbrs_t2)
    wb_sep = _make_wallet("1SepB", blocks=[nbrs_t2[1]], neighbor_blocks=nbrs_a + nbrs_t2)
    assert analyze_neighbor_ransac_cloud(wa_sep, wb_sep).score == 14.0

    # Insufficient / non-overlapping tracks
    assert analyze_neighbor_ransac_cloud(_make_wallet("1NoA", blocks=[nbrs_6[0]], neighbor_blocks=nbrs_6), _make_wallet("1NoB", blocks=[_make_block(5000, T0_2009 + 500_000, 99, 999)])).score is None


def test_software_clock_time_and_policy_analyzers() -> None:
    empty = _make_wallet("1Empty")
    w_v1 = _make_wallet("1V1", blocks=[_make_block(100, T0_2009, 5, 1, version=1)])
    w_v1b = _make_wallet("1V1b", blocks=[_make_block(101, T0_2009 + 600, 6, 2, version=1)])
    w_v2 = _make_wallet("1V2", blocks=[_make_block(200_000, T0_2010 + 50_000_000, 100, 1, version=2)])
    w_b320 = _make_wallet("1B320", blocks=[_make_block(850_000, T0_2025, 100, 1, version=0x20004000)])
    w_b320_0 = _make_wallet("1B320_0", blocks=[_make_block(850_001, T0_2025 + 600, 100, 2, version=0x20000000)])
    w_nonstd_a = _make_wallet("1NS_a", blocks=[_make_block(850_002, T0_2025 + 1200, 100, 3, version=0x20000008)])
    w_nonstd_b = _make_wallet("1NS_b", blocks=[_make_block(850_003, T0_2025 + 1800, 100, 4, version=0x20000004)])

    # version_rolling
    assert analyze_version_rolling(empty, w_v1).score is None
    assert analyze_version_rolling(w_v1, w_b320).score == 12.0
    assert analyze_version_rolling(w_v1, w_v1b).score == 56.0
    assert analyze_version_rolling(w_v1, w_v2).score == 20.0
    assert analyze_version_rolling(w_nonstd_a, w_nonstd_a).score == 85.0
    assert analyze_version_rolling(w_nonstd_a, w_nonstd_b).score == 18.0
    assert analyze_version_rolling(w_b320, w_b320_0).score == 22.0
    assert analyze_version_rolling(w_b320_0, w_b320_0).score == 62.0
    assert analyze_version_rolling(w_b320, w_b320).score == 55.0

    # coinbase_structure
    w_via = _make_wallet("1Via", blocks=[_make_block(850_000, T0_2025, 100, 1, pool_tag="/ViaBTC/worker1/")])
    w_via_same = _make_wallet("1Via2", blocks=[_make_block(850_001, T0_2025 + 600, 100, 2, pool_tag="/ViaBTC/worker1/")])
    w_via_diff = _make_wallet("1ViaDiff", blocks=[_make_block(850_002, T0_2025 + 1200, 100, 3, pool_tag="/ViaBTC/worker99/")])
    w_f2p = _make_wallet("1F2p", blocks=[_make_block(850_003, T0_2025 + 1800, 100, 4, pool_tag="/F2Pool/")])
    w_tag1 = _make_wallet("1Tag1", blocks=[_make_block(850_004, T0_2025 + 2400, 100, 5, pool_tag="SoloCustomMinerXYZ")])
    w_tag2 = _make_wallet("1Tag2", blocks=[_make_block(850_005, T0_2025 + 3000, 100, 6, pool_tag="AnotherCustomTagABC")])
    w_diff_tpl = _make_wallet("1DiffTpl", blocks=[_make_block(102, T0_2009 + 1200, 7, 3, cb_tx_version=2, cb_sequence=0)])

    assert analyze_coinbase_structure(empty, w_via).score is None
    assert analyze_coinbase_structure(w_via, w_f2p).score == 8.0
    assert analyze_coinbase_structure(w_via, w_via_same).score == 66.0
    assert analyze_coinbase_structure(w_via, w_via_diff).score == 52.0
    assert analyze_coinbase_structure(w_via, w_v1).score == 14.0
    assert analyze_coinbase_structure(w_tag1, w_tag1).score == 88.0
    assert analyze_coinbase_structure(w_tag1, w_tag2).score == 15.0
    assert analyze_coinbase_structure(w_tag1, w_v1).score == 20.0
    assert analyze_coinbase_structure(w_v1, w_v1b).score == 64.0
    assert analyze_coinbase_structure(w_v1, w_diff_tpl).score == 24.0

    # coinbase_outputs
    rsk = {"scriptpubkey_type": "op_return", "scriptpubkey": "6a0c52534b424c4f434b11223344"}
    core = {"scriptpubkey_type": "op_return", "scriptpubkey": "6a08434f524511223344"}
    wit = {"scriptpubkey_type": "op_return", "scriptpubkey": "6a24aa21a9ed" + "00" * 32}
    w_rsk = _make_wallet("1Rsk", blocks=[_make_block(850_010, T0_2025, 100, 1, extra_op_returns=[rsk])])
    w_rsk_core = _make_wallet("1RC", blocks=[_make_block(850_011, T0_2025 + 600, 100, 2, extra_op_returns=[rsk, core])])
    w_core = _make_wallet("1Core", blocks=[_make_block(850_012, T0_2025 + 1200, 100, 3, extra_op_returns=[core])])
    w_wit = _make_wallet("1Wit", blocks=[_make_block(850_013, T0_2025 + 1800, 100, 4, extra_op_returns=[wit], payout_type="v0_p2wpkh")])
    w_pkh = _make_wallet("1Pkh", blocks=[_make_block(850_014, T0_2025 + 2400, 100, 5, payout_type="p2pkh")])

    assert analyze_coinbase_outputs(empty, w_rsk).score is None
    assert analyze_coinbase_outputs(w_rsk, w_rsk).score == 82.0
    assert analyze_coinbase_outputs(w_rsk, w_rsk_core).score == 48.0
    assert analyze_coinbase_outputs(w_rsk, w_core).score == 12.0
    assert analyze_coinbase_outputs(w_wit, w_wit).score == 52.0
    assert analyze_coinbase_outputs(w_v1, w_pkh).score == 20.0
    assert analyze_coinbase_outputs(w_v1, w_v1b).score == 60.0

    # clock_skew_and_era
    assert analyze_clock_skew_and_era(empty, w_v1).score is None
    assert analyze_clock_skew_and_era(w_v1, w_b320).score == 8.0
    w_2yr = _make_wallet("1_2yr", blocks=[_make_block(180_000, T0_2009 + 2 * 365 * 86_400, 100, 1)])
    assert analyze_clock_skew_and_era(w_v1, w_2yr).score == 25.0

    w_sk_low = _make_wallet("1SkL", blocks=[_make_block(1000 + i, T0_2009 + i * 600, 5, i + 1, mediantime=T0_2009 + i * 600 - 100) for i in range(4)])
    w_sk_hi = _make_wallet("1SkH", blocks=[_make_block(1010 + i, T0_2009 + i * 600, 5, i + 1, mediantime=T0_2009 + i * 600 - 1800) for i in range(4)])
    assert analyze_clock_skew_and_era(w_sk_low, w_sk_hi).score == 24.0
    assert analyze_clock_skew_and_era(w_sk_low, w_sk_low).score == 64.0
    w_sm_ok = _make_wallet("1Sm1", blocks=[_make_block(1020, T0_2009 + 1000, 5, 1, mediantime=T0_2009 - 100)])
    w_sm_med = _make_wallet("1Sm2", blocks=[_make_block(1021, T0_2009 + 1600, 5, 2, mediantime=T0_2009 + 1000)])
    w_sm_far = _make_wallet("1Sm3", blocks=[_make_block(1022, T0_2009 + 2200, 5, 3, mediantime=T0_2009 - 1500)])
    assert analyze_clock_skew_and_era(w_v1, w_v1b).score == 60.0
    assert analyze_clock_skew_and_era(w_sm_ok, w_sm_med).score == 54.0
    assert analyze_clock_skew_and_era(w_sm_med, w_sm_far).score == 32.0

    # block_time_differences
    assert analyze_block_time_differences(empty, w_v1).score is None
    assert analyze_block_time_differences(w_v1, w_b320).score is None

    w_inv_b = _make_wallet("1InvB", blocks=[_make_block(101, T0_2009 - 200, 5, 2)])
    assert analyze_block_time_differences(w_v1, w_inv_b).score == 20.0

    # Consecutive short burst: suppressed for both Patoshi, active otherwise
    w_pat_adj = _make_wallet("1PatAdj", blocks=[_make_block(101, T0_2009 + 20, 6, 2, prev_block_timestamp=T0_2009 - 500)])
    w_np_adj = _make_wallet("1NPAdj", blocks=[_make_block(101, T0_2009 + 20, 180, 2, prev_block_timestamp=T0_2009 - 500)])
    assert analyze_block_time_differences(w_v1, w_pat_adj).score != 80.0
    assert analyze_block_time_differences(w_v1, w_np_adj).score == 80.0

    # 300s match vs mismatch
    w_300a = _make_wallet("1_300a", blocks=[_make_block(600, T0_2009 + 1000, 5, 1, prev_block_timestamp=T0_2009 + 600)])
    w_300b = _make_wallet("1_300b", blocks=[_make_block(605, T0_2009 + 2000, 22, 2, prev_block_timestamp=T0_2009 + 1600)])
    w_fast = _make_wallet("1_fast", blocks=[_make_block(606, T0_2009 + 2500, 180, 2, prev_block_timestamp=T0_2009 + 2400)])
    assert analyze_block_time_differences(w_300a, w_300b).score == 74.0
    assert analyze_block_time_differences(w_300a, w_fast).score == 24.0

    # UTC cosine fallback (>=4 blocks at post-54316 heights so 300s rule doesn't fire, monotonically ordered)
    w_utc_a = _make_wallet("1U_a", blocks=[_make_block(70_000 + i, _utc_ts(2010, 7, 1 + i, 14), 100 + i, i + 1) for i in range(4)])
    w_utc_b = _make_wallet("1U_b", blocks=[_make_block(70_010 + i, _utc_ts(2010, 7, 5 + i, 14), 110 + i, i + 1) for i in range(4)])
    assert analyze_block_time_differences(w_utc_a, w_utc_b).score == 75.0
    assert analyze_block_time_differences(w_v1, w_v1b).score == 55.0

    # block_policy
    assert analyze_block_policy(empty, w_v1).score is None
    assert analyze_block_policy(w_v1, w_2yr).score == 35.0
    assert analyze_block_policy(w_v1, w_v1b).score == 62.0
    w_full = _make_wallet("1Full", blocks=[_make_block(101, T0_2009 + 600, 100, 2, tx_count=2000, weight=3_800_000)])
    assert analyze_block_policy(w_v1, w_full).score == 28.0


def test_onchain_ecdsa_dormant_fork_peel_circadian_txbehavior() -> None:
    # 1. analyze_onchain_graph
    blk_target = _make_wallet("block:100", blocks=[_make_block(100, T0_2009, 5, 1, payout="1Winner")], is_block_target=True)
    w_win = _make_wallet("1Winner")
    w_lose = _make_wallet("1Loser")
    assert analyze_onchain_graph(blk_target, w_win).score == 98.0
    assert analyze_onchain_graph(blk_target, w_lose).score is None

    # Direct + Sweep (88.0), Sweep x2 (high conf), Dust filtered direct transfer (None)
    tx_ds = _make_tx(
        "tx_ds",
        [TxInput("p1", 0, "1A", 1_000_000, False, 0)],
        [TxOutput(0, "1B", 400_000, "p2pkh", ""), TxOutput(1, "1SharedSink", 590_000, "p2pkh", "")],
    )
    tx_sb = _make_tx("tx_sb", [TxInput("p2", 0, "1B", 1_000_000, False, 0)], [TxOutput(0, "1SharedSink", 990_000, "p2pkh", "")])
    wa_ds = _make_wallet("1A", txs=[tx_ds])
    wb_ds = _make_wallet("1B", txs=[tx_ds, tx_sb])
    assert analyze_onchain_graph(wa_ds, wb_ds).score == 88.0

    tx_sw_a1 = _make_tx("sa1", [TxInput("p1", 0, "1A", 500_000, False, 0)], [TxOutput(0, "1S1", 490_000, "p2pkh", "")])
    tx_sw_a2 = _make_tx("sa2", [TxInput("p2", 0, "1A", 500_000, False, 0)], [TxOutput(0, "1S2", 490_000, "p2pkh", "")])
    tx_sw_b1 = _make_tx("sb1", [TxInput("p3", 0, "1B", 500_000, False, 0)], [TxOutput(0, "1S1", 490_000, "p2pkh", "")])
    tx_sw_b2 = _make_tx("sb2", [TxInput("p4", 0, "1B", 500_000, False, 0)], [TxOutput(0, "1S2", 490_000, "p2pkh", "")])
    res_sw2 = analyze_onchain_graph(_make_wallet("1A", txs=[tx_sw_a1, tx_sw_a2]), _make_wallet("1B", txs=[tx_sw_b1, tx_sw_b2]))
    assert res_sw2.score == 82.0 and res_sw2.confidence == "high"

    tx_dust_direct = _make_tx("dd", [TxInput("p", 0, "1A", 50_000, False, 0)], [TxOutput(0, "1B", 1_000, "p2pkh", "")])
    res_dd = analyze_onchain_graph(_make_wallet("1A", txs=[tx_dust_direct]), _make_wallet("1B", txs=[tx_dust_direct]))
    assert res_dd.score is None and res_dd.evidence["filtered_dust_txs_b"] == 1

    # 2. analyze_peel_chain_2hop
    assert analyze_peel_chain_2hop(_make_wallet("1A"), _make_wallet("1B")).score is None
    w_asym = _make_wallet(
        "1A",
        hop1_profiles={
            "1H1a": {
                "hub_blocked": False,
                "outgoing_txs": [
                    {
                        "txid": "hop2_cioh",
                        "co_inputs": ["1B"],
                        "destinations": ["1DestX"],
                        "is_peel_step": True,
                        "version": 1,
                        "rbf": False,
                        "locktime_nonzero": False,
                    }
                ],
                "dest_tx_counts": {"1DestX": 2},
            }
        },
    )
    assert analyze_peel_chain_2hop(w_asym, _make_wallet("1B")).score == 88.0

    # Asymmetric Hop-1 -> partner direct transfer (80.0)
    w_dir_h1 = _make_wallet(
        "1A",
        hop1_profiles={
            "1H1a": {
                "hub_blocked": False,
                "outgoing_txs": [
                    {"txid": "d1", "co_inputs": [], "destinations": ["1B"], "is_peel_step": False, "version": 1, "rbf": False, "locktime_nonzero": False}
                ],
                "dest_tx_counts": {},
            }
        },
    )
    assert analyze_peel_chain_2hop(w_dir_h1, _make_wallet("1B")).score == 80.0

    # Shared low-degree sink with vs without matching peel template
    w_sink_a = _make_wallet(
        "1A",
        hop1_profiles={
            "1Ha": {
                "hub_blocked": False,
                "outgoing_txs": [{"txid": "t1", "co_inputs": [], "destinations": ["1Cold"], "is_peel_step": True, "version": 2, "rbf": True, "locktime_nonzero": True}],
                "dest_tx_counts": {"1Cold": 3},
            }
        },
    )
    w_sink_b_match = _make_wallet(
        "1B",
        hop1_profiles={
            "1Hb": {
                "hub_blocked": False,
                "outgoing_txs": [{"txid": "t2", "co_inputs": [], "destinations": ["1Cold"], "is_peel_step": True, "version": 2, "rbf": True, "locktime_nonzero": True}],
                "dest_tx_counts": {"1Cold": 3},
            }
        },
    )
    w_sink_b_notpl = _make_wallet(
        "1B",
        hop1_profiles={
            "1Hb": {
                "hub_blocked": False,
                "outgoing_txs": [{"txid": "t2", "co_inputs": [], "destinations": ["1Cold"], "is_peel_step": False, "version": 1, "rbf": False, "locktime_nonzero": False}],
                "dest_tx_counts": {"1Cold": 3},
            }
        },
    )
    assert analyze_peel_chain_2hop(w_sink_a, w_sink_b_match).score == 82.0
    assert analyze_peel_chain_2hop(w_sink_a, w_sink_b_notpl).score == 80.0

    # Non-overlapping destinations with peel template match (62.0) vs divergence (35.0)
    w_peel_only_b_same = _make_wallet(
        "1B",
        hop1_profiles={
            "1Hb": {
                "hub_blocked": False,
                "outgoing_txs": [{"txid": "t9", "co_inputs": [], "destinations": ["1Other"], "is_peel_step": True, "version": 2, "rbf": True, "locktime_nonzero": True}],
                "dest_tx_counts": {"1Other": 2},
            }
        },
    )
    w_peel_only_b_diff = _make_wallet(
        "1B",
        hop1_profiles={
            "1Hb": {
                "hub_blocked": False,
                "outgoing_txs": [{"txid": "t9", "co_inputs": [], "destinations": ["1Other"], "is_peel_step": True, "version": 1, "rbf": False, "locktime_nonzero": False}],
                "dest_tx_counts": {"1Other": 2},
            }
        },
    )
    assert analyze_peel_chain_2hop(w_sink_a, w_peel_only_b_same).score == 62.0
    assert analyze_peel_chain_2hop(w_sink_a, w_peel_only_b_diff).score == 35.0

    # 3. analyze_ecdsa_signatures
    assert analyze_ecdsa_signatures(_make_wallet("block:1", is_block_target=True), _make_wallet("1A")).score is None
    assert analyze_ecdsa_signatures(_make_wallet("1A"), _make_wallet("1B")).score is None

    tx_high_s_a = _make_tx("sa", [TxInput("p", 0, "1A", 500_000, False, 0, _make_der_scriptsig(77, SECP256K1_HALF_N + 5))], [TxOutput(0, "1X", 490_000, "p2pkh", "")])
    tx_high_s_b = _make_tx("sb", [TxInput("p", 0, "1B", 500_000, False, 0, _make_der_scriptsig(88, SECP256K1_HALF_N + 9))], [TxOutput(0, "1Y", 490_000, "p2pkh", "")])
    tx_high_s_col = _make_tx("sc", [TxInput("p", 0, "1B", 500_000, False, 0, _make_der_scriptsig(77, SECP256K1_HALF_N + 12))], [TxOutput(0, "1Y", 490_000, "p2pkh", "")])
    tx_small_low_b = _make_tx("sl", [TxInput("p", 0, "1B", 500_000, False, 0, _make_der_scriptsig(1 << 200, 1 << 190, "compressed_33b"))], [TxOutput(0, "1Y", 490_000, "p2pkh", "")])

    assert analyze_ecdsa_signatures(_make_wallet("1A", txs=[tx_high_s_a]), _make_wallet("1B", txs=[tx_high_s_col])).score == 96.0
    assert analyze_ecdsa_signatures(_make_wallet("1A", txs=[tx_high_s_a]), _make_wallet("1B", txs=[tx_high_s_b])).score == 72.0
    assert analyze_ecdsa_signatures(_make_wallet("1A", txs=[tx_high_s_a]), _make_wallet("1B", txs=[tx_small_low_b])).score == 56.0

    # 4. analyze_dormant_awakening remaining branches
    cb_a = _make_tx("cba", [], [TxOutput(0, "1A", 5_000_000_000, "p2pk", "")], block_height=1000, block_time=T0_2009, is_coinbase=True)
    cb_b = _make_tx("cbb", [], [TxOutput(0, "1B", 5_000_000_000, "p2pk", "")], block_height=1001, block_time=T0_2009, is_coinbase=True)
    sp_a_10y = _make_tx("spa", [TxInput("cba", 0, "1A", 5_000_000_000, False, 0)], [TxOutput(0, "bc1q_d", 4_999_000_000, "v0_p2wpkh", "")], block_height=600_000, block_time=T0_2009 + 10 * 365 * 86_400)
    sp_b_50_same = _make_tx("spb1", [TxInput("cbb", 0, "1B", 5_000_000_000, False, 0)], [TxOutput(0, "bc1q_e", 4_999_000_000, "v0_p2wpkh", "")], block_height=600_050, block_time=T0_2009 + 10 * 365 * 86_400 + 30_000)
    sp_b_50_diff = _make_tx("spb2", [TxInput("cbb", 0, "1B", 5_000_000_000, False, 0)], [TxOutput(0, "1Dest", 4_999_000_000, "p2pkh", "")], block_height=600_050, block_time=T0_2009 + 10 * 365 * 86_400 + 30_000)
    sp_b_500 = _make_tx("spb3", [TxInput("cbb", 0, "1B", 5_000_000_000, False, 0)], [TxOutput(0, "1Dest", 4_999_000_000, "p2pkh", "")], block_height=600_500, block_time=T0_2009 + 10 * 365 * 86_400 + 300_000)
    sp_b_mid = _make_tx("spb4", [TxInput("cbb", 0, "1B", 5_000_000_000, False, 0)], [TxOutput(0, "1Dest", 4_999_000_000, "p2pkh", "")], block_height=605_000, block_time=T0_2009 + 10 * 365 * 86_400 + 3_000_000)
    sp_b_far = _make_tx("spb5", [TxInput("cbb", 0, "1B", 5_000_000_000, False, 0)], [TxOutput(0, "1Dest", 4_999_000_000, "p2pkh", "")], block_height=700_000, block_time=T0_2009 + 12 * 365 * 86_400)

    wa_d = _make_wallet("1A", txs=[cb_a, sp_a_10y])
    assert analyze_dormant_awakening(wa_d, _make_wallet("1B", txs=[cb_b, sp_b_50_same])).score == 84.0
    assert analyze_dormant_awakening(wa_d, _make_wallet("1B", txs=[cb_b, sp_b_50_diff])).score == 80.0
    assert analyze_dormant_awakening(wa_d, _make_wallet("1B", txs=[cb_b, sp_b_500])).score == 68.0
    assert analyze_dormant_awakening(wa_d, _make_wallet("1B", txs=[cb_b, sp_b_mid])).score == 45.0
    assert analyze_dormant_awakening(wa_d, _make_wallet("1B", txs=[cb_b, sp_b_far])).score == 25.0

    # 5. analyze_crosschain_fork_reuse remaining branches
    assert analyze_crosschain_fork_reuse(_make_wallet("1A"), _make_wallet("1B")).score is None
    fa_bch_co = {"checked": True, "bch": {"cashaddr": "qq1a", "post_fork_spend_txids": ["t1"], "co_input_addresses": ["qq_shared_in"], "sweep_destinations": [], "direct_recipients": []}, "bsv": {}}
    fb_bch_co = {"checked": True, "bch": {"cashaddr": "qq1b", "post_fork_spend_txids": ["t2"], "co_input_addresses": ["qq_shared_in"], "sweep_destinations": [], "direct_recipients": []}, "bsv": {}}
    assert analyze_crosschain_fork_reuse(_make_wallet("1A", fork_activity=fa_bch_co), _make_wallet("1B", fork_activity=fb_bch_co)).score == 92.0

    fa_dir = {"checked": True, "bch": {"cashaddr": "qq1a", "post_fork_spend_txids": ["t1"], "co_input_addresses": [], "sweep_destinations": [], "direct_recipients": ["qq1b"]}, "bsv": {}}
    fb_dir = {"checked": True, "bch": {"cashaddr": "qq1b", "post_fork_spend_txids": [], "co_input_addresses": [], "sweep_destinations": [], "direct_recipients": []}, "bsv": {}}
    assert analyze_crosschain_fork_reuse(_make_wallet("1A", fork_activity=fa_dir), _make_wallet("1B", fork_activity=fb_dir)).score == 78.0

    fa_empty = {"checked": True, "bch": {}, "bsv": {}}
    assert analyze_crosschain_fork_reuse(_make_wallet("1A", fork_activity=fa_empty), _make_wallet("1B", fork_activity=fa_empty)).score is None

    # 6. analyze_circadian_sleep mined_blocks 24/7 vs 24/7 and 24/7 vs circadian + compatible spends
    uni_hours = [0, 3, 6, 9, 12, 15, 18, 21]
    circ_hours = [13, 14, 15, 16, 17, 18, 19, 20]
    w_247_a = _make_wallet("1RigA", blocks=[_make_block(100 + i, _utc_ts(2009, 2, 1 + i, uni_hours[i]), 5, i + 1) for i in range(8)])
    w_247_b = _make_wallet("1RigB", blocks=[_make_block(200 + i, _utc_ts(2009, 2, 1 + i, uni_hours[i]), 5, i + 1) for i in range(8)])
    w_circ_b = _make_wallet("1CircB", blocks=[_make_block(300 + i, _utc_ts(2009, 2, 1 + i, circ_hours[i]), 5, i + 1) for i in range(8)])
    assert analyze_circadian_sleep(w_247_a, w_247_b).score == 52.0
    assert analyze_circadian_sleep(w_247_a, w_circ_b).score == 28.0

    # Skipped evidence includes single_wallet_spends_a & restarts_profile_a when eligible
    restarts_4 = []
    for k in range(4):
        restarts_4.append(_make_block(400 + k * 2, T0_2009 + k * 86_400, 5, 50))
        restarts_4.append(_make_block(401 + k * 2, _utc_ts(2009, 3, 1 + k, 14), 5, 1))
    spends_6 = [_make_tx(f"s{k}", [TxInput("p", k, "1Solo", 200_000, False, 0)], [TxOutput(0, "1X", 190_000, "p2pkh", "")], block_time=_utc_ts(2009, 3, 1 + k, 15)) for k in range(6)]
    res_skip = analyze_circadian_sleep(_make_wallet("1Solo", blocks=restarts_4, txs=spends_6), _make_wallet("1Small"))
    assert res_skip.score is None and "single_wallet_spends_a" in res_skip.evidence and "restarts_profile_a" in res_skip.evidence

    # Non-rhythmic uniform outgoing spends -> compatible (60.0)
    sp_u_a = [_make_tx(f"ua{i}", [TxInput("p", i, "1UA", 200_000, False, 0)], [TxOutput(0, "1X", 190_000, "p2pkh", "")], block_time=_utc_ts(2010, 5, 1 + i, h)) for i, h in enumerate(uni_hours[:6])]
    sp_u_b = [_make_tx(f"ub{i}", [TxInput("p", i, "1UB", 200_000, False, 0)], [TxOutput(0, "1X", 190_000, "p2pkh", "")], block_time=_utc_ts(2010, 5, 1 + i, h)) for i, h in enumerate(uni_hours[:6])]
    assert analyze_circadian_sleep(_make_wallet("1UA", txs=sp_u_a), _make_wallet("1UB", txs=sp_u_b)).score == 60.0

    # Ambiguous circadian distributions (4h shift: delta_phi ~4.0 < 6.5, p_mww < 0.02 -> 45.0 + chi2 n>=10)
    h_amb_a = [10, 11, 11, 12, 12, 12, 13, 13, 14, 14]
    h_amb_b = [14, 15, 15, 16, 16, 16, 17, 17, 18, 18]
    sp_t = [_make_tx(f"t{i}", [TxInput("p", i, "1T", 200_000, False, 0)], [TxOutput(0, "1X", 190_000, "p2pkh", "")], block_time=_utc_ts(2010, 5, 1 + i, h_amb_a[i], minute=i * 3)) for i in range(10)]
    sp_w = [_make_tx(f"w{i}", [TxInput("p", i, "1W", 200_000, False, 0)], [TxOutput(0, "1X", 190_000, "p2pkh", "")], block_time=_utc_ts(2010, 5, 1 + i, h_amb_b[i], minute=i * 3)) for i in range(10)]
    res_amb = analyze_circadian_sleep(_make_wallet("1T", txs=sp_t), _make_wallet("1W", txs=sp_w))
    assert res_amb.score == 45.0
    assert "mww_p" in res_amb.evidence

    # 7. analyze_tx_behavior skipped & full comparison (match vs mismatch)
    assert analyze_tx_behavior(blk_target, _make_wallet("1A")).score is None
    assert analyze_tx_behavior(_make_wallet("1A"), _make_wallet("1B")).score is None

    txs_beh_a = [
        _make_tx(
            f"ba{i}",
            [TxInput(f"{i:064x}", 0, "1BehA", 500_000, False, 0xFFFFFFFD, _make_der_scriptsig((1 << 200) + i, 500, "compressed_33b"))],
            [TxOutput(0, "1BehA", 123_456, "p2pkh", "76a9" + "00" * 21), TxOutput(1, "1Pay", 300_000, "p2pkh", "76a9" + "01" * 21)],
            version=2,
            locktime=995,
            block_height=1000,
            fee=1000,
        )
        for i in range(5)
    ]
    txs_beh_a_same = [
        _make_tx(
            f"bas{i}",
            [TxInput(f"{10+i:064x}", 0, "1BehASame", 500_000, False, 0xFFFFFFFD, _make_der_scriptsig((1 << 201) + i, 500, "compressed_33b"))],
            [TxOutput(0, "1BehASame", 123_456, "p2pkh", "76a9" + "00" * 21), TxOutput(1, "1Pay", 300_000, "p2pkh", "76a9" + "01" * 21)],
            version=2,
            locktime=995,
            block_height=1000,
            fee=1000,
        )
        for i in range(5)
    ]
    txs_beh_b_diff = [
        _make_tx(
            f"bd{i}",
            [TxInput(f"{20+i:064x}", 0, "1BehBDiff", 500_000, False, 0xFFFFFFFF, _make_der_scriptsig((1 << 202) + i, SECP256K1_HALF_N + 5, "uncompressed_65b"))],
            [TxOutput(0, "1Pay", 300_000, "p2pkh", "76a9" + "01" * 21), TxOutput(1, "1BehBDiff", 123_456, "p2pkh", "76a9" + "00" * 21)],
            version=1,
            locktime=0,
            block_height=1000,
            fee=0,
        )
        for i in range(5)
    ]
    res_beh_match = analyze_tx_behavior(_make_wallet("1BehA", txs=txs_beh_a), _make_wallet("1BehASame", txs=txs_beh_a_same))
    res_beh_diff = analyze_tx_behavior(_make_wallet("1BehA", txs=txs_beh_a), _make_wallet("1BehBDiff", txs=txs_beh_b_diff))
    assert (res_beh_match.score or 0) > 65.0
    assert (res_beh_diff.score or 100) < 35.0


# ---------------------------------------------------------------------------
# 6. Scorer & Clustering
# ---------------------------------------------------------------------------


def test_scorer_blending_guards_caveats_and_clustering() -> None:
    # Weak habits only (tx_behavior/ecdsa/circadian, no blocks, no graph/2hop/fork/dormancy) -> capped <= 55.0
    sig_uncomp = _make_der_scriptsig(10, SECP256K1_HALF_N + 5, "uncompressed_65b")
    txs_wa = [
        _make_tx(f"a{i}", [TxInput(f"{i:064x}", 0, "1Wa", 500_000, False, 0xFFFFFFFF, sig_uncomp)], [TxOutput(0, f"1Ra{i}", 100_000, "p2pkh", "76a9" + "00" * 21), TxOutput(1, "1Wa", 390_000, "p2pkh", "76a9" + "01" * 21)], block_time=_utc_ts(2010, 3, 1 + i, 15))
        for i in range(6)
    ]
    txs_wb = [
        _make_tx(f"b{i}", [TxInput(f"{10+i:064x}", 0, "1Wb", 500_000, False, 0xFFFFFFFF, _make_der_scriptsig(20 + i, SECP256K1_HALF_N + 10 + i, "uncompressed_65b"))], [TxOutput(0, f"1Rb{i}", 100_000, "p2pkh", "76a9" + "00" * 21), TxOutput(1, "1Wb", 390_000, "p2pkh", "76a9" + "01" * 21)], block_time=_utc_ts(2010, 3, 1 + i, 15))
        for i in range(6)
    ]
    pair_weak = score_pair(_make_wallet("1Wa", txs=txs_wa), _make_wallet("1Wb", txs=txs_wb))
    assert pair_weak.overall_score <= 55.0
    assert any("weak spending/signing habits only" in c for c in pair_weak.caveats)

    # Zero evidence
    pair_none = score_pair(_make_wallet("1EmptyA"), _make_wallet("1EmptyB"))
    assert pair_none.overall_score == 0.0 and pair_none.verdict == "Insufficient / No Link Evidence" and pair_none.confidence == "low"

    # Era gap > 5y WITHOUT strong on-chain -> capped <= 35.0
    w_2009 = _make_wallet("1Era09", blocks=[_make_block(100, T0_2009, 5, 1)], notes=["sampled 100 txs"])
    w_2025 = _make_wallet("1Era25", blocks=[_make_block(850_000, T0_2025, 100, 1, pool_tag="/Foundry USA/")])
    pair_gap = score_pair(w_2009, w_2025)
    assert pair_gap.overall_score <= 35.0
    assert any("years apart" in c for c in pair_gap.caveats)

    # Era gap > 5y OVERRIDDEN by strong on-chain (CIOH co-spend)
    cioh_tx = _make_tx("cioh_old_new", [TxInput("p1", 0, "1Era09", 5_000_000_000, False, 0), TxInput("p2", 0, "1Era25", 100_000, False, 0)], [TxOutput(0, "1Vault", 5_000_090_000, "p2pkh", "")])
    w_09_c = _make_wallet("1Era09", blocks=[_make_block(100, T0_2009, 5, 1)], txs=[cioh_tx])
    w_25_c = _make_wallet("1Era25", blocks=[_make_block(850_000, T0_2025, 100, 1)], txs=[cioh_tx])
    pair_override = score_pair(w_09_c, w_25_c)
    assert pair_override.overall_score >= 80.0 and pair_override.confidence == "high"

    # Public pool caveat + single-block caveat + >20,000 BitMEX caveat + Patoshi vs non-Patoshi caveat
    w_pool_a = _make_wallet("1Pa", blocks=[_make_block(850_000, T0_2025, 100, 1, pool_tag="/ViaBTC/")])
    w_pool_b = _make_wallet("1Pb", blocks=[_make_block(850_001, T0_2025 + 600, 101, 2, pool_tag="/ViaBTC/")])
    pair_pool = score_pair(w_pool_a, w_pool_b)
    assert any("public pool ViaBTC" in c for c in pair_pool.caveats)
    assert any("only 1 mined block" in c for c in pair_pool.caveats)

    w_p_core = _make_wallet("1PCore", blocks=[_make_block(25_000 + i, T0_2009 + 20_000_000 + i * 600, 5 + i, i + 1) for i in range(4)])
    w_np_core = _make_wallet("1NPCore", blocks=[_make_block(25_010 + i, T0_2009 + 20_000_000 + i * 600, 180 + i, i + 1) for i in range(4)])
    pair_pat_np = score_pair(w_p_core, w_np_core)
    assert any("Patoshi fingerprint while the other does not" in c for c in pair_pat_np.caveats)

    # Transitive clustering & boundary threshold & no-evidence exclusion
    w1, w2, w3, w4 = _make_wallet("W1"), _make_wallet("W2"), _make_wallet("W3"), _make_wallet("W4")
    p12 = score_pair(w1, w2)
    p23 = score_pair(w2, w3)
    p12.overall_score, p12.verdict = 65.0, "Probably Linked"
    p23.overall_score, p23.verdict = 82.0, "Strongly Linked"
    p34_none = score_pair(w3, w4)  # Insufficient / No Link Evidence -> overall_score == 0.0
    p13_below = score_pair(w1, w3)
    p13_below.overall_score, p13_below.verdict = 64.9, "Weakly / Ambiguously Linked"

    clusters = cluster_wallets([w1, w2, w3, w4], [p12, p23, p13_below, p34_none], threshold=65.0)
    assert [sorted(c) for c in clusters] == [["W1", "W2", "W3"], ["W4"]]
    # Even at threshold=0.0, Insufficient / No Link Evidence must NOT merge W4
    assert len(cluster_wallets([w3, w4], [p34_none], threshold=0.0)) == 2
