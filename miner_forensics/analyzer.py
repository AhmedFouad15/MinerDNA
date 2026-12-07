"""Forensic signal analyzers comparing mined block hardware/software and on-chain wallet graphs."""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timezone
from typing import Any

import numpy as np
from scipy import stats

from miner_forensics.context_cloud import compare_track_cohorts, fit_ransac_extranonce_tracks
from miner_forensics.extractor import (
    BIP34_ACTIVATION_HEIGHT,
    compute_two_sided_clock_residual,
    extract_circadian_profile,
    extract_ecdsa_fingerprint,
    extract_extranonce_restart_timestamps,
    extract_nonce_nibbles,
    extract_nonce_scan_profile,
    extract_tx_fingerprint,
    extract_version_rolling,
    is_dust_or_spam_tx,
    is_patoshi_lsb,
    patoshi_lsb_subband,
)
from miner_forensics.models import BlockRecord, SignalResult, TxRecord, WalletProfile

SECONDS_PER_DAY = 86_400
SECONDS_PER_YEAR = 365 * SECONDS_PER_DAY
PATOSHI_BAND_PROB = 50.0 / 256.0


def _era_gap_seconds(blocks_a: list[BlockRecord], blocks_b: list[BlockRecord]) -> int:
    min_a, max_a = min(b.timestamp for b in blocks_a), max(b.timestamp for b in blocks_a)
    min_b, max_b = min(b.timestamp for b in blocks_b), max(b.timestamp for b in blocks_b)
    return max(0, max(min_a, min_b) - min(max_a, max_b))


def _jaccard(items_a: set[str], items_b: set[str]) -> float:
    if not items_a and not items_b:
        return 1.0
    union = items_a | items_b
    return len(items_a & items_b) / len(union) if union else 0.0


def _cosine_similarity(vec_a: list[int], vec_b: list[int]) -> float | None:
    arr_a = np.asarray(vec_a, dtype=float)
    arr_b = np.asarray(vec_b, dtype=float)
    norm_a = float(np.linalg.norm(arr_a))
    norm_b = float(np.linalg.norm(arr_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return None
    return float(np.dot(arr_a, arr_b) / (norm_a * norm_b))


def _is_likely_coinjoin(tx: TxRecord) -> bool:
    input_addrs = {inp.address for inp in tx.inputs if inp.address}
    if len(input_addrs) < 10:
        return False
    val_counts = Counter(out.value for out in tx.outputs if out.value > 0)
    return bool(val_counts and max(val_counts.values()) >= 3)


def analyze_nonce_patterns(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Compare 32-bit header nonce distributions, Patoshi LSB bands, and hardware biases."""
    blocks_a, blocks_b = wa.mined_blocks, wb.mined_blocks
    if not blocks_a or not blocks_b:
        return SignalResult(
            name="nonce_patterns",
            category="miner_hardware",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: at least one target has 0 mined blocks.",
        )

    pat_a = sum(1 for b in blocks_a if is_patoshi_lsb(b.nonce)) / len(blocks_a)
    pat_b = sum(1 for b in blocks_b if is_patoshi_lsb(b.nonce)) / len(blocks_b)
    max_h_a = max(b.height for b in blocks_a)
    max_h_b = max(b.height for b in blocks_b)

    lsb_a = [b.nonce & 0xFF for b in blocks_a]
    lsb_b = [b.nonce & 0xFF for b in blocks_b]
    msb_a = [(b.nonce >> 24) & 0xFF for b in blocks_a]
    msb_b = [(b.nonce >> 24) & 0xFF for b in blocks_b]
    subbands_a = dict(Counter(patoshi_lsb_subband(b.nonce) for b in blocks_a))
    subbands_b = dict(Counter(patoshi_lsb_subband(b.nonce) for b in blocks_b))

    # Era-calibrated Bayesian Patoshi likelihood ratio (per-block LR ~ 5.09x in-band vs ~0.006x in [10..18] gap)
    def _patoshi_bayesian_lr(blks: list[BlockRecord]) -> float:
        lr = 1.0
        for blk in blks:
            lsb = blk.nonce & 0xFF
            if is_patoshi_lsb(blk.nonce):
                lr *= 0.995 / PATOSHI_BAND_PROB
            elif 10 <= lsb <= 18:
                lr *= 0.0005 / (9.0 / 256.0)
            else:
                lr *= 0.0045 / (197.0 / 256.0)
        return lr

    evidence: dict[str, Any] = {
        "patoshi_lsb_rate_a": round(pat_a, 4),
        "patoshi_lsb_rate_b": round(pat_b, 4),
        "n_blocks_a": len(blocks_a),
        "n_blocks_b": len(blocks_b),
        "sample_lsb_a": lsb_a[:10],
        "sample_lsb_b": lsb_b[:10],
        "subbands_a": subbands_a,
        "subbands_b": subbands_b,
    }
    if max_h_a < 55_000 and max_h_b < 55_000:
        lr_a = _patoshi_bayesian_lr(blocks_a)
        lr_b = _patoshi_bayesian_lr(blocks_b)
        evidence["bayesian_patoshi_lr_a"] = round(min(1e9, lr_a), 4)
        evidence["bayesian_patoshi_lr_b"] = round(min(1e9, lr_b), 4)
    if len(blocks_a) >= 4 and len(blocks_b) >= 4:
        or_a = 0
        and_a = 0xFFFFFFFF
        for b in blocks_a:
            or_a |= b.nonce
            and_a &= b.nonce
        or_b = 0
        and_b = 0xFFFFFFFF
        for b in blocks_b:
            or_b |= b.nonce
            and_b &= b.nonce
        evidence["nonce_fixed_zero_bits_a"] = hex((~or_a) & 0xFFFFFFFF)
        evidence["nonce_fixed_zero_bits_b"] = hex((~or_b) & 0xFFFFFFFF)
        evidence["nonce_fixed_one_bits_a"] = hex(and_a)
        evidence["nonce_fixed_one_bits_b"] = hex(and_b)

    # Early CPU / Patoshi-era restricted nonce LSB signature
    if max_h_a < 50_000 and max_h_b < 50_000:
        if pat_a >= 0.85 and pat_b >= 0.85:
            total_k = sum(1 for b in blocks_a + blocks_b if is_patoshi_lsb(b.nonce))
            total_n = len(blocks_a) + len(blocks_b)
            # Exact binomial tail under random uniform LSB (p = 50/256)
            p_coincidence = float(stats.binom.sf(total_k - 1, total_n, PATOSHI_BAND_PROB))
            evidence["patoshi_coincidence_p"] = round(p_coincidence, 8)
            gap_hits = subbands_a.get("GAP (10..18)", 0) + subbands_b.get("GAP (10..18)", 0)
            if p_coincidence < 0.001:
                score, conf, weight = 94.0, "high", 2.4
            elif p_coincidence < 0.01:
                score, conf, weight = 88.0, "high", 2.0
            else:
                score, conf, weight = 82.0, "medium", 1.7
            gap_note = f"; {gap_hits} hit(s) in [10..18] gap" if gap_hits else ""
            return SignalResult(
                name="nonce_patterns",
                category="miner_hardware",
                score=score,
                weight=weight,
                confidence=conf,
                summary=(
                    f"Both targets hit the Patoshi LSB band ({pat_a:.0%} & {pat_b:.0%}; "
                    f"random coincidence p={p_coincidence:.4g}{gap_note})."
                ),
                evidence=evidence,
                citations=["lerner_2013", "organofcorti_2014", "lerner_2019"],
            )
        if (pat_a >= 0.85 and pat_b <= 0.25) or (pat_b >= 0.85 and pat_a <= 0.25):
            return SignalResult(
                name="nonce_patterns",
                category="miner_hardware",
                score=14.0,
                weight=1.7,
                confidence="medium",
                summary=(
                    f"Early-block nonce mismatch: one matches Patoshi LSB band ({max(pat_a, pat_b):.0%}) "
                    f"while the other does not ({min(pat_a, pat_b):.0%})."
                ),
                evidence=evidence,
                citations=["lerner_2013", "organofcorti_2014", "lerner_2019"],
            )

    # Larger sample distribution comparison (KS tests)
    if len(blocks_a) >= 5 and len(blocks_b) >= 5:
        norm_a = np.array([b.nonce / 4294967296.0 for b in blocks_a])
        norm_b = np.array([b.nonce / 4294967296.0 for b in blocks_b])
        _, p_uni_a = stats.kstest(norm_a, "uniform")
        _, p_uni_b = stats.kstest(norm_b, "uniform")
        _, p_2samp = stats.ks_2samp(norm_a, norm_b)
        _, p_lsb_2samp = stats.ks_2samp(lsb_a, lsb_b)
        _, p_msb_2samp = stats.ks_2samp(msb_a, msb_b)
        evidence.update(
            {
                "ks_uniform_p_a": round(float(p_uni_a), 5),
                "ks_uniform_p_b": round(float(p_uni_b), 5),
                "ks_2samp_p": round(float(p_2samp), 5),
                "ks_lsb_p": round(float(p_lsb_2samp), 5),
                "ks_msb_p": round(float(p_msb_2samp), 5),
            }
        )

        if min(p_2samp, p_lsb_2samp, p_msb_2samp) < 0.02:
            return SignalResult(
                name="nonce_patterns",
                category="miner_hardware",
                score=18.0,
                weight=1.4,
                confidence="medium",
                summary="Statistically distinct 32-bit nonce/byte distributions (KS p < 0.02).",
                evidence=evidence,
            )
        if p_uni_a < 0.03 and p_uni_b < 0.03 and p_2samp > 0.10:
            return SignalResult(
                name="nonce_patterns",
                category="miner_hardware",
                score=78.0,
                weight=1.5,
                confidence="medium",
                summary="Both targets share matching non-uniform nonce hardware bias.",
                evidence=evidence,
            )
        return SignalResult(
            name="nonce_patterns",
            category="miner_hardware",
            score=50.0,
            weight=0.25,
            confidence="low",
            summary="Both nonce samples appear uniform (standard hardware; non-discriminating).",
            evidence=evidence,
        )

    return SignalResult(
        name="nonce_patterns",
        category="miner_hardware",
        score=50.0,
        weight=0.15,
        confidence="low",
        summary=f"Small block sample ({len(blocks_a)} vs {len(blocks_b)}) with no distinctive nonce bias.",
        evidence=evidence,
    )


def analyze_extranonce_continuity(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Check pre-BIP34 monotonic extraNonce slope / hash rate or post-BIP34 slot structure."""
    blocks_a, blocks_b = wa.mined_blocks, wb.mined_blocks
    if not blocks_a or not blocks_b:
        return SignalResult(
            name="extranonce_continuity",
            category="miner_hardware",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: at least one target has 0 mined blocks.",
        )

    max_h = max(max(b.height for b in blocks_a), max(b.height for b in blocks_b))
    gap_sec = _era_gap_seconds(blocks_a, blocks_b)

    # Pre-BIP34 numeric extraNonce trajectory analysis
    if max_h < BIP34_ACTIVATION_HEIGHT:
        pts_a = [
            (b.timestamp, b.height, b.coinbase.extra_nonce_int, "A")
            for b in blocks_a
            if b.coinbase.extra_nonce_int is not None
        ]
        pts_b = [
            (b.timestamp, b.height, b.coinbase.extra_nonce_int, "B")
            for b in blocks_b
            if b.coinbase.extra_nonce_int is not None
        ]
        if pts_a and pts_b:
            combined = sorted(pts_a + pts_b, key=lambda x: (x[0], x[1]))
            evidence: dict[str, Any] = {
                "era": "pre_bip34",
                "era_gap_days": round(gap_sec / SECONDS_PER_DAY, 2),
                "points": [
                    {"t": t, "height": h, "extra_nonce": en, "owner": o}
                    for t, h, en, o in combined[:20]
                ],
            }

            if gap_sec > 14 * SECONDS_PER_DAY:
                return SignalResult(
                    name="extranonce_continuity",
                    category="miner_hardware",
                    score=18.0,
                    weight=1.3,
                    confidence="medium",
                    summary=(
                        f"Pre-BIP34 blocks separated by {gap_sec / SECONDS_PER_DAY:.1f} days; "
                        "cannot verify continuous extraNonce counter."
                    ),
                    evidence=evidence,
                )

            if len(combined) >= 3:
                t0 = combined[0][0]
                t_arr = np.array([p[0] - t0 for p in combined], dtype=float)
                en_arr = np.array([p[2] for p in combined], dtype=float)

                # Monotonicity across cross-wallet transitions
                cross_transitions = 0
                cross_non_decreasing = 0
                for prev_pt, cur_pt in zip(combined, combined[1:]):
                    if prev_pt[3] != cur_pt[3]:
                        cross_transitions += 1
                        if cur_pt[2] >= prev_pt[2]:
                            cross_non_decreasing += 1

                mono_rate = (cross_non_decreasing / cross_transitions) if cross_transitions else 1.0
                evidence["cross_monotonic_rate"] = round(mono_rate, 4)

                if np.ptp(t_arr) > 0:
                    reg = stats.linregress(t_arr, en_arr)
                    r2 = float(reg.rvalue ** 2) if not math.isnan(reg.rvalue) else 0.0
                    slope = float(reg.slope)
                    est_mhs = max(0.0, slope * (2**32) / 1e6)
                    evidence["r2"] = round(r2, 4)
                    evidence["estimated_hashrate_mhs"] = round(est_mhs, 3)

                    if slope >= 0 and mono_rate >= 0.8 and r2 >= 0.85:
                        score = min(96.0, 82.0 + 14.0 * r2)
                        return SignalResult(
                            name="extranonce_continuity",
                            category="miner_hardware",
                            score=round(score, 1),
                            weight=2.6,
                            confidence="high",
                            summary=(
                                f"Continuous linear extraNonce progression across wallets "
                                f"(R^2={r2:.3f}, ~{est_mhs:.2f} MH/s implied)."
                            ),
                            evidence=evidence,
                            citations=["lerner_2013", "bitmex_2018", "lerner_2020_machine"],
                        )
                    if mono_rate < 0.5 or r2 < 0.35 or slope < 0:
                        return SignalResult(
                            name="extranonce_continuity",
                            category="miner_hardware",
                            score=16.0,
                            weight=2.1,
                            confidence="medium",
                            summary=(
                                f"Disjoint/resetting extraNonce trajectories across interleaved blocks "
                                f"(mono={mono_rate:.0%}, R^2={r2:.2f})."
                            ),
                            evidence=evidence,
                            citations=["lerner_2013", "bitmex_2018"],
                        )
                    return SignalResult(
                        name="extranonce_continuity",
                        category="miner_hardware",
                        score=56.0,
                        weight=1.0,
                        confidence="low",
                        summary=f"Partially aligned extraNonce trend (R^2={r2:.2f}, mono={mono_rate:.0%}).",
                        evidence=evidence,
                        citations=["lerner_2013", "bitmex_2018"],
                    )

            # Exactly 2 points (e.g., 1 block A + 1 block B such as Block 9 and Block 10)
            if len(combined) == 2:
                (t1, h1, en1, _), (t2, h2, en2, _) = combined
                dt = max(1, t2 - t1)
                den = en2 - en1
                # Account for integer step quantization when den == 0 or small
                effective_den = max(0.5, float(den)) if den >= 0 else float(den)
                est_mhs = (effective_den / dt) * (2**32) / 1e6 if den >= 0 else 0.0
                evidence["delta_extra_nonce"] = den
                evidence["delta_seconds"] = dt
                evidence["estimated_hashrate_mhs"] = round(est_mhs, 3)

                if 0 <= den <= 50 and dt <= SECONDS_PER_DAY and 0.05 <= est_mhs <= 500.0:
                    return SignalResult(
                        name="extranonce_continuity",
                        category="miner_hardware",
                        score=86.0,
                        weight=1.9,
                        confidence="medium",
                        summary=(
                            f"Sequential extraNonce step {en1} -> {en2} over {dt}s "
                            f"(~{est_mhs:.2f} MH/s implied device rate)."
                        ),
                        evidence=evidence,
                        citations=["lerner_2013", "lerner_2020_machine"],
                    )
                return SignalResult(
                    name="extranonce_continuity",
                    category="miner_hardware",
                    score=18.0,
                    weight=1.7,
                    confidence="medium",
                    summary=f"Incompatible 2-block extraNonce transition ({en1} -> {en2} over {dt}s).",
                    evidence=evidence,
                    citations=["lerner_2013", "bitmex_2018"],
                )

    # Post-BIP34 structural extraNonce byte length comparison
    lens_a = Counter(b.coinbase.extra_nonce_len for b in blocks_a if b.coinbase.extra_nonce_len > 0)
    lens_b = Counter(b.coinbase.extra_nonce_len for b in blocks_b if b.coinbase.extra_nonce_len > 0)
    if not lens_a or not lens_b:
        return SignalResult(
            name="extranonce_continuity",
            category="miner_hardware",
            score=50.0,
            weight=0.15,
            confidence="low",
            summary="No numeric extraNonce slot parsed for comparison.",
        )

    mode_a = lens_a.most_common(1)[0][0]
    mode_b = lens_b.most_common(1)[0][0]
    evidence = {"era": "post_bip34", "extra_nonce_len_a": dict(lens_a), "extra_nonce_len_b": dict(lens_b)}
    if mode_a != mode_b:
        return SignalResult(
            name="extranonce_continuity",
            category="miner_hardware",
            score=22.0,
            weight=1.1,
            confidence="medium",
            summary=f"Different Stratum extraNonce slot lengths ({mode_a}B vs {mode_b}B).",
            evidence=evidence,
        )
    if mode_a == 8:
        return SignalResult(
            name="extranonce_continuity",
            category="miner_hardware",
            score=52.0,
            weight=0.25,
            confidence="low",
            summary="Both use common 8-byte post-BIP34 extraNonce slot (non-unique).",
            evidence=evidence,
        )
    return SignalResult(
        name="extranonce_continuity",
        category="miner_hardware",
        score=68.0,
        weight=0.7,
        confidence="medium",
        summary=f"Both use matching {mode_a}-byte post-BIP34 extraNonce slot.",
        evidence=evidence,
    )


def analyze_version_rolling(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Compare block header nVersion and BIP320/non-standard ASICBoost rolling masks."""
    blocks_a, blocks_b = wa.mined_blocks, wb.mined_blocks
    if not blocks_a or not blocks_b:
        return SignalResult(
            name="version_rolling",
            category="miner_software",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: at least one target has 0 mined blocks.",
        )

    info_a = [extract_version_rolling(b.version) for b in blocks_a]
    info_b = [extract_version_rolling(b.version) for b in blocks_b]
    bip9_a = all(b.version >= 0x20000000 for b in blocks_a)
    bip9_b = all(b.version >= 0x20000000 for b in blocks_b)

    mask_a = 0
    non_std_a = 0
    for item in info_a:
        mask_a |= item["rolled_bits"]
        non_std_a |= item["non_bip320_bits"]

    mask_b = 0
    non_std_b = 0
    for item in info_b:
        mask_b |= item["rolled_bits"]
        non_std_b |= item["non_bip320_bits"]

    evidence = {
        "versions_a": [hex(b.version) for b in blocks_a[:5]],
        "versions_b": [hex(b.version) for b in blocks_b[:5]],
        "rolled_mask_a": hex(mask_a),
        "rolled_mask_b": hex(mask_b),
        "non_bip320_mask_a": hex(non_std_a),
        "non_bip320_mask_b": hex(non_std_b),
    }

    if bip9_a != bip9_b:
        return SignalResult(
            name="version_rolling",
            category="miner_software",
            score=12.0,
            weight=1.5,
            confidence="high",
            summary="Incompatible block nVersion regime (legacy pre-BIP9 vs BIP9/AsicBoost).",
            evidence=evidence,
        )

    if not bip9_a and not bip9_b:
        vers_a = {b.version for b in blocks_a}
        vers_b = {b.version for b in blocks_b}
        if vers_a == vers_b:
            return SignalResult(
                name="version_rolling",
                category="miner_software",
                score=56.0,
                weight=0.35,
                confidence="low",
                summary=f"Both use matching legacy block version ({[hex(v) for v in sorted(vers_a)]}).",
                evidence=evidence,
            )
        return SignalResult(
            name="version_rolling",
            category="miner_software",
            score=20.0,
            weight=1.2,
            confidence="medium",
            summary="Different legacy block version numbers.",
            evidence=evidence,
        )

    # Both are BIP9+ (>= 0x20000000)
    if non_std_a or non_std_b:
        if non_std_a == non_std_b:
            return SignalResult(
                name="version_rolling",
                category="miner_software",
                score=85.0,
                weight=1.8,
                confidence="medium",
                summary=f"Both roll identical non-BIP320 firmware bits ({hex(non_std_a)}).",
                evidence=evidence,
            )
        return SignalResult(
            name="version_rolling",
            category="miner_software",
            score=18.0,
            weight=1.5,
            confidence="medium",
            summary=(
                f"Mismatched non-BIP320 version bits ({hex(non_std_a)} vs {hex(non_std_b)})."
            ),
            evidence=evidence,
        )

    if (mask_a > 0) != (mask_b > 0):
        return SignalResult(
            name="version_rolling",
            category="miner_software",
            score=22.0,
            weight=1.3,
            confidence="medium",
            summary="One uses AsicBoost version rolling while the other keeps version bits static.",
            evidence=evidence,
        )

    if mask_a == 0 and mask_b == 0:
        return SignalResult(
            name="version_rolling",
            category="miner_software",
            score=62.0,
            weight=0.6,
            confidence="medium",
            summary="Both mine BIP9 blocks with zero version rolling (no AsicBoost rolling).",
            evidence=evidence,
        )

    bip320_a = mask_a & 0x1FFFE000
    bip320_b = mask_b & 0x1FFFE000
    overlap = bip320_a & bip320_b
    evidence["bip320_bit_overlap"] = hex(overlap)
    evidence["bip320_popcount_a"] = int(bip320_a.bit_count())
    evidence["bip320_popcount_b"] = int(bip320_b.bit_count())
    if len(blocks_a) >= 4 and len(blocks_b) >= 4 and bip320_a and bip320_b and overlap == 0:
        return SignalResult(
            name="version_rolling",
            category="miner_software",
            score=26.0,
            weight=1.1,
            confidence="medium",
            summary=(
                f"Disjoint BIP320 AsicBoost version-rolling bitmasks ({hex(bip320_a)} vs {hex(bip320_b)} "
                "across multi-block samples)."
            ),
            evidence=evidence,
        )

    return SignalResult(
        name="version_rolling",
        category="miner_software",
        score=55.0,
        weight=0.3,
        confidence="low",
        summary="Both use standard BIP320 AsicBoost version rolling (common across modern ASICs).",
        evidence=evidence,
    )


def analyze_coinbase_structure(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Compare coinbase pool tags, scriptSig layout, AuxPoW commitment, and tx defaults."""
    blocks_a, blocks_b = wa.mined_blocks, wb.mined_blocks
    if not blocks_a or not blocks_b:
        return SignalResult(
            name="coinbase_structure",
            category="miner_software",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: at least one target has 0 mined blocks.",
        )

    pools_a = {b.coinbase.detected_pool for b in blocks_a if b.coinbase.detected_pool}
    pools_b = {b.coinbase.detected_pool for b in blocks_b if b.coinbase.detected_pool}
    tags_a = {tag for b in blocks_a for tag in b.coinbase.ascii_tags}
    tags_b = {tag for b in blocks_b for tag in b.coinbase.ascii_tags}
    aux_a = any(b.coinbase.has_auxpow for b in blocks_a)
    aux_b = any(b.coinbase.has_auxpow for b in blocks_b)

    tx_tpl_a = {(b.coinbase.tx_version, b.coinbase.tx_locktime, b.coinbase.sequence) for b in blocks_a}
    tx_tpl_b = {(b.coinbase.tx_version, b.coinbase.tx_locktime, b.coinbase.sequence) for b in blocks_b}
    token_counts_a = {len(b.coinbase.push_tokens) for b in blocks_a}
    token_counts_b = {len(b.coinbase.push_tokens) for b in blocks_b}
    aux_geom_a = {
        (b.coinbase.auxpow_merkle_size, b.coinbase.auxpow_merkle_nonce)
        for b in blocks_a
        if b.coinbase.auxpow_merkle_size is not None and b.coinbase.auxpow_merkle_nonce is not None
    }
    aux_geom_b = {
        (b.coinbase.auxpow_merkle_size, b.coinbase.auxpow_merkle_nonce)
        for b in blocks_b
        if b.coinbase.auxpow_merkle_size is not None and b.coinbase.auxpow_merkle_nonce is not None
    }
    wit_nz_a = {b.coinbase.witness_hex.lower() for b in blocks_a if b.coinbase.witness_reserved_nonzero and b.coinbase.witness_hex}
    wit_nz_b = {b.coinbase.witness_hex.lower() for b in blocks_b if b.coinbase.witness_reserved_nonzero and b.coinbase.witness_hex}
    has_wit_a = any(bool(b.coinbase.witness_hex) for b in blocks_a)
    has_wit_b = any(bool(b.coinbase.witness_hex) for b in blocks_b)
    non_min_a = any(b.coinbase.non_minimal_push for b in blocks_a)
    non_min_b = any(b.coinbase.non_minimal_push for b in blocks_b)
    en_off_a = sorted({b.coinbase.extra_nonce_offset for b in blocks_a if b.coinbase.extra_nonce_offset is not None})
    en_off_b = sorted({b.coinbase.extra_nonce_offset for b in blocks_b if b.coinbase.extra_nonce_offset is not None})

    evidence: dict[str, Any] = {
        "pools_a": sorted(pools_a),
        "pools_b": sorted(pools_b),
        "tags_a": sorted(tags_a)[:8],
        "tags_b": sorted(tags_b)[:8],
        "auxpow": [aux_a, aux_b],
        "tx_template_a": [list(t) for t in sorted(tx_tpl_a)],
        "tx_template_b": [list(t) for t in sorted(tx_tpl_b)],
        "auxpow_geometry_a": [list(g) for g in sorted(aux_geom_a)],
        "auxpow_geometry_b": [list(g) for g in sorted(aux_geom_b)],
        "witness_reserved_nonzero": [bool(wit_nz_a), bool(wit_nz_b)],
        "non_minimal_push": [non_min_a, non_min_b],
        "extra_nonce_offsets_a": en_off_a[:6],
        "extra_nonce_offsets_b": en_off_b[:6],
    }

    # Rare BIP141 non-zero SegWit witness reserved value marker (overwhelmingly 0x00*32 on standard nodes)
    if wit_nz_a and wit_nz_b:
        shared_wit = wit_nz_a & wit_nz_b
        if shared_wit:
            return SignalResult(
                name="coinbase_structure",
                category="miner_software",
                score=84.0,
                weight=1.9,
                confidence="high",
                summary="Identical non-zero BIP141 coinbase witness reserved value across both targets.",
                evidence=evidence,
                citations=["romiti_2019"],
            )
        return SignalResult(
            name="coinbase_structure",
            category="miner_software",
            score=16.0,
            weight=1.7,
            confidence="high",
            summary="Distinct custom non-zero BIP141 coinbase witness reserved values.",
            evidence=evidence,
            citations=["romiti_2019"],
        )
    if bool(wit_nz_a) != bool(wit_nz_b) and has_wit_a and has_wit_b:
        return SignalResult(
            name="coinbase_structure",
            category="miner_software",
            score=20.0,
            weight=1.4,
            confidence="medium",
            summary="One target embeds a custom non-zero BIP141 witness reserved value while the other uses all-zeros.",
            evidence=evidence,
            citations=["romiti_2019"],
        )

    if pools_a and pools_b:
        shared_pools = pools_a & pools_b
        if not shared_pools:
            return SignalResult(
                name="coinbase_structure",
                category="miner_software",
                score=8.0,
                weight=2.1,
                confidence="high",
                summary=f"Different mining pools identified ({sorted(pools_a)[0]} vs {sorted(pools_b)[0]}).",
                evidence=evidence,
                citations=["romiti_2019"],
            )
        # Same public pool: check whether non-pool custom sub-tags also match or differ
        tag_sim = _jaccard(tags_a, tags_b)
        evidence["tag_jaccard"] = round(tag_sim, 3)
        if tag_sim >= 0.75 and aux_a == aux_b:
            return SignalResult(
                name="coinbase_structure",
                category="miner_software",
                score=66.0,
                weight=1.2,
                confidence="medium",
                summary=(
                    f"Both use {sorted(shared_pools)[0]} with matching coinbase tags "
                    "(indicates shared pool infrastructure, not necessarily one physical ASIC)."
                ),
                evidence=evidence,
                citations=["romiti_2019"],
            )
        return SignalResult(
            name="coinbase_structure",
            category="miner_software",
            score=52.0,
            weight=1.0,
            confidence="medium",
            summary=(
                f"Both mine via {sorted(shared_pools)[0]} but carry distinct sub-tags/workers."
            ),
            evidence=evidence,
            citations=["romiti_2019"],
        )

    if bool(pools_a) != bool(pools_b):
        return SignalResult(
            name="coinbase_structure",
            category="miner_software",
            score=14.0,
            weight=1.7,
            confidence="high",
            summary="One wallet mines through a tagged public pool while the other does not.",
            evidence=evidence,
        )

    # Neither has a known pool tag -> look for custom solo tags or minimalist template compatibility
    if tags_a and tags_b:
        tag_sim = _jaccard(tags_a, tags_b)
        evidence["tag_jaccard"] = round(tag_sim, 3)
        if tag_sim >= 0.6:
            return SignalResult(
                name="coinbase_structure",
                category="miner_software",
                score=88.0,
                weight=2.0,
                confidence="high",
                summary=f"Matching custom non-pool coinbase tag(s): {sorted(tags_a & tags_b)}.",
                evidence=evidence,
            )
        return SignalResult(
            name="coinbase_structure",
            category="miner_software",
            score=15.0,
            weight=1.8,
            confidence="high",
            summary=f"Distinct custom coinbase tags ({sorted(tags_a)} vs {sorted(tags_b)}).",
            evidence=evidence,
        )

    if bool(tags_a) != bool(tags_b):
        return SignalResult(
            name="coinbase_structure",
            category="miner_software",
            score=20.0,
            weight=1.5,
            confidence="medium",
            summary="One target embeds custom ASCII tags while the other has untagged coinbases.",
            evidence=evidence,
        )

    # Both untagged (common in early Satoshi/CPU era or plain solo node templates)
    if aux_geom_a and aux_geom_b:
        shared_geom = aux_geom_a & aux_geom_b
        if not shared_geom:
            return SignalResult(
                name="coinbase_structure",
                category="miner_software",
                score=16.0,
                weight=1.6,
                confidence="high",
                summary=(
                    f"Mismatched AuxPoW merged-mining tree geometry "
                    f"({sorted(aux_geom_a)[0]} vs {sorted(aux_geom_b)[0]})."
                ),
                evidence=evidence,
                citations=["romiti_2019"],
            )
        if any(sz > 1 or nonce_v != 0 for sz, nonce_v in shared_geom):
            sample_g = sorted(shared_geom)[0]
            return SignalResult(
                name="coinbase_structure",
                category="miner_software",
                score=82.0,
                weight=1.7,
                confidence="medium",
                summary=(
                    f"Matching custom AuxPoW merged-mining geometry "
                    f"(merkle_size={sample_g[0]}, merkle_nonce={hex(sample_g[1])})."
                ),
                evidence=evidence,
                citations=["romiti_2019"],
            )

    tpl_match = bool(tx_tpl_a & tx_tpl_b)
    tok_match = bool(token_counts_a & token_counts_b)
    if tpl_match and tok_match and aux_a == aux_b:
        if non_min_a != non_min_b:
            return SignalResult(
                name="coinbase_structure",
                category="miner_software",
                score=34.0,
                weight=0.9,
                confidence="medium",
                summary="Divergent coinbase scriptSig push encoding (canonical vs non-minimal OP_PUSHDATA).",
                evidence=evidence,
            )
        return SignalResult(
            name="coinbase_structure",
            category="miner_software",
            score=64.0,
            weight=0.75,
            confidence="medium",
            summary="Matching untagged coinbase tx version/sequence and push-token layout.",
            evidence=evidence,
        )

    return SignalResult(
        name="coinbase_structure",
        category="miner_software",
        score=24.0,
        weight=1.2,
        confidence="medium",
        summary="Different coinbase tx version/sequence or scriptSig structure.",
        evidence=evidence,
    )


def analyze_coinbase_outputs(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Compare merged-mining OP_RETURN protocols and coinbase payout script types."""
    blocks_a, blocks_b = wa.mined_blocks, wb.mined_blocks
    if not blocks_a or not blocks_b:
        return SignalResult(
            name="coinbase_outputs",
            category="miner_software",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: at least one target has 0 mined blocks.",
        )

    protos_a = {p for b in blocks_a for p in b.coinbase.op_return_protocols}
    protos_b = {p for b in blocks_b for p in b.coinbase.op_return_protocols}
    payout_a = {pt for b in blocks_a for pt in b.coinbase.payout_script_types}
    payout_b = {pt for b in blocks_b for pt in b.coinbase.payout_script_types}
    pk_fmts_a = {b.coinbase.coinbase_pubkey_format for b in blocks_a if b.coinbase.coinbase_pubkey_format}
    pk_fmts_b = {b.coinbase.coinbase_pubkey_format for b in blocks_b if b.coinbase.coinbase_pubkey_format}
    pks_a = {b.coinbase.coinbase_pubkey_hex.lower() for b in blocks_a if b.coinbase.coinbase_pubkey_hex}
    pks_b = {b.coinbase.coinbase_pubkey_hex.lower() for b in blocks_b if b.coinbase.coinbase_pubkey_hex}
    orders_a = {b.coinbase.output_order_signature for b in blocks_a if b.coinbase.output_order_signature}
    orders_b = {b.coinbase.output_order_signature for b in blocks_b if b.coinbase.output_order_signature}

    evidence = {
        "op_return_a": sorted(protos_a),
        "op_return_b": sorted(protos_b),
        "payout_types_a": sorted(payout_a),
        "payout_types_b": sorted(payout_b),
        "p2pk_pubkey_formats_a": sorted(pk_fmts_a),
        "p2pk_pubkey_formats_b": sorted(pk_fmts_b),
        "output_orders_a": sorted(orders_a)[:4],
        "output_orders_b": sorted(orders_b)[:4],
    }

    # Zero-spend cryptographic proof: identical raw unspent P2PK coinbase public key across targets
    shared_pks = pks_a & pks_b
    if shared_pks and wa.target_id != wb.target_id:
        evidence["shared_unspent_p2pk_pubkeys"] = [pk[:24] + "..." for pk in sorted(shared_pks)[:3]]
        return SignalResult(
            name="coinbase_outputs",
            category="miner_software",
            score=98.0,
            weight=3.0,
            confidence="high",
            summary="Identical unspent P2PK coinbase public key detected across both targets (zero-spend cryptographic match).",
            evidence=evidence,
            citations=["romiti_2019"],
        )

    # Zero-spend unspent P2PK key format divergence (65B uncompressed vs 33B compressed — Bitcoin v0.6.0 boundary)
    if pk_fmts_a and pk_fmts_b and not (pk_fmts_a & pk_fmts_b):
        return SignalResult(
            name="coinbase_outputs",
            category="miner_software",
            score=22.0,
            weight=1.4,
            confidence="high",
            summary=(
                f"Unspent P2PK coinbase pubkey format mismatch ({sorted(pk_fmts_a)[0]} vs {sorted(pk_fmts_b)[0]} "
                "— distinct client key-generation era)."
            ),
            evidence=evidence,
            citations=["romiti_2019"],
        )

    non_segwit_a = protos_a - {"witness_commitment"}
    non_segwit_b = protos_b - {"witness_commitment"}

    if non_segwit_a or non_segwit_b:
        sim = _jaccard(non_segwit_a, non_segwit_b)
        evidence["merged_protocol_jaccard"] = round(sim, 3)
        if sim == 1.0:
            return SignalResult(
                name="coinbase_outputs",
                category="miner_software",
                score=82.0,
                weight=1.4,
                confidence="medium",
                summary=f"Identical merged-mining/sidechain OP_RETURN protocols: {sorted(non_segwit_a)}.",
                evidence=evidence,
            )
        if sim > 0.0:
            return SignalResult(
                name="coinbase_outputs",
                category="miner_software",
                score=48.0,
                weight=1.0,
                confidence="medium",
                summary="Partial overlap in merged-mining OP_RETURN protocols.",
                evidence=evidence,
            )
        return SignalResult(
            name="coinbase_outputs",
            category="miner_software",
            score=12.0,
            weight=1.4,
            confidence="high",
            summary=(
                f"Disjoint merged-mining OP_RETURN outputs ({sorted(non_segwit_a)} vs {sorted(non_segwit_b)})."
            ),
            evidence=evidence,
        )

    # No merged-mining OP_RETURN tags; check witness_commitment, output ordering, & payout types
    if orders_a and orders_b and any(">" in o for o in orders_a | orders_b) and not (orders_a & orders_b):
        return SignalResult(
            name="coinbase_outputs",
            category="miner_software",
            score=24.0,
            weight=1.1,
            confidence="medium",
            summary=f"Divergent coinbase output slot ordering ({sorted(orders_a)[0]} vs {sorted(orders_b)[0]}).",
            evidence=evidence,
        )

    if protos_a == {"witness_commitment"} and protos_b == {"witness_commitment"}:
        return SignalResult(
            name="coinbase_outputs",
            category="miner_software",
            score=52.0,
            weight=0.2,
            confidence="low",
            summary="Both carry only standard SegWit witness commitment OP_RETURN.",
            evidence=evidence,
        )

    if payout_a and payout_b and not (payout_a & payout_b):
        return SignalResult(
            name="coinbase_outputs",
            category="miner_software",
            score=20.0,
            weight=1.0,
            confidence="medium",
            summary=f"Distinct coinbase payout script types ({sorted(payout_a)} vs {sorted(payout_b)}).",
            evidence=evidence,
        )

    return SignalResult(
        name="coinbase_outputs",
        category="miner_software",
        score=60.0,
        weight=0.45,
        confidence="low",
        summary=f"Compatible coinbase output structure ({sorted(payout_a)}).",
        evidence=evidence,
    )


def analyze_clock_skew_and_era(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Compare mining era overlap and hardware clock offset relative to median/prev block time."""
    blocks_a, blocks_b = wa.mined_blocks, wb.mined_blocks
    if not blocks_a or not blocks_b:
        return SignalResult(
            name="clock_skew_and_era",
            category="miner_hardware",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: at least one target has 0 mined blocks.",
        )

    gap_sec = _era_gap_seconds(blocks_a, blocks_b)
    gap_years = gap_sec / SECONDS_PER_YEAR
    skew_a = [b.timestamp - b.mediantime for b in blocks_a]
    skew_b = [b.timestamp - b.mediantime for b in blocks_b]
    med_a = float(np.median(skew_a))
    med_b = float(np.median(skew_b))

    neg_a = [b for b in blocks_a if b.prev_block_timestamp is not None]
    neg_b = [b for b in blocks_b if b.prev_block_timestamp is not None]
    neg_rate_a = (
        sum(1 for b in neg_a if b.timestamp < (b.prev_block_timestamp or 0)) / len(neg_a)
        if neg_a
        else None
    )
    neg_rate_b = (
        sum(1 for b in neg_b if b.timestamp < (b.prev_block_timestamp or 0)) / len(neg_b)
        if neg_b
        else None
    )

    evidence: dict[str, Any] = {
        "era_gap_years": round(gap_years, 2),
        "era_gap_days": round(gap_sec / SECONDS_PER_DAY, 1),
        "median_skew_a_sec": round(med_a, 1),
        "median_skew_b_sec": round(med_b, 1),
        "neg_prev_delta_rate_a": round(neg_rate_a, 3) if neg_rate_a is not None else None,
        "neg_prev_delta_rate_b": round(neg_rate_b, 3) if neg_rate_b is not None else None,
    }

    if gap_years > 5.0:
        return SignalResult(
            name="clock_skew_and_era",
            category="miner_hardware",
            score=8.0,
            weight=1.7,
            confidence="high",
            summary=f"Blocks mined {gap_years:.1f} years apart (implausible for one physical device).",
            evidence=evidence,
        )
    if gap_years > 1.0:
        return SignalResult(
            name="clock_skew_and_era",
            category="miner_hardware",
            score=25.0,
            weight=1.1,
            confidence="medium",
            summary=f"Blocks separated by {gap_years:.1f} years with no temporal overlap.",
            evidence=evidence,
        )

    # Two-sided neighbor-bracket outlier PC clock test (cancels MTP lag; silent for normal synced PCs)
    all_nbr_ts = {nb.height: nb.timestamp for nb in (wa.neighbor_blocks + wb.neighbor_blocks)}
    heights_a_set = {b.height for b in blocks_a}
    heights_b_set = {b.height for b in blocks_b}
    nbr_ts_a = {h: ts for h, ts in all_nbr_ts.items() if h not in heights_a_set}
    nbr_ts_b = {h: ts for h, ts in all_nbr_ts.items() if h not in heights_b_set}

    br_a = [compute_two_sided_clock_residual(b, nbr_ts_a) for b in blocks_a]
    br_b = [compute_two_sided_clock_residual(b, nbr_ts_b) for b in blocks_b]
    res_a = [float(x["residual_sec"]) for x in br_a if x["residual_sec"] is not None]
    res_b = [float(x["residual_sec"]) for x in br_b if x["residual_sec"] is not None]
    conf_spikes_a = sum(1 for x in br_a if x["outlier_confirmed"])
    conf_spikes_b = sum(1 for x in br_b if x["outlier_confirmed"])

    if res_a or res_b:
        evidence["two_sided_median_a_sec"] = round(float(np.median(res_a)), 1) if res_a else None
        evidence["two_sided_median_b_sec"] = round(float(np.median(res_b)), 1) if res_b else None
        evidence["two_sided_confirmed_spikes"] = [conf_spikes_a, conf_spikes_b]
        evidence["two_sided_classes_a"] = [x["clock_class"] for x in br_a[:5]]
        evidence["two_sided_classes_b"] = [x["clock_class"] for x in br_b[:5]]

    if res_a and res_b:
        med_r_a = float(np.median(res_a))
        med_r_b = float(np.median(res_b))
        is_outlier_a = abs(med_r_a) >= 600.0 and (conf_spikes_a >= 1 or len(res_a) >= 3)
        is_outlier_b = abs(med_r_b) >= 600.0 and (conf_spikes_b >= 1 or len(res_b) >= 3)

        if is_outlier_a and is_outlier_b and (med_r_a * med_r_b > 0):
            tol = max(180.0, 0.25 * max(abs(med_r_a), abs(med_r_b)))
            if abs(med_r_a - med_r_b) <= tol:
                both_confirmed = conf_spikes_a >= 1 and conf_spikes_b >= 1
                score_val = 78.0 if both_confirmed else 72.0
                weight_val = 1.45 if both_confirmed else 1.15
                spike_note = " with matching neighbor timestamp reversals" if both_confirmed else ""
                return SignalResult(
                    name="clock_skew_and_era",
                    category="miner_hardware",
                    score=score_val,
                    weight=weight_val,
                    confidence="medium",
                    summary=(
                        f"Both targets exhibit matching extreme two-sided PC clock offset "
                        f"({med_r_a:+.0f}s vs {med_r_b:+.0f}s{spike_note})."
                    ),
                    evidence=evidence,
                    citations=["lerner_2020_timestamps", "noncontinuous_2025"],
                )

        if (is_outlier_a or is_outlier_b) and abs(med_r_a - med_r_b) >= 540.0 and gap_sec <= 90 * SECONDS_PER_DAY:
            return SignalResult(
                name="clock_skew_and_era",
                category="miner_hardware",
                score=16.0,
                weight=1.6,
                confidence="high",
                summary=(
                    f"Two-sided neighbor bracket separates an outlier unsynced PC clock "
                    f"({med_r_a:+.0f}s) from a divergent/synced clock ({med_r_b:+.0f}s)."
                ),
                evidence=evidence,
                citations=["lerner_2020_timestamps", "noncontinuous_2025"],
            )

    diff = abs(med_a - med_b)
    if len(skew_a) >= 4 and len(skew_b) >= 4:
        _, mw_p = stats.mannwhitneyu(skew_a, skew_b, alternative="two-sided")
        evidence["mannwhitney_p"] = round(float(mw_p), 5)
        if mw_p < 0.03 and diff > 600:
            return SignalResult(
                name="clock_skew_and_era",
                category="miner_hardware",
                score=24.0,
                weight=1.0,
                confidence="medium",
                summary=f"Different median block clock skew ({med_a:.0f}s vs {med_b:.0f}s, p={mw_p:.3f}).",
                evidence=evidence,
                citations=["lerner_2020_timestamps", "noncontinuous_2025"],
            )
        if diff <= 240:
            return SignalResult(
                name="clock_skew_and_era",
                category="miner_hardware",
                score=64.0,
                weight=0.55,
                confidence="medium",
                summary=f"Consistent era and clock offset (median {med_a:.0f}s vs {med_b:.0f}s).",
                evidence=evidence,
                citations=["lerner_2020_timestamps", "noncontinuous_2025"],
            )

    if diff <= 300:
        return SignalResult(
            name="clock_skew_and_era",
            category="miner_hardware",
            score=60.0,
            weight=0.35,
            confidence="low",
            summary=f"Co-temporal blocks with compatible clock offset ({med_a:.0f}s vs {med_b:.0f}s).",
            evidence=evidence,
            citations=["lerner_2020_timestamps", "noncontinuous_2025"],
        )
    if diff <= 1500:
        return SignalResult(
            name="clock_skew_and_era",
            category="miner_hardware",
            score=54.0,
            weight=0.20,
            confidence="low",
            summary=(
                f"Co-temporal small-sample offset ({med_a:.0f}s vs {med_b:.0f}s) "
                "within normal Poisson block-spacing variance."
            ),
            evidence=evidence,
            citations=["lerner_2020_timestamps", "noncontinuous_2025"],
        )
    return SignalResult(
        name="clock_skew_and_era",
        category="miner_hardware",
        score=32.0,
        weight=0.50,
        confidence="low",
        summary=f"Co-temporal blocks with notably divergent clock offset ({med_a:.0f}s vs {med_b:.0f}s).",
        evidence=evidence,
        citations=["lerner_2020_timestamps", "noncontinuous_2025"],
    )


def analyze_block_policy(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Compare mempool selection policy (empty-block fraction and block weight utilization)."""
    blocks_a, blocks_b = wa.mined_blocks, wb.mined_blocks
    if not blocks_a or not blocks_b:
        return SignalResult(
            name="block_policy",
            category="miner_software",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: at least one target has 0 mined blocks.",
        )

    gap_sec = _era_gap_seconds(blocks_a, blocks_b)
    empty_a = sum(1 for b in blocks_a if b.tx_count <= 1) / len(blocks_a)
    empty_b = sum(1 for b in blocks_b if b.tx_count <= 1) / len(blocks_b)
    util_a = float(np.mean([min(1.0, b.weight / 4_000_000.0) for b in blocks_a]))
    util_b = float(np.mean([min(1.0, b.weight / 4_000_000.0) for b in blocks_b]))

    evidence = {
        "empty_rate_a": round(empty_a, 3),
        "empty_rate_b": round(empty_b, 3),
        "mean_weight_util_a": round(util_a, 4),
        "mean_weight_util_b": round(util_b, 4),
    }

    if gap_sec > SECONDS_PER_YEAR:
        return SignalResult(
            name="block_policy",
            category="miner_software",
            score=35.0,
            weight=0.2,
            confidence="low",
            summary="Block fullness differs across separate network eras (low weight).",
            evidence=evidence,
        )

    empty_diff = abs(empty_a - empty_b)
    util_diff = abs(util_a - util_b)

    # Intra-block transaction selection, ordering & fee-claim forensics (works even for 1-block 0-tx wallets)
    tpls_a = [b.block_template for b in blocks_a if b.block_template]
    tpls_b = [b.block_template for b in blocks_b if b.block_template]
    if tpls_a and tpls_b:
        modes_a = {str(t.get("ordering_mode") or "") for t in tpls_a if t.get("ordering_mode") and t.get("ordering_mode") != "insufficient_txs"}
        modes_b = {str(t.get("ordering_mode") or "") for t in tpls_b if t.get("ordering_mode") and t.get("ordering_mode") != "insufficient_txs"}
        caps_a = {str(t.get("soft_cap_tier") or "") for t in tpls_a if t.get("soft_cap_tier")}
        caps_b = {str(t.get("soft_cap_tier") or "") for t in tpls_b if t.get("soft_cap_tier")}
        zfee_a = any(bool(t.get("includes_zero_fee")) for t in tpls_a)
        zfee_b = any(bool(t.get("includes_zero_fee")) for t in tpls_b)
        forfeit_a = any(t.get("fee_claim_status") in ("underpaid_below_subsidy", "forfeited_tx_fees") for t in tpls_a)
        forfeit_b = any(t.get("fee_claim_status") in ("underpaid_below_subsidy", "forfeited_tx_fees") for t in tpls_b)
        evidence.update(
            {
                "ordering_modes_a": sorted(modes_a),
                "ordering_modes_b": sorted(modes_b),
                "soft_cap_tiers_a": sorted(caps_a),
                "soft_cap_tiers_b": sorted(caps_b),
                "includes_zero_fee": [zfee_a, zfee_b],
                "fee_forfeiture_quirk": [forfeit_a, forfeit_b],
            }
        )

        # Rare custom miner fee-forfeiture / underpaid-coinbase quirk
        if forfeit_a and forfeit_b:
            return SignalResult(
                name="block_policy",
                category="miner_software",
                score=82.0,
                weight=1.5,
                confidence="medium",
                summary="Both targets share the rare fee-forfeiture / underpaid-coinbase template quirk.",
                evidence=evidence,
                citations=["romiti_2019"],
            )
        if forfeit_a != forfeit_b:
            return SignalResult(
                name="block_policy",
                category="miner_software",
                score=22.0,
                weight=1.3,
                confidence="medium",
                summary="Divergent coinbase fee-claim discipline (one forfeits fees/subsidy while the other claims normally).",
                evidence=evidence,
                citations=["romiti_2019"],
            )

        pts = 52.0
        notes_tpl: list[str] = []
        if modes_a and modes_b:
            shared_modes = modes_a & modes_b
            if shared_modes:
                rare_mode = any(m in ("priority_mixed", "non_feerate_or_permuted") for m in shared_modes)
                pts += 24.0 if rare_mode else 10.0
                notes_tpl.append(f"matching tx ordering ({sorted(shared_modes)[0]})")
            else:
                pts -= 24.0
                notes_tpl.append(f"divergent tx ordering ({sorted(modes_a)[0]} vs {sorted(modes_b)[0]})")

        specific_caps = {"cap_50kb", "cap_250kb", "cap_500kb", "cap_750kb"}
        if caps_a & caps_b & specific_caps:
            pts += 12.0
            notes_tpl.append(f"matching soft-cap ({sorted(caps_a & caps_b & specific_caps)[0]})")
        elif (caps_a & specific_caps) and (caps_b & specific_caps) and not (caps_a & caps_b):
            pts -= 16.0
            notes_tpl.append("distinct historical block soft-caps")

        if zfee_a != zfee_b and (modes_a or modes_b):
            pts -= 8.0
            notes_tpl.append("zero-fee inclusion mismatch")
        elif zfee_a and zfee_b:
            pts += 6.0
            notes_tpl.append("both include zero-fee txs")

        if empty_diff <= 0.15 and util_diff <= 0.15:
            pts += 4.0
        else:
            pts -= 8.0

        tpl_score = round(max(16.0, min(84.0, pts)), 1)
        tpl_weight = 1.35 if (tpl_score >= 74.0 or tpl_score <= 28.0) else 0.85
        tpl_conf = "medium" if (tpl_score >= 74.0 or tpl_score <= 28.0) else "low"
        detail_txt = "; ".join(notes_tpl) if notes_tpl else f"{util_a:.1%} vs {util_b:.1%}"
        return SignalResult(
            name="block_policy",
            category="miner_software",
            score=tpl_score,
            weight=tpl_weight,
            confidence=tpl_conf,
            summary=f"Intra-block template analysis: {detail_txt}.",
            evidence=evidence,
            citations=["romiti_2019"],
        )

    if empty_diff <= 0.15 and util_diff <= 0.15:
        return SignalResult(
            name="block_policy",
            category="miner_software",
            score=62.0,
            weight=0.5,
            confidence="low",
            summary=f"Similar block fullness & empty-block rate ({util_a:.1%} vs {util_b:.1%}).",
            evidence=evidence,
        )
    return SignalResult(
        name="block_policy",
        category="miner_software",
        score=28.0,
        weight=0.65,
        confidence="low",
        summary=f"Divergent block fullness / empty-block rate ({util_a:.1%} vs {util_b:.1%}).",
        evidence=evidence,
    )


def analyze_onchain_graph(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Detect CIOH co-spends, direct transfers, shared sweep sinks, and shared funding sources."""
    addr_a, addr_b = wa.target_id, wb.target_id

    # If either target is a direct block:<height> target, check direct coinbase payout match
    if wa.is_block_target or wb.is_block_target:
        payouts_a = {addr for b in wa.mined_blocks for addr in b.payout_addresses}
        payouts_b = {addr for b in wb.mined_blocks for addr in b.payout_addresses}
        if (not wa.is_block_target and addr_a in payouts_b) or (
            not wb.is_block_target and addr_b in payouts_a
        ):
            return SignalResult(
                name="onchain_graph",
                category="onchain_graph",
                score=98.0,
                weight=2.5,
                confidence="high",
                summary="Target wallet address directly matches the block target's coinbase payout output.",
                evidence={"direct_coinbase_payout": True},
            )
        return SignalResult(
            name="onchain_graph",
            category="onchain_graph",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: direct block targets have no standalone tx graph history.",
        )

    cioh_txids: list[str] = []
    coinjoin_txids: list[str] = []
    direct_txids: list[str] = []

    tx_by_id: dict[str, TxRecord] = {}
    for tx in wa.txs + wb.txs:
        tx_by_id[tx.txid] = tx

    sweep_dest_a: set[str] = set()
    sweep_dest_b: set[str] = set()
    fund_src_a: set[str] = set()
    fund_src_b: set[str] = set()
    filtered_dust_a = 0
    filtered_dust_b = 0

    for tx in tx_by_id.values():
        in_addrs = {inp.address for inp in tx.inputs if inp.address}
        out_addrs = {out.address for out in tx.outputs if out.address}

        if addr_a in in_addrs and addr_b in in_addrs:
            if _is_likely_coinjoin(tx):
                coinjoin_txids.append(tx.txid)
            else:
                cioh_txids.append(tx.txid)

        if (addr_a in in_addrs and addr_b in out_addrs) or (addr_b in in_addrs and addr_a in out_addrs):
            if not is_dust_or_spam_tx(tx, addr_a) and not is_dust_or_spam_tx(tx, addr_b):
                direct_txids.append(tx.txid)

        if not _is_likely_coinjoin(tx):
            if addr_a in in_addrs:
                sweep_dest_a.update(out_addrs - {addr_a, addr_b})
            if addr_b in in_addrs:
                sweep_dest_b.update(out_addrs - {addr_a, addr_b})
            if addr_a in out_addrs:
                if is_dust_or_spam_tx(tx, addr_a):
                    filtered_dust_a += 1
                else:
                    fund_src_a.update(in_addrs - {addr_a, addr_b})
            if addr_b in out_addrs:
                if is_dust_or_spam_tx(tx, addr_b):
                    filtered_dust_b += 1
                else:
                    fund_src_b.update(in_addrs - {addr_a, addr_b})

    shared_sweeps = sorted(sweep_dest_a & sweep_dest_b)
    shared_funders = sorted(fund_src_a & fund_src_b)

    evidence = {
        "cioh_co_spend_txs": cioh_txids[:5],
        "coinjoin_flagged_txs": coinjoin_txids[:5],
        "direct_transfer_txs": direct_txids[:5],
        "shared_sweep_destinations": shared_sweeps[:5],
        "shared_funding_sources": shared_funders[:5],
        "filtered_dust_txs_a": filtered_dust_a,
        "filtered_dust_txs_b": filtered_dust_b,
    }

    if cioh_txids:
        return SignalResult(
            name="onchain_graph",
            category="onchain_graph",
            score=95.0,
            weight=3.0,
            confidence="high",
            summary=f"Common-Input-Ownership (CIOH) co-spend detected in {len(cioh_txids)} tx(s).",
            evidence=evidence,
            citations=["meiklejohn_2013"],
        )
    if direct_txids and shared_sweeps:
        return SignalResult(
            name="onchain_graph",
            category="onchain_graph",
            score=88.0,
            weight=2.5,
            confidence="high",
            summary=(
                f"Direct transfer(s) ({len(direct_txids)}) plus {len(shared_sweeps)} "
                "shared sweep destination(s)."
            ),
            evidence=evidence,
            citations=["meiklejohn_2013"],
        )
    if shared_sweeps:
        conf = "high" if len(shared_sweeps) >= 2 else "medium"
        return SignalResult(
            name="onchain_graph",
            category="onchain_graph",
            score=82.0,
            weight=2.2,
            confidence=conf,
            summary=f"Both wallets consolidated/swept funds to {len(shared_sweeps)} shared address(es).",
            evidence=evidence,
            citations=["meiklejohn_2013"],
        )
    if direct_txids:
        return SignalResult(
            name="onchain_graph",
            category="onchain_graph",
            score=76.0,
            weight=1.8,
            confidence="medium",
            summary=f"Direct on-chain transfer observed between wallets ({len(direct_txids)} tx).",
            evidence=evidence,
            citations=["meiklejohn_2013"],
        )
    if shared_funders:
        return SignalResult(
            name="onchain_graph",
            category="onchain_graph",
            score=65.0,
            weight=1.2,
            confidence="low",
            summary=(
                f"Both wallets received funds from {len(shared_funders)} shared source address(es) "
                "(could be same pool/exchange payout wallet)."
            ),
            evidence=evidence,
            citations=["meiklejohn_2013", "romiti_2019"],
        )
    if coinjoin_txids:
        return SignalResult(
            name="onchain_graph",
            category="onchain_graph",
            score=20.0,
            weight=0.5,
            confidence="low",
            summary="Shared CoinJoin-like multi-party input detected (excluded from CIOH linkage).",
            evidence=evidence,
        )

    dust_note = ""
    if filtered_dust_a or filtered_dust_b:
        dust_note = f" (filtered {filtered_dust_a + filtered_dust_b} unsolicited dust tx(s))."
    return SignalResult(
        name="onchain_graph",
        category="onchain_graph",
        score=None,
        weight=0.0,
        confidence="low",
        summary=f"No direct or 1-hop on-chain transaction links found in fetched tx window{dust_note}",
        evidence=evidence,
        citations=["meiklejohn_2013"],
    )


def analyze_tx_behavior(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Compare outgoing transaction software habits (versions, RBF, locktime, BIP69, change bias, pubkey, fees)."""
    if wa.is_block_target or wb.is_block_target:
        return SignalResult(
            name="tx_behavior",
            category="onchain_graph",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: direct block targets have no outgoing spend transactions.",
        )

    fp_a = extract_tx_fingerprint(wa.txs, wa.target_id)
    fp_b = extract_tx_fingerprint(wb.txs, wb.target_id)
    if fp_a["outgoing_count"] < 2 or fp_b["outgoing_count"] < 2:
        return SignalResult(
            name="tx_behavior",
            category="onchain_graph",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Insufficient outgoing txs (need >= 2 each) for wallet spending fingerprint.",
            evidence={"fp_a": fp_a, "fp_b": fp_b},
        )

    sub_scores: list[float] = []
    vers_a = set(fp_a["versions"].keys())
    vers_b = set(fp_b["versions"].keys())
    sub_scores.append(70.0 if (vers_a & vers_b) else 25.0)

    if fp_a["rbf_rate"] is not None and fp_b["rbf_rate"] is not None:
        sub_scores.append(max(15.0, 75.0 - 60.0 * abs(fp_a["rbf_rate"] - fp_b["rbf_rate"])))
    if fp_a["anti_fee_sniping_rate"] is not None and fp_b["anti_fee_sniping_rate"] is not None:
        diff_afs = abs(fp_a["anti_fee_sniping_rate"] - fp_b["anti_fee_sniping_rate"])
        sub_scores.append(max(15.0, 75.0 - 60.0 * diff_afs))
    if fp_a["bip69_rate"] is not None and fp_b["bip69_rate"] is not None:
        sub_scores.append(max(20.0, 75.0 - 55.0 * abs(fp_a["bip69_rate"] - fp_b["bip69_rate"])))
    if fp_a.get("uncompressed_pubkey_rate") is not None and fp_b.get("uncompressed_pubkey_rate") is not None:
        diff_pk = abs(fp_a["uncompressed_pubkey_rate"] - fp_b["uncompressed_pubkey_rate"])
        sub_scores.append(max(15.0, 75.0 - 55.0 * diff_pk))
    if fp_a.get("zero_fee_rate") is not None and fp_b.get("zero_fee_rate") is not None:
        diff_zf = abs(fp_a["zero_fee_rate"] - fp_b["zero_fee_rate"])
        sub_scores.append(max(20.0, 72.0 - 50.0 * diff_zf))

    ba = fp_a.get("change_index_bias", "insufficient")
    bb = fp_b.get("change_index_bias", "insufficient")
    if ba != "insufficient" and bb != "insufficient":
        if ba == bb and ba in ("always_first", "always_last"):
            sub_scores.append(76.0)
        elif ba == "randomized" and bb == "randomized":
            sub_scores.append(64.0)
        elif (ba in ("always_first", "always_last") and bb == "randomized") or (
            bb in ("always_first", "always_last") and ba == "randomized"
        ):
            sub_scores.append(24.0)
        else:
            sub_scores.append(48.0)

    hour_sim = None
    if sum(fp_a["utc_hour_hist"]) >= 3 and sum(fp_b["utc_hour_hist"]) >= 3:
        hour_sim = _cosine_similarity(fp_a["utc_hour_hist"], fp_b["utc_hour_hist"])

    mean_score = float(np.mean(sub_scores))
    return SignalResult(
        name="tx_behavior",
        category="onchain_graph",
        score=round(mean_score, 1),
        weight=0.65,
        confidence="low",
        summary=(
            f"Outgoing tx construction & pubkey-era similarity {mean_score:.0f}/100 "
            "(supporting indicator; excludes circular time handled by circadian_sleep)."
        ),
        evidence={
            "fp_a": fp_a,
            "fp_b": fp_b,
            "utc_hour_cosine": round(hour_sim, 3) if hour_sim is not None else None,
        },
        citations=["moser_2022", "kalodner_2020", "kappos_2022"],
    )


def analyze_block_time_differences(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Analyze inter-block timestamp deltas, inversions, 300s Patoshi floor, and burst intervals."""
    blocks_a, blocks_b = wa.mined_blocks, wb.mined_blocks
    if not blocks_a or not blocks_b:
        return SignalResult(
            name="block_time_differences",
            category="miner_hardware",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: at least one target has 0 mined blocks.",
        )

    gap_years = _era_gap_seconds(blocks_a, blocks_b) / SECONDS_PER_YEAR
    if gap_years > 5.0:
        return SignalResult(
            name="block_time_differences",
            category="miner_hardware",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: >5 year gap between mined blocks (scored by era check).",
        )

    # 1. Cross-wallet height-ordered timestamp inversions (Lerner 2020)
    combined = sorted(
        [(b.height, b.timestamp, "A", b.nonce) for b in blocks_a]
        + [(b.height, b.timestamp, "B", b.nonce) for b in blocks_b],
        key=lambda x: x[0],
    )
    cross_inversions = 0
    for idx in range(len(combined)):
        h1, t1, o1, _ = combined[idx]
        for jdx in range(idx + 1, len(combined)):
            h2, t2, o2, _ = combined[jdx]
            if h2 - h1 > 10:
                break
            if o1 != o2 and h2 > h1 and t2 < t1:
                cross_inversions += 1

    # 2. Strictly consecutive ultra-short block intervals (Neudecker & Hartenstein 2019; Li et al. 2020)
    short_burst_dts: list[int] = []
    for ba in blocks_a:
        for bb in blocks_b:
            if abs(ba.height - bb.height) == 1:
                dt = bb.timestamp - ba.timestamp if bb.height > ba.height else ba.timestamp - bb.timestamp
                is_both_patoshi = (
                    max(ba.height, bb.height) <= 54_316
                    and is_patoshi_lsb(ba.nonce)
                    and is_patoshi_lsb(bb.nonce)
                )
                if 0 <= dt <= 60 and not is_both_patoshi:
                    short_burst_dts.append(dt)

    # 3. Patoshi 300-second minimum gap consistency (heights 500..54,316)
    pb_a = [
        b.timestamp - (b.prev_block_timestamp or 0)
        for b in blocks_a
        if 500 <= b.height <= 54_316 and b.prev_block_timestamp is not None
    ]
    pb_b = [
        b.timestamp - (b.prev_block_timestamp or 0)
        for b in blocks_b
        if 500 <= b.height <= 54_316 and b.prev_block_timestamp is not None
    ]
    frac_300_a = (sum(1 for d in pb_a if d >= 300) / len(pb_a)) if pb_a else None
    frac_300_b = (sum(1 for d in pb_b if d >= 300) / len(pb_b)) if pb_b else None

    # 4. Mined-block UTC schedule cosine similarity
    utc_cos: float | None = None
    if len(blocks_a) >= 4 and len(blocks_b) >= 4:
        ha = [0] * 24
        hb = [0] * 24
        for b in blocks_a:
            ha[datetime.fromtimestamp(b.timestamp, tz=timezone.utc).hour] += 1
        for b in blocks_b:
            hb[datetime.fromtimestamp(b.timestamp, tz=timezone.utc).hour] += 1
        utc_cos = _cosine_similarity(ha, hb)

    evidence: dict[str, Any] = {
        "cross_wallet_inversions": cross_inversions,
        "consecutive_short_bursts_sec": short_burst_dts[:5],
        "patoshi_300s_rate_a": round(frac_300_a, 3) if frac_300_a is not None else None,
        "patoshi_300s_rate_b": round(frac_300_b, 3) if frac_300_b is not None else None,
        "mined_utc_hour_cosine": round(utc_cos, 3) if utc_cos is not None else None,
    }

    if cross_inversions > 0:
        score = max(8.0, 20.0 - 4.0 * (cross_inversions - 1))
        return SignalResult(
            name="block_time_differences",
            category="miner_hardware",
            score=round(score, 1),
            weight=1.6,
            confidence="medium",
            summary=(
                f"{cross_inversions} cross-wallet timestamp inversion(s) across nearby blocks "
                "(inconsistent with a single shared local PC clock)."
            ),
            evidence=evidence,
            citations=["lerner_2020_timestamps", "noncontinuous_2025"],
        )

    if short_burst_dts:
        return SignalResult(
            name="block_time_differences",
            category="miner_hardware",
            score=80.0,
            weight=1.3,
            confidence="medium",
            summary=(
                f"Ultra-short consecutive inter-block interval(s) {short_burst_dts}s "
                "(consistent with zero propagation delay on consecutive same-miner blocks)."
            ),
            evidence=evidence,
            citations=["neudecker_2019", "li_2020"],
        )

    if frac_300_a is not None and frac_300_b is not None:
        if frac_300_a >= 0.85 and frac_300_b >= 0.85:
            return SignalResult(
                name="block_time_differences",
                category="miner_hardware",
                score=74.0,
                weight=1.1,
                confidence="medium",
                summary=(
                    f"Both satisfy Patoshi >=300s inter-block floor ({frac_300_a:.0%} & {frac_300_b:.0%}) "
                    "with 0 cross-wallet timestamp inversions."
                ),
                evidence=evidence,
                citations=["lerner_2020_timestamps"],
            )
        if (frac_300_a >= 0.85 and frac_300_b <= 0.4) or (frac_300_b >= 0.85 and frac_300_a <= 0.4):
            return SignalResult(
                name="block_time_differences",
                category="miner_hardware",
                score=24.0,
                weight=1.1,
                confidence="medium",
                summary=(
                    f"Mismatch on Patoshi >=300s inter-block rule ({frac_300_a:.0%} vs {frac_300_b:.0%})."
                ),
                evidence=evidence,
                citations=["lerner_2020_timestamps"],
            )

    if utc_cos is not None:
        utc_score = 30.0 + 45.0 * max(0.0, utc_cos)
        return SignalResult(
            name="block_time_differences",
            category="miner_hardware",
            score=round(utc_score, 1),
            weight=0.5,
            confidence="low",
            summary=f"0 cross-wallet inversions; mined-block UTC hour schedule cosine={utc_cos:.2f}.",
            evidence=evidence,
            citations=["lerner_2020_timestamps", "noncontinuous_2025"],
        )

    return SignalResult(
        name="block_time_differences",
        category="miner_hardware",
        score=55.0,
        weight=0.2,
        confidence="low",
        summary="0 cross-wallet timestamp inversions observed across small co-temporal sample.",
        evidence=evidence,
        citations=["lerner_2020_timestamps", "noncontinuous_2025"],
    )


def analyze_nonce_nibbles(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Test Oskarsdottir & Mallett Z-Anomaly (penultimate zero) and P-Anomaly (first nibble 0..3)."""
    blocks_a, blocks_b = wa.mined_blocks, wb.mined_blocks
    if not blocks_a or not blocks_b:
        return SignalResult(
            name="nonce_nibbles",
            category="miner_hardware",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: at least one target has 0 mined blocks.",
        )

    nib_a = [extract_nonce_nibbles(b.nonce) for b in blocks_a]
    nib_b = [extract_nonce_nibbles(b.nonce) for b in blocks_b]
    z_cnt_a = sum(1 for x in nib_a if x["is_z_anomaly"])
    z_cnt_b = sum(1 for x in nib_b if x["is_z_anomaly"])
    p_cnt_a = sum(1 for x in nib_a if x["is_p_anomaly"])
    p_cnt_b = sum(1 for x in nib_b if x["is_p_anomaly"])

    z_rate_a = z_cnt_a / len(nib_a)
    z_rate_b = z_cnt_b / len(nib_b)
    p_rate_a = p_cnt_a / len(nib_a)
    p_rate_b = p_cnt_b / len(nib_b)

    p_val_z_a = float(stats.binom.sf(z_cnt_a - 1, len(nib_a), 1.0 / 16.0)) if z_cnt_a > 0 else 1.0
    p_val_z_b = float(stats.binom.sf(z_cnt_b - 1, len(nib_b), 1.0 / 16.0)) if z_cnt_b > 0 else 1.0
    p_val_p_a = float(stats.binom.sf(p_cnt_a - 1, len(nib_a), 4.0 / 16.0)) if p_cnt_a > 0 else 1.0
    p_val_p_b = float(stats.binom.sf(p_cnt_b - 1, len(nib_b), 4.0 / 16.0)) if p_cnt_b > 0 else 1.0

    evidence: dict[str, Any] = {
        "z_anomaly_rate_a": round(z_rate_a, 4),
        "z_anomaly_rate_b": round(z_rate_b, 4),
        "p_anomaly_rate_a": round(p_rate_a, 4),
        "p_anomaly_rate_b": round(p_rate_b, 4),
        "z_binom_p_a": round(p_val_z_a, 6),
        "z_binom_p_b": round(p_val_z_b, 6),
        "p_binom_p_a": round(p_val_p_a, 6),
        "p_binom_p_b": round(p_val_p_b, 6),
    }

    if len(blocks_a) < 4 or len(blocks_b) < 4:
        return SignalResult(
            name="nonce_nibbles",
            category="miner_hardware",
            score=50.0,
            weight=0.15,
            confidence="low",
            summary=(
                f"Small sample ({len(blocks_a)} vs {len(blocks_b)} blocks): "
                f"Z-zero={z_rate_a:.0%}/{z_rate_b:.0%}, P-nibble={p_rate_a:.0%}/{p_rate_b:.0%}."
            ),
            evidence=evidence,
            citations=["oskarsdottir_2021", "lerner_2013"],
        )

    # Strong Z-Anomaly (penultimate zero excess beyond 6.25% uniform baseline)
    z_high_a = z_rate_a >= 0.30 and p_val_z_a < 0.02
    z_high_b = z_rate_b >= 0.30 and p_val_z_b < 0.02
    if z_high_a and z_high_b:
        return SignalResult(
            name="nonce_nibbles",
            category="miner_hardware",
            score=82.0,
            weight=1.4,
            confidence="medium",
            summary=f"Both show strong Z-Anomaly penultimate-zero excess ({z_rate_a:.0%} & {z_rate_b:.0%}).",
            evidence=evidence,
            citations=["oskarsdottir_2021"],
        )
    if z_high_a != z_high_b:
        return SignalResult(
            name="nonce_nibbles",
            category="miner_hardware",
            score=20.0,
            weight=1.2,
            confidence="medium",
            summary=f"Divergent Z-Anomaly penultimate-zero pattern ({z_rate_a:.0%} vs {z_rate_b:.0%}).",
            evidence=evidence,
            citations=["oskarsdottir_2021"],
        )

    # Extended Patoshi P-Anomaly (first nibble 0..3 excess beyond 25% baseline)
    p_high_a = p_rate_a >= 0.65 and p_val_p_a < 0.03
    p_high_b = p_rate_b >= 0.65 and p_val_p_b < 0.03
    if p_high_a and p_high_b:
        return SignalResult(
            name="nonce_nibbles",
            category="miner_hardware",
            score=78.0,
            weight=0.85,
            confidence="medium",
            summary=f"Both show P-Anomaly first-nibble [0..3] bias ({p_rate_a:.0%} & {p_rate_b:.0%}).",
            evidence=evidence,
            citations=["oskarsdottir_2021", "lerner_2013"],
        )
    if p_high_a != p_high_b:
        return SignalResult(
            name="nonce_nibbles",
            category="miner_hardware",
            score=22.0,
            weight=0.85,
            confidence="medium",
            summary=f"Mismatched P-Anomaly first-nibble bias ({p_rate_a:.0%} vs {p_rate_b:.0%}).",
            evidence=evidence,
            citations=["oskarsdottir_2021", "lerner_2013"],
        )

    return SignalResult(
        name="nonce_nibbles",
        category="miner_hardware",
        score=50.0,
        weight=0.2,
        confidence="low",
        summary=f"No abnormal Z/P nibble concentration detected (Z={z_rate_a:.0%}/{z_rate_b:.0%}).",
        evidence=evidence,
        citations=["oskarsdottir_2021"],
    )


def analyze_neighbor_ransac_cloud(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Use surrounding pre-BIP34 neighbor blocks + RANSAC to match blocks on the same extraNonce slope."""
    if not wa.mined_blocks or not wb.mined_blocks:
        return SignalResult(
            name="neighbor_ransac_cloud",
            category="miner_hardware",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: at least one target has 0 mined blocks.",
        )

    pool_blocks = wa.mined_blocks + wb.mined_blocks + wa.neighbor_blocks + wb.neighbor_blocks
    if not (wa.neighbor_blocks or wb.neighbor_blocks):
        return SignalResult(
            name="neighbor_ransac_cloud",
            category="miner_hardware",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: neighbor block cloud not fetched (run with --neighbor-window / --deep).",
        )

    tracks = fit_ransac_extranonce_tracks(pool_blocks)
    heights_a = {b.height for b in wa.mined_blocks}
    heights_b = {b.height for b in wb.mined_blocks}
    tracks_a = [t for t in tracks if heights_a & set(t["heights"])]
    tracks_b = [t for t in tracks if heights_b & set(t["heights"])]
    shared_tracks = [t for t in tracks if (heights_a & set(t["heights"])) and (heights_b & set(t["heights"]))]

    evidence: dict[str, Any] = {
        "total_context_blocks": len({b.height for b in pool_blocks}),
        "tracks_recovered": len(tracks),
        "shared_tracks": shared_tracks[:3],
        "tracks_a": [t["height_range"] for t in tracks_a[:3]],
        "tracks_b": [t["height_range"] for t in tracks_b[:3]],
    }

    if shared_tracks:
        best = max(shared_tracks, key=lambda t: (t["inlier_count"], t["r2"]))
        score = 92.0 if (best["inlier_count"] >= 6 and best["r2"] >= 0.95) else 88.0
        return SignalResult(
            name="neighbor_ransac_cloud",
            category="miner_hardware",
            score=score,
            weight=2.4,
            confidence="high",
            summary=(
                f"Both targets lie on the same RANSAC extraNonce track (#{best['height_range'][0]}..#{best['height_range'][1]}, "
                f"{best['inlier_count']} inliers, R^2={best['r2']:.3f}, ~{best['estimated_hashrate_mhs']:.2f} MH/s)."
            ),
            evidence=evidence,
            citations=["lerner_2013", "organofcorti_2014", "bitmex_2018"],
        )

    # Check if A and B sit on distinct concurrent tracks at overlapping times,
    # or apply Track-Level Cohort Expansion (N=1 -> N=20+) across non-overlapping rebooted tracks
    if tracks_a and tracks_b:
        for ta in tracks_a:
            for tb in tracks_b:
                if not (ta["height_range"][1] < tb["height_range"][0] or tb["height_range"][1] < ta["height_range"][0]):
                    return SignalResult(
                        name="neighbor_ransac_cloud",
                        category="miner_hardware",
                        score=14.0,
                        weight=2.0,
                        confidence="high",
                        summary=(
                            f"Targets sit on separate concurrent RANSAC tracks "
                            f"({ta['height_range']} vs {tb['height_range']})."
                        ),
                        evidence=evidence,
                        citations=["lerner_2013", "bitmex_2018"],
                    )

        # Non-overlapping tracks (e.g., separated by a machine reboot) -> Track-Level Cohort Expansion
        best_ta = max(tracks_a, key=lambda t: (t.get("inlier_count", 0), t.get("r2", 0.0)))
        best_tb = max(tracks_b, key=lambda t: (t.get("inlier_count", 0), t.get("r2", 0.0)))
        cohort_res = compare_track_cohorts(best_ta, best_tb)
        evidence.update(cohort_res["evidence"])
        return SignalResult(
            name="neighbor_ransac_cloud",
            category="miner_hardware",
            score=float(cohort_res["score"]),
            weight=float(cohort_res["weight"]),
            confidence=cohort_res["confidence"],
            summary=str(cohort_res["summary"]),
            evidence=evidence,
            citations=["lerner_2013", "organofcorti_2014", "lerner_2020_machine", "lerner_2020_timestamps"],
        )

    return SignalResult(
        name="neighbor_ransac_cloud",
        category="miner_hardware",
        score=None,
        weight=0.0,
        confidence="low",
        summary=f"Insufficient RANSAC track overlap across {len(tracks)} recovered neighbor slope(s).",
        evidence=evidence,
        citations=["lerner_2013", "bitmex_2018"],
    )


def analyze_ecdsa_signatures(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Compare ECDSA DER signatures (High-S, Low-R grinding, DER lengths, and r collisions)."""
    if wa.is_block_target or wb.is_block_target:
        return SignalResult(
            name="ecdsa_signatures",
            category="onchain_graph",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: direct block targets have no outgoing spend signatures.",
        )

    fp_a = extract_ecdsa_fingerprint(wa.txs, wa.target_id)
    fp_b = extract_ecdsa_fingerprint(wb.txs, wb.target_id)
    if fp_a["sig_count"] == 0 or fp_b["sig_count"] == 0:
        return SignalResult(
            name="ecdsa_signatures",
            category="onchain_graph",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: at least one wallet has 0 outgoing ECDSA spend signatures in window.",
            evidence={"ecdsa_a": fp_a, "ecdsa_b": fp_b},
        )

    shared_r = sorted(set(fp_a["unique_r_values"]) & set(fp_b["unique_r_values"]))
    prof_a = fp_a["signer_profile"]
    prof_b = fp_b["signer_profile"]

    evidence: dict[str, Any] = {
        "ecdsa_a": fp_a,
        "ecdsa_b": fp_b,
        "shared_r_collisions": shared_r[:5],
    }

    if shared_r:
        return SignalResult(
            name="ecdsa_signatures",
            category="onchain_graph",
            score=96.0,
            weight=2.8,
            confidence="high",
            summary=f"ECDSA nonce r-value collision detected across both wallets ({len(shared_r)} shared r).",
            evidence=evidence,
            citations=["breitner_2019", "kalodner_2020"],
        )

    if prof_a == "legacy_openssl_high_s" and prof_b == "legacy_openssl_high_s":
        return SignalResult(
            name="ecdsa_signatures",
            category="onchain_graph",
            score=72.0,
            weight=0.9,
            confidence="medium",
            summary="Both wallets emit pre-BIP62 High-S signatures (legacy OpenSSL signer era).",
            evidence=evidence,
            citations=["breitner_2019", "kalodner_2020"],
        )

    incompatible_pairs = {
        ("legacy_openssl_high_s", "modern_low_r_grinder"),
        ("modern_low_r_grinder", "legacy_openssl_high_s"),
        ("modern_low_r_grinder", "standard_low_s_non_grinding"),
        ("standard_low_s_non_grinding", "modern_low_r_grinder"),
    }
    if (prof_a, prof_b) in incompatible_pairs:
        return SignalResult(
            name="ecdsa_signatures",
            category="onchain_graph",
            score=20.0,
            weight=1.15,
            confidence="medium",
            summary=f"Incompatible ECDSA signer profiles ({prof_a} vs {prof_b}).",
            evidence=evidence,
            citations=["breitner_2019", "kalodner_2020"],
        )

    return SignalResult(
        name="ecdsa_signatures",
        category="onchain_graph",
        score=56.0,
        weight=0.35,
        confidence="low",
        summary=f"Compatible ECDSA signer traits ({prof_a} vs {prof_b}; non-unique).",
        evidence=evidence,
        citations=["breitner_2019", "kalodner_2020"],
    )


def _dormancy_profile(profile: WalletProfile) -> dict[str, Any] | None:
    if profile.is_block_target or not profile.txs:
        return None
    addr = profile.target_id
    incoming_times = [
        (tx.block_time, tx.block_height or 0)
        for tx in profile.txs
        if tx.confirmed and tx.block_time and (
            tx.is_coinbase or any(o.address == addr and o.value >= 50_000 for o in tx.outputs)
        )
    ]
    outgoing_spends = [
        tx
        for tx in profile.txs
        if not tx.is_coinbase and tx.confirmed and tx.block_time and any(inp.address == addr for inp in tx.inputs)
    ]
    if not incoming_times or not outgoing_spends:
        return None

    earliest_in_t, earliest_in_h = min(incoming_times, key=lambda x: (x[0], x[1]))
    first_spend = min(outgoing_spends, key=lambda tx: (tx.block_time or 0, tx.block_height or 0))
    dormancy_sec = (first_spend.block_time or 0) - earliest_in_t
    if dormancy_sec < 365 * SECONDS_PER_DAY:
        return None

    dest_types = sorted(
        {
            out.scriptpubkey_type
            for out in first_spend.outputs
            if out.address != addr and out.scriptpubkey_type != "op_return"
        }
    )
    return {
        "earliest_in_height": earliest_in_h,
        "wake_height": first_spend.block_height or 0,
        "wake_time": first_spend.block_time or 0,
        "dormancy_years": round(dormancy_sec / SECONDS_PER_YEAR, 2),
        "dest_script_types": dest_types,
    }


def analyze_dormant_awakening(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Detect co-timed awakening of long-dormant (>1 year) wallets even without shared inputs/outputs."""
    dp_a = _dormancy_profile(wa)
    dp_b = _dormancy_profile(wb)
    if dp_a is None or dp_b is None:
        return SignalResult(
            name="dormant_awakening",
            category="onchain_graph",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: requires both wallets to exhibit >=1 year dormancy prior to first spend.",
        )

    wake_dh = abs(dp_a["wake_height"] - dp_b["wake_height"])
    wake_dt = abs(dp_a["wake_time"] - dp_b["wake_time"])
    shared_dest_types = bool(set(dp_a["dest_script_types"]) & set(dp_b["dest_script_types"]))
    min_dorm_years = min(dp_a["dormancy_years"], dp_b["dormancy_years"])

    evidence: dict[str, Any] = {
        "dormancy_a": dp_a,
        "dormancy_b": dp_b,
        "wake_delta_blocks": wake_dh,
        "wake_delta_hours": round(wake_dt / 3600.0, 2),
        "shared_dest_script_types": shared_dest_types,
    }

    if wake_dh <= 6:
        return SignalResult(
            name="dormant_awakening",
            category="onchain_graph",
            score=90.0,
            weight=2.2,
            confidence="high",
            summary=(
                f"Synchronized awakening within {wake_dh} blocks after {min_dorm_years:.1f}+ years dormant."
            ),
            evidence=evidence,
            citations=["lecalvez_2020", "whale_alert_2020"],
        )
    if wake_dh <= 144:
        score = 84.0 if shared_dest_types else 80.0
        return SignalResult(
            name="dormant_awakening",
            category="onchain_graph",
            score=score,
            weight=1.8,
            confidence="medium",
            summary=(
                f"Co-timed awakening within {wake_dh} blocks (~{wake_dt / 3600.0:.1f}h) after "
                f"{min_dorm_years:.1f}+ years dormant."
            ),
            evidence=evidence,
            citations=["lecalvez_2020", "whale_alert_2020"],
        )
    if wake_dh <= 1008 and min_dorm_years >= 2.0:
        return SignalResult(
            name="dormant_awakening",
            category="onchain_graph",
            score=68.0,
            weight=1.1,
            confidence="low",
            summary=(
                f"Both wallets woke within 1 week ({wake_dh} blocks) after >=2 years dormancy."
            ),
            evidence=evidence,
            citations=["lecalvez_2020", "whale_alert_2020"],
        )
    if wake_dh > 52_560:
        return SignalResult(
            name="dormant_awakening",
            category="onchain_graph",
            score=25.0,
            weight=0.7,
            confidence="low",
            summary=f"Woke {wake_dh:,} blocks (>1 year) apart.",
            evidence=evidence,
            citations=["lecalvez_2020", "whale_alert_2020"],
        )

    return SignalResult(
        name="dormant_awakening",
        category="onchain_graph",
        score=45.0,
        weight=0.35,
        confidence="low",
        summary=f"Dormant wallets awakened {wake_dh:,} blocks apart (non-synchronized).",
        evidence=evidence,
        citations=["lecalvez_2020", "whale_alert_2020"],
    )


def analyze_crosschain_fork_reuse(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Detect shared key control revealed by post-fork BCH, BSV, eCash (XEC), CLAM (2014), or BTG sweeps."""
    fa = wa.fork_activity or {}
    fb = wb.fork_activity or {}
    if not fa.get("checked") or not fb.get("checked"):
        return SignalResult(
            name="crosschain_fork_reuse",
            category="onchain_graph",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: cross-chain BCH/BSV/XEC/CLAM check not enabled (run with --cross-chain / --deep).",
        )

    bch_a = fa.get("bch") or {}
    bch_b = fb.get("bch") or {}
    bsv_a = fa.get("bsv") or {}
    bsv_b = fb.get("bsv") or {}
    xec_a = fa.get("xec") or {}
    xec_b = fb.get("xec") or {}
    clam_a = fa.get("clam") or {}
    clam_b = fb.get("clam") or {}
    btg_a = fa.get("btg") or {}
    btg_b = fb.get("btg") or {}

    shared_bch_spends = sorted(set(bch_a.get("post_fork_spend_txids") or []) & set(bch_b.get("post_fork_spend_txids") or []))
    shared_bsv_spends = sorted(set(bsv_a.get("post_fork_spend_txids") or []) & set(bsv_b.get("post_fork_spend_txids") or []))
    shared_xec_spends = sorted(set(xec_a.get("post_fork_spend_txids") or []) & set(xec_b.get("post_fork_spend_txids") or []))
    shared_clam_spends = sorted(set(clam_a.get("post_fork_spend_txids") or []) & set(clam_b.get("post_fork_spend_txids") or []))
    shared_btg_spends = sorted(set(btg_a.get("post_fork_spend_txids") or []) & set(btg_b.get("post_fork_spend_txids") or []))

    shared_bch_co = sorted(set(bch_a.get("co_input_addresses") or []) & set(bch_b.get("co_input_addresses") or []))
    shared_xec_co = sorted(set(xec_a.get("co_input_addresses") or []) & set(xec_b.get("co_input_addresses") or []))
    shared_clam_co = sorted(set(clam_a.get("co_input_addresses") or []) & set(clam_b.get("co_input_addresses") or []))
    shared_btg_co = sorted(set(btg_a.get("co_input_addresses") or []) & set(btg_b.get("co_input_addresses") or []))

    shared_bch_sweeps = sorted(set(bch_a.get("sweep_destinations") or []) & set(bch_b.get("sweep_destinations") or []))
    shared_bsv_sweeps = sorted(set(bsv_a.get("sweep_destinations") or []) & set(bsv_b.get("sweep_destinations") or []))
    shared_xec_sweeps = sorted(set(xec_a.get("sweep_destinations") or []) & set(xec_b.get("sweep_destinations") or []))
    shared_clam_sweeps = sorted(set(clam_a.get("sweep_destinations") or []) & set(clam_b.get("sweep_destinations") or []))
    shared_btg_sweeps = sorted(set(btg_a.get("sweep_destinations") or []) & set(btg_b.get("sweep_destinations") or []))

    cash_a = bch_a.get("cashaddr")
    cash_b = bch_b.get("cashaddr")
    bch_direct = (
        (cash_a and cash_a in (bch_b.get("direct_recipients") or []))
        or (cash_b and cash_b in (bch_a.get("direct_recipients") or []))
    )
    bsv_direct = (
        wa.target_id in (bsv_b.get("sweep_destinations") or [])
        or wb.target_id in (bsv_a.get("sweep_destinations") or [])
    )
    xec_direct = (
        wa.target_id in (xec_b.get("direct_recipients") or [])
        or wb.target_id in (xec_a.get("direct_recipients") or [])
    )
    clam_addr_a = clam_a.get("clam_address")
    clam_addr_b = clam_b.get("clam_address")
    clam_direct = (
        (clam_addr_a and clam_addr_a in (clam_b.get("sweep_destinations") or []))
        or (clam_addr_b and clam_addr_b in (clam_a.get("sweep_destinations") or []))
    )

    evidence: dict[str, Any] = {
        "shared_bch_spends": shared_bch_spends[:5],
        "shared_bsv_spends": shared_bsv_spends[:5],
        "shared_xec_spends": shared_xec_spends[:5],
        "shared_clam_spends": shared_clam_spends[:5],
        "shared_btg_spends": shared_btg_spends[:5],
        "shared_bch_co_inputs": shared_bch_co[:5],
        "shared_xec_co_inputs": shared_xec_co[:5],
        "shared_clam_co_inputs": shared_clam_co[:5],
        "shared_btg_co_inputs": shared_btg_co[:5],
        "shared_bch_sweeps": shared_bch_sweeps[:5],
        "shared_bsv_sweeps": shared_bsv_sweeps[:5],
        "shared_xec_sweeps": shared_xec_sweeps[:5],
        "shared_clam_sweeps": shared_clam_sweeps[:5],
        "shared_btg_sweeps": shared_btg_sweeps[:5],
        "bch_spends_count": [len(bch_a.get("post_fork_spend_txids") or []), len(bch_b.get("post_fork_spend_txids") or [])],
        "bsv_spends_count": [len(bsv_a.get("post_fork_spend_txids") or []), len(bsv_b.get("post_fork_spend_txids") or [])],
        "xec_spends_count": [len(xec_a.get("post_fork_spend_txids") or []), len(xec_b.get("post_fork_spend_txids") or [])],
        "clam_spends_count": [len(clam_a.get("post_fork_spend_txids") or []), len(clam_b.get("post_fork_spend_txids") or [])],
        "btg_spends_count": [len(btg_a.get("post_fork_spend_txids") or []), len(btg_b.get("post_fork_spend_txids") or [])],
    }
    if fa.get("derived_addresses") or fb.get("derived_addresses"):
        evidence["derived_addresses_a"] = fa.get("derived_addresses") or {}
        evidence["derived_addresses_b"] = fb.get("derived_addresses") or {}

    spend_chains = [
        c
        for c, lst in (
            ("BCH", shared_bch_spends),
            ("BSV", shared_bsv_spends),
            ("XEC", shared_xec_spends),
            ("CLAM", shared_clam_spends),
            ("BTG", shared_btg_spends),
        )
        if lst
    ]
    if spend_chains:
        return SignalResult(
            name="crosschain_fork_reuse",
            category="onchain_graph",
            score=96.0,
            weight=3.0,
            confidence="high",
            summary=f"Shared post-fork/airdrop co-spend detected on {'/'.join(spend_chains)} (proves shared BTC key control).",
            evidence=evidence,
            citations=["crosschain_fork_reuse", "kalodner_2020"],
        )

    co_chains = [
        (c, lst)
        for c, lst in (
            ("BCH", shared_bch_co),
            ("XEC", shared_xec_co),
            ("CLAM", shared_clam_co),
            ("BTG", shared_btg_co),
        )
        if lst
    ]
    if co_chains:
        c_names = "/".join(c for c, _ in co_chains)
        total_co = sum(len(lst) for _, lst in co_chains)
        return SignalResult(
            name="crosschain_fork_reuse",
            category="onchain_graph",
            score=92.0,
            weight=2.8,
            confidence="high",
            summary=f"Shared {c_names} co-input address(es) across post-fork/airdrop spends ({total_co}).",
            evidence=evidence,
            citations=["crosschain_fork_reuse", "kalodner_2020"],
        )

    sweep_chains = [
        c
        for c, lst in (
            ("BCH", shared_bch_sweeps),
            ("BSV", shared_bsv_sweeps),
            ("XEC", shared_xec_sweeps),
            ("CLAM", shared_clam_sweeps),
            ("BTG", shared_btg_sweeps),
        )
        if lst
    ]
    if sweep_chains:
        return SignalResult(
            name="crosschain_fork_reuse",
            category="onchain_graph",
            score=86.0,
            weight=2.4,
            confidence="high",
            summary=f"Shared post-fork/airdrop consolidation destination(s) on {'/'.join(sweep_chains)}.",
            evidence=evidence,
            citations=["crosschain_fork_reuse", "kalodner_2020"],
        )

    if bch_direct or bsv_direct or xec_direct or clam_direct:
        dir_chains = [
            c
            for c, hit in (("BCH", bch_direct), ("BSV", bsv_direct), ("XEC", xec_direct), ("CLAM", clam_direct))
            if hit
        ]
        return SignalResult(
            name="crosschain_fork_reuse",
            category="onchain_graph",
            score=78.0,
            weight=1.8,
            confidence="medium",
            summary=f"Direct post-fork/airdrop transfer observed between targets on {'/'.join(dir_chains)}.",
            evidence=evidence,
            citations=["crosschain_fork_reuse", "kalodner_2020"],
        )

    return SignalResult(
        name="crosschain_fork_reuse",
        category="onchain_graph",
        score=None,
        weight=0.0,
        confidence="low",
        summary=(
            f"Checked BCH/BSV/XEC/CLAM/BTG fork activity (spends A={len(bch_a.get('post_fork_spend_txids') or [])}/"
            f"{len(bsv_a.get('post_fork_spend_txids') or [])}/{len(xec_a.get('post_fork_spend_txids') or [])}, "
            f"B={len(bch_b.get('post_fork_spend_txids') or [])}/"
            f"{len(bsv_b.get('post_fork_spend_txids') or [])}/{len(xec_b.get('post_fork_spend_txids') or [])}); "
            "no shared fork consolidation found."
        ),
        evidence=evidence,
        citations=["crosschain_fork_reuse", "kalodner_2020"],
    )


def analyze_hardware_generation(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Classify early host-LE CPUs vs ByteReverse/getwork GPUs and multi-GPU extraNonce turnover (#3)."""
    if not wa.mined_blocks or not wb.mined_blocks:
        return SignalResult(
            name="hardware_generation",
            category="miner_hardware",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: at least one target has 0 mined blocks.",
        )

    p_a = extract_nonce_scan_profile(wa.mined_blocks)
    p_b = extract_nonce_scan_profile(wb.mined_blocks)
    tier_a = str(p_a["hardware_tier"])
    tier_b = str(p_b["hardware_tier"])

    evidence: dict[str, Any] = {
        "scan_a": p_a,
        "scan_b": p_b,
        "hardware_tier_a": tier_a,
        "hardware_tier_b": tier_b,
    }

    pre_gpu_set = {"patoshi_custom_cpu", "stock_cpu_host_le"}
    if p_a["n_blocks"] < 4 or p_b["n_blocks"] < 4:
        pre_a = (p_a["max_height"] is not None and p_a["max_height"] <= 54_316) or (tier_a in pre_gpu_set)
        pre_b = (p_b["max_height"] is not None and p_b["max_height"] <= 54_316) or (tier_b in pre_gpu_set)
        if (pre_a and tier_b == "modern_asic_or_pool") or (pre_b and tier_a == "modern_asic_or_pool"):
            return SignalResult(
                name="hardware_generation",
                category="miner_hardware",
                score=16.0,
                weight=1.0,
                confidence="medium",
                summary=f"Incompatible mining hardware eras ({tier_a} vs {tier_b}).",
                evidence=evidence,
                citations=["gpu_2010_pioneers", "lerner_2020_machine"],
            )
        mhs_a, mhs_b = p_a["implied_mhs"], p_b["implied_mhs"]
        if mhs_a is not None and mhs_b is not None:
            if (mhs_a >= 30.0 and mhs_b < 12.0) or (mhs_b >= 30.0 and mhs_a < 12.0):
                return SignalResult(
                    name="hardware_generation",
                    category="miner_hardware",
                    score=18.0,
                    weight=1.2,
                    confidence="medium",
                    summary=f"Strong extraNonce turnover mismatch ({mhs_a:.1f} vs {mhs_b:.1f} MH/s).",
                    evidence=evidence,
                    citations=["gpu_2010_pioneers", "lerner_2020_machine"],
                )
        return SignalResult(
            name="hardware_generation",
            category="miner_hardware",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Small block sample (<4 blocks); hardware byte-order classification requires >=4 blocks per wallet.",
            evidence=evidence,
            citations=["gpu_2010_pioneers"],
        )

    gpu_or_modern = {"early_gpu_bytereverse", "multi_gpu_farm", "early_gpu_fast", "modern_asic_or_pool"}
    mismatch = (
        (tier_a in pre_gpu_set and tier_b in gpu_or_modern)
        or (tier_b in pre_gpu_set and tier_a in gpu_or_modern)
        or ((tier_a == "reverse_scan_miner") != (tier_b == "reverse_scan_miner"))
        or (tier_a == "stock_cpu_host_le" and tier_b == "patoshi_custom_cpu")
        or (tier_b == "stock_cpu_host_le" and tier_a == "patoshi_custom_cpu")
    )
    if mismatch:
        return SignalResult(
            name="hardware_generation",
            category="miner_hardware",
            score=18.0,
            weight=1.35,
            confidence="high",
            summary=(
                f"Distinct hardware/endianness regimes ({tier_a} [{p_a['scan_mode']}] "
                f"vs {tier_b} [{p_b['scan_mode']}])."
            ),
            evidence=evidence,
            citations=["gpu_2010_pioneers", "lerner_2020_machine"],
        )

    # Host-LE stock CPU (MSB<16 dominant) vs uniform late-2010 full-range GPU era (MSB<16 near 0%)
    if (
        tier_a == "stock_cpu_host_le"
        and tier_b == "uniform_or_small_sample"
        and (p_b["median_difficulty"] or 0.0) >= 500.0
        and p_b["msb_lt16_rate"] <= 0.15
    ) or (
        tier_b == "stock_cpu_host_le"
        and tier_a == "uniform_or_small_sample"
        and (p_a["median_difficulty"] or 0.0) >= 500.0
        and p_a["msb_lt16_rate"] <= 0.15
    ):
        return SignalResult(
            name="hardware_generation",
            category="miner_hardware",
            score=22.0,
            weight=1.15,
            confidence="medium",
            summary=(
                f"Host little-endian CPU scan ({p_a['msb_lt16_rate']:.0%}/{p_b['msb_lt16_rate']:.0%} MSB<16) "
                "diverges from uniform high-difficulty GPU-era scan."
            ),
            evidence=evidence,
            citations=["gpu_2010_pioneers", "bitmex_2018"],
        )

    if tier_a == tier_b:
        if tier_a in ("reverse_scan_miner", "multithread_split_range", "multi_gpu_farm"):
            return SignalResult(
                name="hardware_generation",
                category="miner_hardware",
                score=82.0,
                weight=1.15,
                confidence="medium",
                summary=f"Both match distinctive hardware scan signature ({tier_a}: {p_a['scan_mode']}).",
                evidence=evidence,
                citations=["gpu_2010_pioneers", "lerner_2020_machine"],
            )
        if tier_a in ("stock_cpu_host_le", "early_gpu_bytereverse", "early_gpu_fast"):
            return SignalResult(
                name="hardware_generation",
                category="miner_hardware",
                score=76.0,
                weight=1.15,
                confidence="medium",
                summary=(
                    f"Both share {tier_a} endianness/traversal profile "
                    f"(MSB<16={p_a['msb_lt16_rate']:.0%}/{p_b['msb_lt16_rate']:.0%}, "
                    f"LSB<16={p_a['lsb_lt16_rate']:.0%}/{p_b['lsb_lt16_rate']:.0%})."
                ),
                evidence=evidence,
                citations=["gpu_2010_pioneers", "lerner_2020_machine"],
            )
        if tier_a == "patoshi_custom_cpu":
            return SignalResult(
                name="hardware_generation",
                category="miner_hardware",
                score=78.0,
                weight=0.6,
                confidence="medium",
                summary="Both match Patoshi-class CPU hardware tier (weighted modestly to avoid nonce double-counting).",
                evidence=evidence,
                citations=["lerner_2020_machine", "gpu_2010_pioneers"],
            )

    return SignalResult(
        name="hardware_generation",
        category="miner_hardware",
        score=52.0,
        weight=0.25,
        confidence="low",
        summary=f"Compatible uniform/generic hardware scan tiers ({tier_a} vs {tier_b}).",
        evidence=evidence,
        citations=["gpu_2010_pioneers"],
    )


def _mardia_watson_wheeler(thetas_a: list[float], thetas_b: list[float], seed: int = 42) -> tuple[float, float]:
    """Non-parametric circular two-sample Mardia-Watson-Wheeler uniform scores test."""
    n_a, n_b = len(thetas_a), len(thetas_b)
    total = n_a + n_b
    pooled = np.asarray(thetas_a + thetas_b, dtype=float)
    ranks = stats.rankdata(pooled, method="average")
    gamma = (2.0 * math.pi * ranks) / total
    cos_g = np.cos(gamma)
    sin_g = np.sin(gamma)
    ca = float(cos_g[:n_a].sum())
    sa = float(sin_g[:n_a].sum())
    cb = float(cos_g[n_a:].sum())
    sb = float(sin_g[n_a:].sum())
    w_stat = 2.0 * (((ca * ca + sa * sa) / n_a) + ((cb * cb + sb * sb) / n_b))

    if min(n_a, n_b) >= 10:
        return w_stat, float(stats.chi2.sf(w_stat, df=2))

    n_perm = 1000
    rng = np.random.default_rng(seed)
    cos_tot = float(cos_g.sum())
    sin_tot = float(sin_g.sum())
    ge = 0
    for _ in range(n_perm):
        idx_a = rng.choice(total, size=n_a, replace=False)
        ca_p = float(cos_g[idx_a].sum())
        sa_p = float(sin_g[idx_a].sum())
        cb_p = cos_tot - ca_p
        sb_p = sin_tot - sa_p
        w_p = 2.0 * (((ca_p * ca_p + sa_p * sa_p) / n_a) + ((cb_p * cb_p + sb_p * sb_p) / n_b))
        if w_p >= w_stat - 1e-12:
            ge += 1
    return w_stat, float((ge + 1) / (n_perm + 1))


def analyze_circadian_sleep(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Compare circular 24h UTC sleep windows, Rayleigh periodicity, and MWW homogeneity (#9)."""
    fp_a = extract_tx_fingerprint(wa.txs, wa.target_id) if not wa.is_block_target else {"outgoing_timestamps": []}
    fp_b = extract_tx_fingerprint(wb.txs, wb.target_id) if not wb.is_block_target else {"outgoing_timestamps": []}

    ch_a_spends: list[int] = list(fp_a.get("outgoing_timestamps") or [])
    ch_b_spends: list[int] = list(fp_b.get("outgoing_timestamps") or [])
    ch_a_restarts = extract_extranonce_restart_timestamps(wa.mined_blocks)
    ch_b_restarts = extract_extranonce_restart_timestamps(wb.mined_blocks)
    ch_a_blocks = [b.timestamp for b in wa.mined_blocks]
    ch_b_blocks = [b.timestamp for b in wb.mined_blocks]

    channel: str | None = None
    ts_a: list[int] = []
    ts_b: list[int] = []
    if len(ch_a_spends) >= 6 and len(ch_b_spends) >= 6:
        channel = "outgoing_spends"
        ts_a, ts_b = ch_a_spends, ch_b_spends
    elif len(ch_a_blocks) >= 8 and len(ch_b_blocks) >= 8:
        channel = "mined_blocks"
        ts_a, ts_b = ch_a_blocks, ch_b_blocks

    evidence: dict[str, Any] = {
        "channel": channel,
        "counts": {
            "spends_a": len(ch_a_spends),
            "spends_b": len(ch_b_spends),
            "restarts_a": len(ch_a_restarts),
            "restarts_b": len(ch_b_restarts),
            "blocks_a": len(ch_a_blocks),
            "blocks_b": len(ch_b_blocks),
        },
    }
    if len(ch_a_spends) >= 6 and channel != "outgoing_spends":
        evidence["single_wallet_spends_a"] = extract_circadian_profile(ch_a_spends)
    if len(ch_b_spends) >= 6 and channel != "outgoing_spends":
        evidence["single_wallet_spends_b"] = extract_circadian_profile(ch_b_spends)
    if len(ch_a_restarts) >= 4:
        evidence["restarts_profile_a"] = extract_circadian_profile(ch_a_restarts)
    if len(ch_b_restarts) >= 4:
        evidence["restarts_profile_b"] = extract_circadian_profile(ch_b_restarts)

    if channel is None:
        return SignalResult(
            name="circadian_sleep",
            category="onchain_graph",
            score=None,
            weight=0.0,
            confidence="low",
            summary="Skipped: requires >=6 outgoing spends or >=8 mined blocks per target for circular circadian tests.",
            evidence=evidence,
            citations=["androulaki_2013", "berens_2009", "mardia_1972", "karaivanov_2020"],
        )

    prof_a = extract_circadian_profile(ts_a)
    prof_b = extract_circadian_profile(ts_b)
    thetas_a = [2.0 * math.pi * ((t % 86_400) / 86_400.0) for t in ts_a]
    thetas_b = [2.0 * math.pi * ((t % 86_400) / 86_400.0) for t in ts_b]
    w_stat, p_mww = _mardia_watson_wheeler(thetas_a, thetas_b)

    s_a = int(prof_a["sleep_6h_start_utc"] or 0)
    s_b = int(prof_b["sleep_6h_start_utc"] or 0)
    win_a = {(s_a + k) % 24 for k in range(6)}
    win_b = {(s_b + k) % 24 for k in range(6)}
    sleep_jaccard = len(win_a & win_b) / len(win_a | win_b)
    mu_a = float(prof_a["mean_utc_hour"] or 0.0)
    mu_b = float(prof_b["mean_utc_hour"] or 0.0)
    delta_phi = min(abs(mu_a - mu_b), 24.0 - abs(mu_a - mu_b))
    p_ray_a = prof_a["p_rayleigh"] if prof_a["p_rayleigh"] is not None else 1.0
    p_ray_b = prof_b["p_rayleigh"] if prof_b["p_rayleigh"] is not None else 1.0

    evidence.update(
        {
            "profile_a": prof_a,
            "profile_b": prof_b,
            "mww_w": round(w_stat, 4),
            "mww_p": round(p_mww, 6),
            "sleep_gap_a_utc": f"{s_a:02d}:00-{(s_a + 6) % 24:02d}:00",
            "sleep_gap_b_utc": f"{s_b:02d}:00-{(s_b + 6) % 24:02d}:00",
            "sleep_jaccard": round(sleep_jaccard, 4),
            "phase_distance_hours": round(delta_phi, 2),
        }
    )

    cites = ["androulaki_2013", "berens_2009", "mardia_1972", "monaco_2015", "karaivanov_2020"]

    if channel == "mined_blocks":
        if p_ray_a >= 0.10 and p_ray_b >= 0.10:
            return SignalResult(
                name="circadian_sleep",
                category="onchain_graph",
                score=52.0,
                weight=0.20,
                confidence="low",
                summary="Both mined block sets show uniform 24/7 rig activity (non-discriminating).",
                evidence=evidence,
                citations=cites,
            )
        if (p_ray_a >= 0.15 and p_ray_b < 0.01) or (p_ray_b >= 0.15 and p_ray_a < 0.01):
            return SignalResult(
                name="circadian_sleep",
                category="onchain_graph",
                score=28.0,
                weight=0.65,
                confidence="low",
                summary="One runs as an unattended 24/7 rig while the other follows a circadian schedule.",
                evidence=evidence,
                citations=cites,
            )

    if p_mww < 0.02 and delta_phi >= 6.5 and sleep_jaccard <= 0.25:
        return SignalResult(
            name="circadian_sleep",
            category="onchain_graph",
            score=26.0,
            weight=0.80,
            confidence="medium",
            summary=(
                f"Antipodal circular circadian schedules on {channel} "
                f"(sleep {evidence['sleep_gap_a_utc']} vs {evidence['sleep_gap_b_utc']}, MWW p={p_mww:.4f})."
            ),
            evidence=evidence,
            citations=cites,
        )

    if ((p_mww >= 0.20 and sleep_jaccard >= 0.50 and delta_phi <= 3.0) or (sleep_jaccard >= 0.65 and delta_phi <= 1.5)) and (
        p_ray_a < 0.05 or p_ray_b < 0.05
    ):
        sat_note = ""
        if (prof_a.get("satoshi_05_11_binom_p") or 1.0) < 0.05 and (prof_b.get("satoshi_05_11_binom_p") or 1.0) < 0.05:
            sat_note = "; both match 05:00-11:00 UTC quiet benchmark"
        return SignalResult(
            name="circadian_sleep",
            category="onchain_graph",
            score=72.0,
            weight=0.80,
            confidence="medium",
            summary=(
                f"Aligned circadian activity and sleep gap on {channel} "
                f"({evidence['sleep_gap_a_utc']} vs {evidence['sleep_gap_b_utc']}, "
                f"MWW p={p_mww:.3f}{sat_note})."
            ),
            evidence=evidence,
            citations=cites,
        )

    if p_mww >= 0.10 and delta_phi <= 4.5:
        return SignalResult(
            name="circadian_sleep",
            category="onchain_graph",
            score=60.0,
            weight=0.45,
            confidence="low",
            summary=(
                f"Compatible circular activity window on {channel} "
                f"(mean delta={delta_phi:.1f}h, MWW p={p_mww:.3f}; shared timezones are non-unique)."
            ),
            evidence=evidence,
            citations=cites,
        )

    return SignalResult(
        name="circadian_sleep",
        category="onchain_graph",
        score=45.0,
        weight=0.30,
        confidence="low",
        summary=f"Ambiguous circular circadian alignment on {channel} (MWW p={p_mww:.3f}, delta={delta_phi:.1f}h).",
        evidence=evidence,
        citations=cites,
    )


def _reconstruct_fwd_chain(fwd_map: dict[str, dict[str, Any]], root_addr: str, target_addr: str) -> list[str]:
    chain = [target_addr]
    cur = target_addr
    seen = {target_addr}
    for _ in range(6):
        node = fwd_map.get(cur)
        if not node:
            break
        parent = str(node.get("parent") or "")
        if not parent or parent in seen:
            break
        chain.append(parent)
        seen.add(parent)
        if parent == root_addr:
            break
        cur = parent
    chain.reverse()
    return chain


def _reconstruct_bwd_chain(bwd_map: dict[str, dict[str, Any]], start_addr: str, root_addr: str) -> list[str]:
    chain = [start_addr]
    cur = start_addr
    seen = {start_addr}
    for _ in range(6):
        node = bwd_map.get(cur)
        if not node:
            break
        child = str(node.get("child") or "")
        if not child or child in seen:
            break
        chain.append(child)
        seen.add(child)
        if child == root_addr:
            break
        cur = child
    return chain


def analyze_peel_chain_2hop(wa: WalletProfile, wb: WalletProfile) -> SignalResult:
    """Detect guarded 2-hop peel-chains plus bidirectional K-hop (3-4 hop) meet-in-the-middle links."""
    raw_a = wa.hop1_profiles or {}
    raw_b = wb.hop1_profiles or {}
    graph_a = wa.hop_graph or {}
    graph_b = wb.hop_graph or {}
    if not raw_a and not raw_b and not graph_a and not graph_b:
        return SignalResult(
            name="peel_chain_2hop",
            category="onchain_graph",
            score=None,
            weight=0.0,
            confidence="low",
            summary=(
                "Skipped: multi-hop peel-chain/bidirectional tracing not enabled "
                "(run with --trace-hops 2..4 / --deep) or no eligible outputs."
            ),
        )

    non_hub_a = {k: v for k, v in raw_a.items() if not v.get("hub_blocked")}
    non_hub_b = {k: v for k, v in raw_b.items() if not v.get("hub_blocked")}
    hubs_blocked_a = [k for k, v in raw_a.items() if v.get("hub_blocked")]
    hubs_blocked_b = [k for k, v in raw_b.items() if v.get("hub_blocked")]

    fwd_raw_a = graph_a.get("forward") or {}
    fwd_raw_b = graph_b.get("forward") or {}
    bwd_raw_a = graph_a.get("backward") or {}
    bwd_raw_b = graph_b.get("backward") or {}

    fwd_a = {k: v for k, v in fwd_raw_a.items() if not v.get("hub_blocked")}
    fwd_b = {k: v for k, v in fwd_raw_b.items() if not v.get("hub_blocked")}
    bwd_a = {k: v for k, v in bwd_raw_a.items() if not v.get("hub_blocked")}
    bwd_b = {k: v for k, v in bwd_raw_b.items() if not v.get("hub_blocked")}

    for k, v in list(fwd_raw_a.items()) + list(bwd_raw_a.items()):
        if v.get("hub_blocked") and k not in hubs_blocked_a:
            hubs_blocked_a.append(k)
    for k, v in list(fwd_raw_b.items()) + list(bwd_raw_b.items()):
        if v.get("hub_blocked") and k not in hubs_blocked_b:
            hubs_blocked_b.append(k)

    dust_rescued_hubs = sorted(
        {
            k
            for mapping in (raw_a, raw_b, fwd_raw_a, fwd_raw_b, bwd_raw_a, bwd_raw_b)
            for k, v in mapping.items()
            if v.get("dust_rescued")
        }
    )

    txids_a = {tx["txid"] for info in non_hub_a.values() for tx in (info.get("outgoing_txs") or []) if tx.get("txid")}
    txids_b = {tx["txid"] for info in non_hub_b.values() for tx in (info.get("outgoing_txs") or []) if tx.get("txid")}
    shared_hop2_txs = sorted(txids_a & txids_b)

    cioh_matches: list[str] = list(shared_hop2_txs)
    for info in non_hub_a.values():
        for tx in info.get("outgoing_txs") or []:
            co = set(tx.get("co_inputs") or [])
            if co & ({wb.target_id} | set(non_hub_b.keys())):
                if tx.get("txid") and tx["txid"] not in cioh_matches:
                    cioh_matches.append(tx["txid"])
    for info in non_hub_b.values():
        for tx in info.get("outgoing_txs") or []:
            co = set(tx.get("co_inputs") or [])
            if co & ({wa.target_id} | set(non_hub_a.keys())):
                if tx.get("txid") and tx["txid"] not in cioh_matches:
                    cioh_matches.append(tx["txid"])

    dests_a: set[str] = set()
    dest_counts_a: dict[str, int] = {}
    tpls_a: set[tuple[int, bool, bool]] = set()
    peels_a = 0
    for info in non_hub_a.values():
        dest_counts_a.update(info.get("dest_tx_counts") or {})
        for tx in info.get("outgoing_txs") or []:
            dests_a.update(tx.get("destinations") or [])
            if tx.get("is_peel_step"):
                peels_a += 1
                tpls_a.add((int(tx.get("version") or 1), bool(tx.get("rbf")), bool(tx.get("locktime_nonzero"))))

    dests_b: set[str] = set()
    dest_counts_b: dict[str, int] = {}
    tpls_b: set[tuple[int, bool, bool]] = set()
    peels_b = 0
    for info in non_hub_b.values():
        dest_counts_b.update(info.get("dest_tx_counts") or {})
        for tx in info.get("outgoing_txs") or []:
            dests_b.update(tx.get("destinations") or [])
            if tx.get("is_peel_step"):
                peels_b += 1
                tpls_b.add((int(tx.get("version") or 1), bool(tx.get("rbf")), bool(tx.get("locktime_nonzero"))))

    direct_hop1 = sorted((dests_a & ({wb.target_id} | set(non_hub_b.keys()))) | (dests_b & ({wa.target_id} | set(non_hub_a.keys()))))

    low_deg_sinks: list[str] = []
    hub_sinks_excluded: list[str] = []
    for sink in sorted((dests_a & dests_b) - {wa.target_id, wb.target_id}):
        cnt_a = dest_counts_a.get(sink)
        cnt_b = dest_counts_b.get(sink)
        if (cnt_a is not None and cnt_a > 20) or (cnt_b is not None and cnt_b > 20):
            hub_sinks_excluded.append(sink)
        else:
            low_deg_sinks.append(sink)

    # K-hop bidirectional meet-in-the-middle intersections across non-hub nodes
    multihop_path_tuples: list[tuple[int, str]] = []
    max_budget = max(int(graph_a.get("trace_hops") or 2), int(graph_b.get("trace_hops") or 2), 2)

    if wb.target_id in fwd_a:
        chain = _reconstruct_fwd_chain(fwd_a, wa.target_id, wb.target_id)
        hops = len(chain) - 1
        if 1 <= hops <= max_budget:
            multihop_path_tuples.append((hops, " -> ".join(chain)))
    if wa.target_id in fwd_b:
        chain = _reconstruct_fwd_chain(fwd_b, wb.target_id, wa.target_id)
        hops = len(chain) - 1
        if 1 <= hops <= max_budget:
            multihop_path_tuples.append((hops, " -> ".join(chain)))

    for mid in sorted((set(fwd_a) & set(bwd_b)) - {wa.target_id, wb.target_id}):
        hops = int(fwd_a[mid]["depth"]) + int(bwd_b[mid]["depth"])
        if hops <= max_budget:
            chain = (
                _reconstruct_fwd_chain(fwd_a, wa.target_id, mid)
                + _reconstruct_bwd_chain(bwd_b, mid, wb.target_id)[1:]
            )
            multihop_path_tuples.append((hops, " -> ".join(chain)))
    for mid in sorted((set(fwd_b) & set(bwd_a)) - {wa.target_id, wb.target_id}):
        hops = int(fwd_b[mid]["depth"]) + int(bwd_a[mid]["depth"])
        if hops <= max_budget:
            chain = (
                _reconstruct_fwd_chain(fwd_b, wb.target_id, mid)
                + _reconstruct_bwd_chain(bwd_a, mid, wa.target_id)[1:]
            )
            multihop_path_tuples.append((hops, " -> ".join(chain)))

    multihop_path_tuples.sort(key=lambda item: (item[0], item[1]))
    seen_path_strs: set[str] = set()
    unique_paths: list[tuple[int, str]] = []
    for h_cnt, p_str in multihop_path_tuples:
        if p_str not in seen_path_strs:
            seen_path_strs.add(p_str)
            unique_paths.append((h_cnt, p_str))

    multihop_fwd_conv: list[str] = []
    for sink in sorted((set(fwd_a) & set(fwd_b)) - {wa.target_id, wb.target_id}):
        hops = int(fwd_a[sink]["depth"]) + int(fwd_b[sink]["depth"])
        if hops <= max_budget:
            multihop_fwd_conv.append(f"{sink} ({hops} total hops)")

    multihop_bwd_ancestors: list[str] = []
    for root in sorted((set(bwd_a) & set(bwd_b)) - {wa.target_id, wb.target_id}):
        hops = int(bwd_a[root]["depth"]) + int(bwd_b[root]["depth"])
        if hops <= max_budget:
            multihop_bwd_ancestors.append(f"{root} ({hops} total hops)")

    evidence: dict[str, Any] = {
        "hop1_traced_a": len(non_hub_a),
        "hop1_traced_b": len(non_hub_b),
        "hubs_blocked_a": hubs_blocked_a[:5],
        "hubs_blocked_b": hubs_blocked_b[:5],
        "dust_rescued_hubs": dust_rescued_hubs[:5],
        "cioh_2hop_matches": cioh_matches[:5],
        "direct_hop1_transfers": direct_hop1[:5],
        "shared_2hop_sinks": low_deg_sinks[:5],
        "hub_sinks_excluded": hub_sinks_excluded[:5],
        "peel_steps": [peels_a, peels_b],
        "multihop_paths": [f"{h}h: {p}" for h, p in unique_paths[:5]],
        "multihop_forward_convergence": multihop_fwd_conv[:5],
        "multihop_shared_ancestors": multihop_bwd_ancestors[:5],
    }

    cites = ["kappos_2022", "moser_2022", "meiklejohn_2013"]

    if cioh_matches:
        return SignalResult(
            name="peel_chain_2hop",
            category="onchain_graph",
            score=88.0,
            weight=2.4,
            confidence="high",
            summary=f"2-hop findNext2 CIOH convergence across non-hub Hop-1 addresses ({len(cioh_matches)} tx).",
            evidence=evidence,
            citations=cites,
        )

    if direct_hop1:
        return SignalResult(
            name="peel_chain_2hop",
            category="onchain_graph",
            score=80.0,
            weight=1.9,
            confidence="medium",
            summary=f"Hop-1 guarded change/sweep links directly to partner target/Hop-1 address ({len(direct_hop1)}).",
            evidence=evidence,
            citations=cites,
        )

    if low_deg_sinks:
        tpl_match = bool(tpls_a and tpls_b and (tpls_a & tpls_b))
        score = 82.0 if tpl_match else 80.0
        return SignalResult(
            name="peel_chain_2hop",
            category="onchain_graph",
            score=score,
            weight=2.0,
            confidence="medium",
            summary=f"Both Hop-1 chains sweep into {len(low_deg_sinks)} shared low-degree (<=20 tx) sink(s).",
            evidence=evidence,
            citations=cites,
        )

    if unique_paths:
        min_hops, best_path = unique_paths[0]
        score = 82.0 if min_hops <= 3 else 78.0
        weight = 2.1 if min_hops <= 3 else 1.8
        return SignalResult(
            name="peel_chain_2hop",
            category="onchain_graph",
            score=score,
            weight=weight,
            confidence="medium",
            summary=f"Bidirectional {min_hops}-hop meet-in-the-middle transfer path across non-hub addresses ({best_path}).",
            evidence=evidence,
            citations=cites,
        )

    if multihop_fwd_conv:
        return SignalResult(
            name="peel_chain_2hop",
            category="onchain_graph",
            score=80.0,
            weight=1.9,
            confidence="medium",
            summary=(
                f"Multi-hop forward trace converges into {len(multihop_fwd_conv)} shared low-degree "
                f"sink(s): {multihop_fwd_conv[0]}."
            ),
            evidence=evidence,
            citations=cites,
        )

    if multihop_bwd_ancestors:
        return SignalResult(
            name="peel_chain_2hop",
            category="onchain_graph",
            score=68.0,
            weight=1.3,
            confidence="low",
            summary=(
                f"Multi-hop backward trace found {len(multihop_bwd_ancestors)} shared funding ancestor(s) "
                f"({multihop_bwd_ancestors[0]}; could be a shared pool or exchange payout source)."
            ),
            evidence=evidence,
            citations=cites,
        )

    if peels_a >= 1 and peels_b >= 1:
        if tpls_a & tpls_b:
            return SignalResult(
                name="peel_chain_2hop",
                category="onchain_graph",
                score=62.0,
                weight=0.45,
                confidence="low",
                summary="Both exhibit Hop-2 peel steps with matching tx version/RBF/locktime templates.",
                evidence=evidence,
                citations=cites,
            )
        return SignalResult(
            name="peel_chain_2hop",
            category="onchain_graph",
            score=35.0,
            weight=0.45,
            confidence="low",
            summary="Divergent Hop-2 peel-chain transaction templates.",
            evidence=evidence,
            citations=cites,
        )

    hub_note = (
        f" (blocked {len(hubs_blocked_a) + len(hubs_blocked_b)} Hop-1 hub(s), "
        f"{len(hub_sinks_excluded)} Hop-2 hub sink(s))"
        if (hubs_blocked_a or hubs_blocked_b or hub_sinks_excluded)
        else ""
    )
    return SignalResult(
        name="peel_chain_2hop",
        category="onchain_graph",
        score=None,
        weight=0.0,
        confidence="low",
        summary=f"Traced {len(non_hub_a)}/{len(non_hub_b)} non-hub Hop-1 addresses{hub_note}; no multi-hop convergence.",
        evidence=evidence,
        citations=cites,
    )


ALL_ANALYZERS = [
    analyze_nonce_patterns,
    analyze_nonce_nibbles,
    analyze_hardware_generation,
    analyze_extranonce_continuity,
    analyze_neighbor_ransac_cloud,
    analyze_version_rolling,
    analyze_coinbase_structure,
    analyze_coinbase_outputs,
    analyze_clock_skew_and_era,
    analyze_block_time_differences,
    analyze_block_policy,
    analyze_onchain_graph,
    analyze_peel_chain_2hop,
    analyze_ecdsa_signatures,
    analyze_dormant_awakening,
    analyze_crosschain_fork_reuse,
    analyze_circadian_sleep,
    analyze_tx_behavior,
]
