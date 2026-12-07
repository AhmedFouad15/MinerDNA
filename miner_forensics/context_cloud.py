"""Piecewise linear RANSAC decomposition of pre-BIP34 coinbase extraNonce trajectories."""

from __future__ import annotations

import math
from typing import Any

import numpy as np
from scipy import stats

from miner_forensics.extractor import BIP34_ACTIVATION_HEIGHT, fit_clock_drift_ppm, is_patoshi_lsb
from miner_forensics.models import BlockRecord

SECONDS_PER_DAY = 86_400


def fit_ransac_extranonce_tracks(
    blocks: list[BlockRecord],
    residual_tol: float = 5.0,
    min_inliers: int = 4,
    max_tracks: int = 10,
) -> list[dict[str, Any]]:
    """
    Recover continuous CPU/rig extraNonce tracks across neighboring pre-BIP34 blocks.

    Even when two wallets each mined only 1 block, placing both blocks inside the same
    neighboring-block linear slope cluster (inliers >= 4, R^2 >= 0.85) links them to
    the same continuous mining run — including for non-Patoshi 2009-2010 miners.
    """
    by_height: dict[int, BlockRecord] = {}
    all_ts_by_height: dict[int, int] = {}
    for blk in blocks:
        all_ts_by_height[blk.height] = blk.timestamp
        if blk.height < BIP34_ACTIVATION_HEIGHT and blk.coinbase.extra_nonce_int is not None:
            by_height[blk.height] = blk

    remaining = sorted(by_height.values(), key=lambda b: (b.timestamp, b.height))
    if len(remaining) < min_inliers:
        return []

    tracks: list[dict[str, Any]] = []

    while len(remaining) >= min_inliers and len(tracks) < max_tracks:
        n_rem = len(remaining)
        best_inliers: list[BlockRecord] = []
        best_mae = float("inf")

        for i in range(n_rem):
            bi = remaining[i]
            ti = bi.timestamp
            eni = bi.coinbase.extra_nonce_int or 0
            for j in range(i + 1, n_rem):
                bj = remaining[j]
                dt = bj.timestamp - ti
                if dt <= 0:
                    continue
                if dt > 14 * SECONDS_PER_DAY:
                    break
                enj = bj.coinbase.extra_nonce_int or 0
                den = enj - eni
                if den < 0:
                    continue
                implied_mhs = (max(0.5, float(den)) / dt) * (2**32) / 1e6
                if not (0.05 <= implied_mhs <= 2000.0):
                    continue

                slope = den / dt
                tol = max(residual_tol, min(35.0, 0.04 * max(1, den)))

                raw_hits: list[tuple[int, BlockRecord, float]] = []
                for idx, bk in enumerate(remaining):
                    pred = eni + slope * (bk.timestamp - ti)
                    err = abs((bk.coinbase.extra_nonce_int or 0) - pred)
                    if err <= tol:
                        raw_hits.append((idx, bk, err))

                if len(raw_hits) < min_inliers:
                    continue

                # Keep contiguous monotonic run around (bi, bj) so reboot resets split cleanly
                anchor_pos = next((pos for pos, (_, b, _) in enumerate(raw_hits) if b.height == bi.height), 0)
                run = [raw_hits[anchor_pos]]
                # Walk forward
                for pos in range(anchor_pos + 1, len(raw_hits)):
                    prev_b = run[-1][1]
                    cur_b = raw_hits[pos][1]
                    prev_en = prev_b.coinbase.extra_nonce_int or 0
                    cur_en = cur_b.coinbase.extra_nonce_int or 0
                    if cur_en < prev_en - residual_tol or (cur_b.timestamp - prev_b.timestamp) > 3 * SECONDS_PER_DAY:
                        break
                    run.append(raw_hits[pos])
                # Walk backward
                for pos in range(anchor_pos - 1, -1, -1):
                    next_b = run[0][1]
                    cur_b = raw_hits[pos][1]
                    next_en = next_b.coinbase.extra_nonce_int or 0
                    cur_en = cur_b.coinbase.extra_nonce_int or 0
                    if cur_en > next_en + residual_tol or (next_b.timestamp - cur_b.timestamp) > 3 * SECONDS_PER_DAY:
                        break
                    run.insert(0, raw_hits[pos])

                if len(run) < min_inliers:
                    continue

                mae = sum(item[2] for item in run) / len(run)
                if len(run) > len(best_inliers) or (len(run) == len(best_inliers) and mae < best_mae):
                    best_inliers = [item[1] for item in run]
                    best_mae = mae

        if len(best_inliers) < min_inliers:
            break

        t0 = best_inliers[0].timestamp
        t_arr = np.array([b.timestamp - t0 for b in best_inliers], dtype=float)
        en_arr = np.array([b.coinbase.extra_nonce_int for b in best_inliers], dtype=float)
        if np.ptp(t_arr) <= 0:
            break

        reg = stats.linregress(t_arr, en_arr)
        r2 = float(reg.rvalue ** 2) if not math.isnan(reg.rvalue) else 0.0
        slope_fit = float(reg.slope)
        if slope_fit < 0 or r2 < 0.85:
            # Remove anchor start block to avoid infinite loop on degenerate subset
            remaining = [b for b in remaining if b.height != best_inliers[0].height]
            continue

        est_mhs = max(0.0, slope_fit * (2**32) / 1e6)
        by_h = sorted(best_inliers, key=lambda b: b.height)
        heights = [b.height for b in by_h]
        pat_frac = sum(1 for b in by_h if is_patoshi_lsb(b.nonce)) / len(by_h)
        lsbs = [int(b.nonce & 0xFF) for b in by_h]
        msbs = [int((b.nonce >> 24) & 0xFF) for b in by_h]
        skews = [int(b.timestamp - b.mediantime) for b in by_h]
        timestamps = [int(b.timestamp) for b in by_h]

        inversions = 0
        pos_deltas: list[int] = []
        for prev_b, cur_b in zip(by_h, by_h[1:]):
            dt_h = cur_b.timestamp - prev_b.timestamp
            if dt_h < 0:
                inversions += 1
            elif dt_h > 0:
                pos_deltas.append(dt_h)

        low_msb_rate = sum(1 for m in msbs if m < 16) / len(msbs)
        low_lsb_rate = sum(1 for lb in lsbs if lb < 16) / len(lsbs)
        if pat_frac >= 0.75:
            hw_regime = "patoshi_lsb"
        elif low_msb_rate >= 0.55 and low_lsb_rate < 0.35:
            hw_regime = "host_le_cpu"
        elif low_lsb_rate >= 0.55 and low_msb_rate < 0.35:
            hw_regime = "bytereverse_gpu"
        else:
            hw_regime = "uniform"

        used = set(heights)
        ext_neighbor_ts = {h: ts for h, ts in all_ts_by_height.items() if h not in used}
        rtc_clock_profile = fit_clock_drift_ppm(by_h, ext_neighbor_ts)

        tracks.append(
            {
                "track_id": len(tracks) + 1,
                "heights": heights,
                "height_range": [heights[0], heights[-1]],
                "time_range": [min(timestamps), max(timestamps)],
                "inlier_count": len(by_h),
                "slope": round(slope_fit, 6),
                "r2": round(r2, 4),
                "estimated_hashrate_mhs": round(est_mhs, 3),
                "patoshi_frac": round(pat_frac, 4),
                "hw_regime": hw_regime,
                "median_clock_skew_sec": round(float(np.median(skews)), 1),
                "inversion_count": inversions,
                "min_interblock_delta_sec": min(pos_deltas) if pos_deltas else None,
                "nonce_lsbs": lsbs,
                "nonce_msbs": msbs,
                "clock_skews": skews,
                "timestamps": timestamps,
                "rtc_clock_profile": rtc_clock_profile,
            }
        )

        remaining = [b for b in remaining if b.height not in used]

    return tracks


def _circular_hour_stats(timestamps: list[int]) -> tuple[float | None, float]:
    """Return (mean_utc_hour, resultant_length_R) for circular 24-hour activity."""
    if len(timestamps) < 4:
        return None, 0.0
    angles = np.array([((ts % SECONDS_PER_DAY) / SECONDS_PER_DAY) * 2.0 * math.pi for ts in timestamps], dtype=float)
    c_bar = float(np.mean(np.cos(angles)))
    s_bar = float(np.mean(np.sin(angles)))
    r_len = math.hypot(c_bar, s_bar)
    ang = math.atan2(s_bar, c_bar) % (2.0 * math.pi)
    return (ang / (2.0 * math.pi)) * 24.0, r_len


def compare_track_cohorts(track_a: dict[str, Any], track_b: dict[str, Any]) -> dict[str, Any]:
    """
    Compare two non-overlapping RANSAC extraNonce tracks across reboots (Track-Level Cohort Expansion).

    Turns two N=1 single-block wallets into N=inliers_a vs N=inliers_b cohorts, comparing
    physical hashrate, hardware nonce regime/KS distributions, NTP clock skew, and circadian phase.
    """
    mh_a = float(track_a.get("estimated_hashrate_mhs") or 0.0)
    mh_b = float(track_b.get("estimated_hashrate_mhs") or 0.0)
    hr_ratio = (max(mh_a, mh_b) / max(0.01, min(mh_a, mh_b))) if (mh_a > 0 and mh_b > 0) else None

    tr_a = track_a.get("time_range") or [0, 0]
    tr_b = track_b.get("time_range") or [0, 0]
    gap_sec = max(0, max(tr_a[0], tr_b[0]) - min(tr_a[1], tr_b[1]))
    gap_days = gap_sec / SECONDS_PER_DAY

    pat_a = float(track_a.get("patoshi_frac") or 0.0)
    pat_b = float(track_b.get("patoshi_frac") or 0.0)
    reg_a = str(track_a.get("hw_regime") or "uniform")
    reg_b = str(track_b.get("hw_regime") or "uniform")

    lsbs_a = list(track_a.get("nonce_lsbs") or [])
    lsbs_b = list(track_b.get("nonce_lsbs") or [])
    msbs_a = list(track_a.get("nonce_msbs") or [])
    msbs_b = list(track_b.get("nonce_msbs") or [])
    skews_a = list(track_a.get("clock_skews") or [])
    skews_b = list(track_b.get("clock_skews") or [])
    ts_a = list(track_a.get("timestamps") or [])
    ts_b = list(track_b.get("timestamps") or [])

    lsb_ks_p: float | None = None
    msb_ks_p: float | None = None
    if len(lsbs_a) >= 4 and len(lsbs_b) >= 4:
        lsb_ks_p = float(stats.ks_2samp(lsbs_a, lsbs_b).pvalue)
        msb_ks_p = float(stats.ks_2samp(msbs_a, msbs_b).pvalue)

    med_skew_a = float(track_a.get("median_clock_skew_sec") or 0.0)
    med_skew_b = float(track_b.get("median_clock_skew_sec") or 0.0)
    skew_diff = abs(med_skew_a - med_skew_b)
    skew_mw_p: float | None = None
    if len(skews_a) >= 4 and len(skews_b) >= 4:
        try:
            skew_mw_p = float(stats.mannwhitneyu(skews_a, skews_b, alternative="two-sided").pvalue)
        except ValueError:
            skew_mw_p = 1.0

    hr_a, r_a = _circular_hour_stats(ts_a)
    hr_b, r_b = _circular_hour_stats(ts_b)
    circ_diff_h: float | None = None
    if hr_a is not None and hr_b is not None:
        raw_d = abs(hr_a - hr_b)
        circ_diff_h = min(raw_d, 24.0 - raw_d)

    evidence: dict[str, Any] = {
        "cohort_expanded": True,
        "inliers_a": int(track_a.get("inlier_count") or 0),
        "inliers_b": int(track_b.get("inlier_count") or 0),
        "track_a_range": track_a.get("height_range"),
        "track_b_range": track_b.get("height_range"),
        "gap_days": round(gap_days, 1),
        "hashrate_mhs_a": round(mh_a, 3),
        "hashrate_mhs_b": round(mh_b, 3),
        "hashrate_ratio": round(hr_ratio, 3) if hr_ratio is not None else None,
        "hw_regime_a": reg_a,
        "hw_regime_b": reg_b,
        "patoshi_frac_a": round(pat_a, 3),
        "patoshi_frac_b": round(pat_b, 3),
        "lsb_ks_p": round(lsb_ks_p, 4) if lsb_ks_p is not None else None,
        "msb_ks_p": round(msb_ks_p, 4) if msb_ks_p is not None else None,
        "median_clock_skew_a_sec": round(med_skew_a, 1),
        "median_clock_skew_b_sec": round(med_skew_b, 1),
        "clock_skew_mw_p": round(skew_mw_p, 4) if skew_mw_p is not None else None,
        "circadian_phase_diff_hours": round(circ_diff_h, 2) if circ_diff_h is not None else None,
    }

    # Hard hardware contradictions across expanded cohorts
    if (pat_a >= 0.75 and pat_b <= 0.35) or (pat_b >= 0.75 and pat_a <= 0.35):
        return {
            "score": 12.0,
            "weight": 2.1,
            "confidence": "high",
            "summary": (
                f"Track-level cohort expansion ({evidence['inliers_a']} vs {evidence['inliers_b']} sibling blocks) "
                f"contradicts same-miner link: Patoshi cohort ({pat_a:.0%}) vs non-Patoshi cohort ({pat_b:.0%})."
            ),
            "evidence": evidence,
        }

    distinct_hw_pair = {reg_a, reg_b}
    if distinct_hw_pair == {"host_le_cpu", "bytereverse_gpu"}:
        return {
            "score": 16.0,
            "weight": 1.9,
            "confidence": "high",
            "summary": (
                f"Track-level cohort expansion ({evidence['inliers_a']} vs {evidence['inliers_b']} blocks) "
                f"separates {reg_a} from {reg_b} hardware across reboots."
            ),
            "evidence": evidence,
        }

    if gap_days > 365.0:
        return {
            "score": 32.0,
            "weight": 0.75,
            "confidence": "low",
            "summary": (
                f"Expanded RANSAC tracks are separated by {gap_days:.0f} days "
                f"(~{mh_a:.2f} vs ~{mh_b:.2f} MH/s); too far apart to link across reboots."
            ),
            "evidence": evidence,
        }

    # Composite multi-axis cohort score
    pts = 50.0
    reasons: list[str] = []

    if hr_ratio is not None:
        if hr_ratio <= 1.35:
            pts += 16.0
            reasons.append(f"matching rig hashrate (~{mh_a:.2f} vs ~{mh_b:.2f} MH/s)")
        elif hr_ratio <= 1.85:
            pts += 6.0
            reasons.append(f"compatible hashrate (~{mh_a:.2f} vs ~{mh_b:.2f} MH/s)")
        elif hr_ratio >= 3.2:
            pts -= 24.0
            reasons.append(f"divergent hashrate tier (~{mh_a:.2f} vs ~{mh_b:.2f} MH/s)")
        else:
            pts -= 8.0

    if reg_a == reg_b and reg_a in ("patoshi_lsb", "host_le_cpu", "bytereverse_gpu"):
        pts += 14.0 if reg_a == "patoshi_lsb" else 10.0
        reasons.append(f"same cohort hardware signature ({reg_a})")
    elif lsb_ks_p is not None and msb_ks_p is not None:
        if min(lsb_ks_p, msb_ks_p) < 0.02:
            pts -= 18.0
            reasons.append(f"divergent cohort nonce distribution (KS p={min(lsb_ks_p, msb_ks_p):.3f})")
        elif min(lsb_ks_p, msb_ks_p) >= 0.2:
            pts += 4.0

    if skew_mw_p is not None and skew_mw_p < 0.02 and skew_diff > 500:
        pts -= 14.0
        reasons.append(f"divergent cohort clock skew ({med_skew_a:.0f}s vs {med_skew_b:.0f}s)")
    elif skew_diff <= 180 and len(skews_a) >= 4 and len(skews_b) >= 4:
        pts += 8.0
        reasons.append(f"aligned cohort clock offset ({med_skew_a:.0f}s vs {med_skew_b:.0f}s)")

    # Unsynced RTC crystal-clock drift extrapolation across rebooted tracks (outlier-only; silent for NTP-synced PCs)
    rtc_a = track_a.get("rtc_clock_profile") or {}
    rtc_b = track_b.get("rtc_clock_profile") or {}
    if (
        (rtc_a.get("significant_clock_signal") or rtc_b.get("significant_clock_signal"))
        and int(rtc_a.get("n_bracketed") or 0) >= 4
        and int(rtc_b.get("n_bracketed") or 0) >= 4
        and gap_days <= 90.0
    ):
        med_r_a = rtc_a.get("median_residual_sec")
        med_r_b = rtc_b.get("median_residual_sec")
        if med_r_a is not None and med_r_b is not None:
            # Extrapolate chronologically earlier track's fitted RTC line to the later track's midpoint
            earlier, later = (rtc_a, rtc_b) if (tr_a[0] <= tr_b[0]) else (rtc_b, rtc_a)
            earlier_tr, later_tr = (tr_a, tr_b) if (tr_a[0] <= tr_b[0]) else (tr_b, tr_a)
            t_mid_later = 0.5 * (later_tr[0] + later_tr[1])
            t0_e = earlier.get("t0") if earlier.get("t0") is not None else earlier_tr[0]
            intercept_e = float(earlier.get("intercept_sec") if earlier.get("intercept_sec") is not None else earlier["median_residual_sec"])
            ppm_e = earlier.get("drift_ppm")
            obs_later = float(later["median_residual_sec"])
            if ppm_e is not None:
                pred_later = intercept_e + (float(ppm_e) * 1e-6) * (t_mid_later - float(t0_e))
            else:
                pred_later = float(earlier["median_residual_sec"])
            err_sec = abs(pred_later - obs_later)
            tol_sec = max(180.0, 0.30 * max(abs(pred_later), abs(obs_later)))
            evidence["rtc_clock_a"] = {
                "median_residual_sec": med_r_a,
                "drift_ppm": rtc_a.get("drift_ppm"),
                "mad_sec": rtc_a.get("mad_sec"),
            }
            evidence["rtc_clock_b"] = {
                "median_residual_sec": med_r_b,
                "drift_ppm": rtc_b.get("drift_ppm"),
                "mad_sec": rtc_b.get("mad_sec"),
            }
            evidence["rtc_predicted_later_sec"] = round(pred_later, 1)
            evidence["rtc_extrapolation_err_sec"] = round(err_sec, 1)

            same_sign_outlier = (pred_later * obs_later > 0) and (abs(obs_later) >= 280.0)
            if same_sign_outlier and err_sec <= tol_sec:
                pts += 12.0
                evidence["rtc_drift_match"] = True
                ppm_txt = f" at {ppm_e:+.0f} ppm" if ppm_e is not None else ""
                reasons.append(f"matching unsynced RTC clock/drift (pred {pred_later:+.0f}s vs obs {obs_later:+.0f}s{ppm_txt})")
            elif err_sec >= 540.0 and (abs(float(med_r_a)) >= 600.0 or abs(float(med_r_b)) >= 600.0):
                pts -= 16.0
                evidence["rtc_drift_match"] = False
                reasons.append(f"contradictory unsynced RTC clock offset ({float(med_r_a):+.0f}s vs {float(med_r_b):+.0f}s)")

    if circ_diff_h is not None and len(ts_a) >= 6 and len(ts_b) >= 6 and r_a >= 0.35 and r_b >= 0.35:
        if circ_diff_h <= 3.0:
            pts += 6.0
            reasons.append(f"aligned circadian phase ({circ_diff_h:.1f}h delta)")
        elif circ_diff_h >= 7.5:
            pts -= 10.0
            reasons.append(f"opposite circadian phase ({circ_diff_h:.1f}h delta)")

    score = round(max(12.0, min(84.0, pts)), 1)
    min_n = min(evidence["inliers_a"], evidence["inliers_b"])
    if score >= 74.0 and min_n >= 6 and (hr_ratio is not None and hr_ratio <= 1.45):
        weight = 1.85
        conf = "medium"
    elif score <= 28.0 and min_n >= 5:
        weight = 1.65
        conf = "medium"
    else:
        weight = 1.05
        conf = "low"

    detail = "; ".join(reasons) if reasons else f"~{mh_a:.2f} vs ~{mh_b:.2f} MH/s"
    return {
        "score": score,
        "weight": weight,
        "confidence": conf,
        "summary": (
            f"Track-level cohort expansion ({evidence['inliers_a']} vs {evidence['inliers_b']} sibling blocks, "
            f"{gap_days:.1f}d apart): {detail}."
        ),
        "evidence": evidence,
    }
