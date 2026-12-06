"""Piecewise linear RANSAC decomposition of pre-BIP34 coinbase extraNonce trajectories."""

from __future__ import annotations

import math
from typing import Any

import numpy as np
from scipy import stats

from miner_forensics.extractor import BIP34_ACTIVATION_HEIGHT, is_patoshi_lsb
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
    for blk in blocks:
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
        heights = sorted(b.height for b in best_inliers)
        pat_frac = sum(1 for b in best_inliers if is_patoshi_lsb(b.nonce)) / len(best_inliers)
        tracks.append(
            {
                "track_id": len(tracks) + 1,
                "heights": heights,
                "height_range": [heights[0], heights[-1]],
                "inlier_count": len(best_inliers),
                "slope": round(slope_fit, 6),
                "r2": round(r2, 4),
                "estimated_hashrate_mhs": round(est_mhs, 3),
                "patoshi_frac": round(pat_frac, 4),
            }
        )

        used = set(heights)
        remaining = [b for b in remaining if b.height not in used]

    return tracks
