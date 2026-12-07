---
description: Temporal and circular statistics forensics — multi-year era guards, MTP clock skew, single-clock inversions, consecutive bursts, and 24-hour circadian sleep tests.
icon: clock
---

# Layer 3: Inter-Block Timing, Clock Skew & Circadian Rhythms

Layer 3 extracts temporal physics from block header timestamps (`nTime`) and circular 24-hour human activity rhythms from outgoing spends and mined blocks. Two checks (`clock_skew_and_era`, `block_time_differences`) contribute to `miner_score`, while `circadian_sleep` acts as a strictly capped supporting habit inside `onchain_score`.

---

## 1. Clock Skew, Two-Sided Bracket Outliers & Mining Era (`clock_skew_and_era`)

**Category:** `miner_hardware` · **Score Range:** `8.0–78.0` · **Weight:** `0.20–1.70` · **Confidence:** `low` to `high`  
**Cited Research:** [Lerner (2020 Timestamps)](../research/citations.md), [arXiv:2501.11091 (2025)](../research/citations.md)

### How It Works

Combines three temporal checks:

1. **Multi-Year Era Gap:**
   - **Gap `> 5.0 years`:** **`8.0`** (`wt 1.70`, `high`) — triggers `scorer.py`'s global **Era-Gap Guard** (`≤ 35.0`) unless strong on-chain proof (`≥ 75.0`) exists.
   - **Gap `1.0–5.0 years`:** **`25.0`** (`wt 1.10`, `medium`).
2. **Two-Sided Neighbor-Bracket Outlier PC Clock Detector (`compute_two_sided_clock_residual`):**
   - Because Median Time Past lags real UTC time by `~55` minutes, MinerDNA computes the symmetric two-sided residual `r(h) = t(h) − t_neighbors(h)` using Theil-Sen interpolation over surrounding competing blocks (`h-5..h+5` excluding the target's own heights) or the immediate `(h-1, h+1)` midpoint.
   - Explicitly flags **fast-clock spikes** (`r ≥ +600s` with next-block reversal `t[h+1] < t[h]`) and **slow-clock dips** (`r ≤ −600s` with parent reversal `t[h] < t[h-1]`).
   - **Strict NTP Dead-Zone (`|r| < 360s`):** Normal NTP-synced PCs and modern ASIC `nTime` rolling remain completely neutral (zero false clustering).
   - **Matching extreme outlier PC clocks** (same direction, within `max(180s, 25%)`): **`78.0`** (`wt 1.45`, `medium`, both reversal-confirmed) or **`72.0`** (`wt 1.15`).
   - **Outlier PC vs. synced/opposite clock (`≤ 90 days`):** **`16.0`** (`wt 1.60`, `high` exclusion).
3. **Median Time Past Fallback (`skew = timestamp − mediantime`):**
   - **Co-temporal (`≤ 1.0 year`) with `≥ 4` blocks each:** Two-sided Mann-Whitney U test (`p < 0.03` and `> 600s` diff → **`24.0`**, `wt 1.00`; `diff ≤ 240s` → **`64.0`**, `wt 0.55`).
   - **Small sample (`< 4` blocks, synced):** `diff ≤ 300s` → **`60.0`** (`wt 0.35`); `diff ≤ 1500s` → **`54.0`** (`wt 0.20`); `diff > 1500s` → **`32.0`** (`wt 0.50`), all `low`.

### Accuracy & Drawbacks

- Highly reliable **temporal impossibility filter** and strong single-block separator when one PC had an unsynced/misconfigured BIOS clock.
- **Drawbacks:** Properly NTP-synced clocks (~90%+ of post-2012 blocks) sit inside the `±360s` dead-zone and provide no positive uniqueness; raw sub-minute quartz crystal drift (`~1–9 s/day`) is buried under `±600s` Poisson block intervals unless aggregated across multi-block RANSAC tracks (`fit_clock_drift_ppm` in [ExtraNonce & RANSAC](extranonce-and-ransac.md)) or paired with external P2P first-seen relay logs.

---

## 2. Block Time Differences (`block_time_differences`)

**Category:** `miner_hardware` · **Score Range:** `8.0–80.0` · **Weight:** `0.20–1.60` · **Confidence:** `low` to `medium`  
**Cited Research:** [Lerner (2020 Timestamps)](../research/citations.md), [Neudecker & Hartenstein (FC 2019)](../research/citations.md), [Li, Campajola & Tessone (2020)](../research/citations.md), [arXiv:2501.11091 (2025)](../research/citations.md)

### How It Works

Skipped (`N/A`) when `era_gap > 5.0 years`. Evaluates four ordered timing checks:

1. **Cross-Wallet Timestamp Inversions (Lerner single-clock rule):** Sorts combined blocks by height and counts pairs within `≤ 10` blocks where `h₂ > h₁` across opposite wallets yet `t₂ < t₁`. Any inversion (`n > 0`) → **`max(8.0, 20.0 − 4.0 × (n − 1))`** (`wt 1.60`, `medium`).
2. **Consecutive Ultra-Short Bursts (Neudecker & Hartenstein 2019; Li et al. 2020):** Adjacent heights (`|h_a − h_b| == 1`) with `0 ≤ Δt ≤ 60s` (excluding Patoshi-vs-Patoshi pairs `≤ #54,316`) → **`80.0`** (`wt 1.30`, `medium`), consistent with zero P2P propagation delay when one miner finds consecutive blocks.
3. **Patoshi `≥ 300s` Floor Consistency (`#500..#54,316`):** Both `≥ 85%` compliance → **`74.0`** (`wt 1.10`, `medium`); mismatch (`≥ 85%` vs. `≤ 40%`) → **`24.0`** (`wt 1.10`, `medium`).
4. **Mined-Block UTC Hour Cosine Fallback (`≥ 4` blocks each):** `30.0 + 45.0 × max(0, cos)` (`wt 0.50`, `low`); small co-temporal sample with `0` inversions → **`55.0`** (`wt 0.20`, `low`).

### Accuracy & Drawbacks

- Strong negative separator when cross-wallet inversions occur across nearby heights (independent-clock inversions average `~2–3%` per arXiv:2501.11091, vs. `0` for Patoshi).
- **Drawbacks:** Multi-server pools and ASIC `nTime` rolling can produce benign inversions; two unrelated miners finding adjacent blocks still have a `1 − e^(−60/600) ≈ 9.52%` Poisson chance of landing within `0–60s`; a single random block satisfies `Δt ≥ 300s` `~60.65%` of the time; 24/7 pools trivially match UTC cosine (`~75.0`).

---

## 3. Circadian Sleep & Activity Rhythm (`circadian_sleep`)

**Category:** `onchain_graph` *(Supporting Habit — never Strong On-Chain)* · **Score Range:** `26.0–72.0` · **Weight:** `0.20–0.80` · **Confidence:** `low` to `medium`  
**Cited Research:** [Mardia & Batschelet (1972)](../research/citations.md), [Berens (2009) / Zar (1999)](../research/citations.md), [Androulaki et al. (FC 2013)](../research/citations.md), [Monaco (SPIE 2015)](../research/citations.md), [Karaivanov (2020)](../research/citations.md)

### How It Works

Avoids linear-clock midnight discontinuities by projecting UTC timestamps onto the unit circle `θ = 2π × (ts mod 86,400) / 86,400`. Prefers `outgoing_spends` (`≥ 6` confirmed outgoing spends per wallet), falling back to `mined_blocks` (`≥ 8` blocks per wallet), while logging `extraNonce` restart timestamps (`≥ 4`) as auxiliary evidence:

- **Per-Wallet Circular Profile (`extract_circadian_profile`):** Computes circular mean UTC hour `μ`, resultant length `R̄`, **finite-sample Rayleigh uniformity p-value** (Berens 2009 / Zar 1999 Eq. 27.4), midnight-wrapping 6-hour & 8-hour quiet-window scans (with `1,000`-permutation scan p-value), Karaivanov's `05:00–11:00 UTC` Satoshi quiet-window binomial test, and April–October vs. winter DST phase shift.
- **Two-Sample Comparison (`_mardia_watson_wheeler`):** Runs the non-parametric **Mardia-Watson-Wheeler (MWW)** uniform-scores test (`χ²` for `min(n) ≥ 10`, or `1,000` permutations for smaller samples), circular phase distance `Δφ`, and 6-hour sleep-window Jaccard overlap:
  - 24/7 mined-block guard: both uniform (`p_rayleigh ≥ 0.10`) → **`52.0`** (`wt 0.20`); one 24/7 rig vs. one circadian miner (`p ≥ 0.15` vs. `< 0.01`) → **`28.0`** (`wt 0.65`).
  - **Antipodal schedules** (`p_mww < 0.02`, `Δφ ≥ 6.5h`, `sleep_jaccard ≤ 0.25`) → **`26.0`** (`wt 0.80`, `medium`).
  - **Aligned periodic rhythm** (`p_ray < 0.05` on at least one, and (`p_mww ≥ 0.20`, `Jaccard ≥ 0.50`, `Δφ ≤ 3.0h`) or (`Jaccard ≥ 0.65`, `Δφ ≤ 1.5h`)) → **`72.0`** (`wt 0.80`, `medium`).
  - Loosely compatible (`p_mww ≥ 0.10`, `Δφ ≤ 4.5h`) → **`60.0`** (`wt 0.45`, `low`); ambiguous → **`45.0`** (`wt 0.30`, `low`).

### Accuracy & Drawbacks

- Rigorous circular hypothesis testing well-suited to **excluding antipodal timezones** (`26.0`) or separating unattended 24/7 rigs from manual desktop operators.
- **Drawbacks:** Entire continents share identical 6-hour sleep windows (massive population collision, hence capped by `scorer.py`); block confirmation timestamps lag user broadcast times during mempool congestion; automated bots, shift workers, travel, and multi-timezone teams erase clean sleep gaps; skipped on dormant or low-activity wallets (`< 6` spends and `< 8` blocks).
