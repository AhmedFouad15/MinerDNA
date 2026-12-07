---
description: Pre-BIP34 monotonic extraNonce RAM counter regression and piecewise linear RANSAC context clouds capable of linking 1-block early wallets.
icon: chart-line
---

# ExtraNonce Continuity & Neighbor RANSAC Cloud

Before BIP34 activated at block `#227,836` (March 2013), Bitcoin's coinbase `scriptSig` carried an integer `extraNonce` counter kept in the miner's RAM. Every time a machine swept all `2³²` header nonces without finding a valid block, it incremented `extraNonce` by `1`—producing a straight line on `(timestamp, extraNonce)` whose slope directly measures the physical machine's hashrate (`H = slope × 2³² / 10⁶ MH/s`).

---

## 1. ExtraNonce Continuity (`extranonce_continuity`)

**Analyzer:** `analyze_extranonce_continuity` (`miner_forensics/analyzer.py`)  
**Category:** `miner_hardware` · **Score Range:** `16.0–96.0` · **Weight:** `0.15–2.60` · **Confidence:** `low` to `high`  
**Cited Research:** [Lerner (2013, 2020 Machine)](../research/citations.md), [BitMEX Research (2018)](../research/citations.md)

### Algorithm & Exact Thresholds

- **Pre-BIP34 Numeric Slope (`max_height < 227,836`):**
  - Interleaves both wallets' blocks chronologically. Gaps `> 14 days` score **`18.0`** (`wt 1.3`, `medium`).
  - **`≥ 3` combined blocks:** Computes cross-wallet monotonicity (`mono_rate`) and OLS linear regression (`R²`, `slope`, implied `MH/s`):
    - Continuous linear match (`slope ≥ 0`, `mono_rate ≥ 80%`, `R² ≥ 0.85`) → **`min(96.0, 82.0 + 14.0 × R²)`** (`wt 2.60`, `high` — strongest hardware weight).
    - Resetting/disjoint (`mono_rate < 50%`, `R² < 0.35`, or `slope < 0`) → **`16.0`** (`wt 2.10`, `medium`).
    - Partial alignment → **`56.0`** (`wt 1.00`, `low`).
  - **Exactly `2` combined blocks (e.g., Block `#9` & Block `#10`):** Checks `0 ≤ ΔextraNonce ≤ 50`, `Δt ≤ 24h`, and implied speed in `0.05–500 MH/s` → **`86.0`** (`wt 1.90`, `medium`), else **`18.0`** (`wt 1.70`).
- **Post-BIP34 Stratum Slot Width (`height ≥ 227,836`):**
  - Compares modal Stratum `extra_nonce_len`: differing slot widths (e.g., `6B` vs. `9B`) score **`22.0`** (`wt 1.10`, `medium`); matching non-8B slot scores **`68.0`** (`wt 0.70`); common 8B slot returns neutral **`52.0`** (`wt 0.25`, `low`).

### Accuracy & Drawbacks

- **High pre-BIP34 accuracy (`≥ 3` blocks):** Maintaining one monotonic RAM counter across interleaved payouts strongly points to one continuously running process.
- **Drawbacks:** Client restarts reset `extraNonce` to `1` (splitting one machine's runs across reboots or `> 14d` gaps into `16–18`); 2-block pairs can align coincidentally without neighbor context; post-BIP34 Stratum slots cannot track physical ASICs.

---

## 2. Neighbor RANSAC ExtraNonce Cloud (`neighbor_ransac_cloud`)

**Analyzer:** `analyze_neighbor_ransac_cloud` (`analyzer.py`, `miner_forensics/context_cloud.py`)  
**Category:** `miner_hardware` · **Score Range:** `14.0–92.0` · **Weight:** `2.00–2.40` · **Confidence:** `high`  
**Cited Research:** [Lerner (2013)](../research/citations.md), [OrganOfCorti & TechMiX (2014)](../research/citations.md), [BitMEX Research (2018)](../research/citations.md)

### Plain-Language Explanation

When two 2009–2012 wallets each mined only **1 block**, direct regression cannot tell whether both blocks sit on the same CPU run. `neighbor_ransac_cloud` fetches surrounding pre-BIP34 blocks (`±N` via `--neighbor-window`, `--deep`, or offline [Era Index Mode](../services/era-index-mode.md)) and fits piecewise linear RANSAC slopes across the entire neighborhood. Even for **non-Patoshi** 2009–2012 miners, embedding both 1-block targets inside the same `10+`-inlier linear track proves continuous shared execution, while separate concurrent tracks cleanly separate simultaneous rigs.

### Piecewise RANSAC Algorithm (`fit_ransac_extranonce_tracks`)

```mermaid
flowchart LR
    Pool["Target + ±N Neighbor Pre-BIP34 Blocks"] --> Pairs["Candidate Anchors (dt <= 14d, Δen >= 0, 0.05..2000 MH/s)"]
    Pairs --> Tol["Gather Inliers within max(5, min(35, 0.04*Δen))"]
    Tol --> Walk["Contiguous Walk: Break on Reboot Drop > 5 or Gap > 3d"]
    Walk --> Fit["Require >= 4 Inliers & OLS R² >= 0.85"]
    Fit --> Peel["Accept Track, Remove Inliers & Repeat (Up to 10 Tracks)"]
```

- **Shared RANSAC track:** **`92.0`** (`inliers ≥ 6` and `R² ≥ 0.95`) or **`88.0`** (`wt 2.40`, `high`).
- **Separate concurrent tracks** with overlapping height intervals: **`14.0`** (`wt 2.00`, `high`).
- **Disabled or no track overlap:** **`N/A`** (`wt 0.00`).

### Accuracy & Drawbacks

- **Live mainnet proof:** With only `±20` neighbor blocks around `#9` and `#10`, RANSAC recovered the Patoshi slope across `#2..#13` (**`11` inliers, `R² = 0.971`**, `~42.24 MH/s`, scoring `92.0`), while separating concurrent Dec 2009 tracks (`14.0`).
- **Drawbacks:**
  - Strictly pre-BIP34 (`< #227,836`).
  - Requires neighbor fetching (adds API load unless [Era Index Mode](../services/era-index-mode.md) is populated).
  - **Multi-rig same-owner false negative:** If one entity ran two separate CPUs concurrently (as in the December 2009 Awakening pair), RANSAC accurately flags separate machines (`14.0`), relying on on-chain signals to link the human owner.
  - Intersecting slopes within `±5` `extraNonce` tolerance or overly narrow windows can occasionally fragment tracks.
