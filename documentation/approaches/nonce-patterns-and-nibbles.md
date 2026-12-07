---
description: Exact binomial, Kolmogorov-Smirnov, and hexadecimal nibble forensics for 32-bit Bitcoin block header nonces.
icon: wave-square
---

# Nonce Patterns & Hex Nibbles (Z & P Anomalies)

These two analyzers inspect the 32-bit Proof-of-Work `nonce` field inside mined block headers (`miner_forensics/analyzer.py`, `miner_forensics/extractor.py`).

---

## 1. Nonce Patterns (`nonce_patterns`)

**Category:** `miner_hardware` · **Score Range:** `14.0–94.0` · **Weight:** `0.15–2.40` · **Confidence:** `low` to `high`  
**Cited Research:** [Lerner (2013, 2019)](../research/citations.md), [OrganOfCorti & TechMiX (2014)](../research/citations.md)

### Plain-Language Explanation

Standard mining software tests candidate nonces uniformly across all `256` possible least-significant byte (LSB) values. Early custom mining software—most famously Satoshi's "Patoshi" miner—partitioned the nonce space across threads unevenly, restricting winning blocks to `50` out of `256` LSB values (`[0..9] ∪ [19..58]`) with a distinctive empty gap at `[10..18]`. On larger multi-block samples, firmware bugs or restricted scan loops produce non-uniform 32-bit distributions detectable via Kolmogorov-Smirnov tests.

### Algorithm & Exact Thresholds

1. **Early-Era Patoshi LSB Regime (`max_height < 50,000` on both wallets):**
   - Computes each wallet's hit fraction inside `[0..9] ∪ [19..58]` (`p₀ = 50/256 = 19.53125%`) and classifies hits into OrganOfCorti & TechMiX sub-bands (`B0: 0..9`, `GAP: 10..18`, `B1: 19..28`, `B2: 29..38`, `B3: 39..48`, `B4: 49..58`, `OUT: 59..255`).
   - **Both `≥ 85%`:** Computes exact one-sided binomial survival tail `p = P(X ≥ k | n_a + n_b, 50/256)`:
     - `p < 0.001` → **`94.0`** (`wt 2.4`, `high`)
     - `p < 0.01` → **`88.0`** (`wt 2.0`, `high`)
     - `p ≥ 0.01` → **`82.0`** (`wt 1.7`, `medium`)
   - **Mismatch (`≥ 85%` vs. `≤ 25%`):** **`14.0`** (`wt 1.7`, `medium`).
   - **Era-Calibrated Bayesian Likelihood Ratios:** Also logs `bayesian_patoshi_lr_a` and `bayesian_patoshi_lr_b` (`~5.09×` per in-band block vs. `~0.006×` per `[10..18]` gap hit) in signal evidence, plus invariant fixed-zero and fixed-one 32-bit nonce bitmasks (`nonce_fixed_zero_bits_*`, `nonce_fixed_one_bits_*`) whenever `≥ 4` blocks exist.
2. **Kolmogorov-Smirnov Distribution Regime (`≥ 5` blocks per wallet):**
   - Runs 1-sample uniformity KS tests (`p_uni_a`, `p_uni_b`) on `nonce / 2³²` plus three 2-sample KS tests across full 32-bit nonces (`p_2samp`), LSBs (`p_lsb`), and MSBs (`p_msb`).
   - Statistically distinct (`min(p_2samp, p_lsb, p_msb) < 0.02`) → **`18.0`** (`wt 1.4`, `medium`).
   - Shared non-uniform bias (`p_uni_a < 0.03`, `p_uni_b < 0.03`, `p_2samp > 0.10`) → **`78.0`** (`wt 1.5`, `medium`).
   - Uniform hardware fallback → **`50.0`** (`wt 0.25`, `low`); `< 5` blocks without Patoshi bias → **`50.0`** (`wt 0.15`, `low`).

### Accuracy & Drawbacks

- **High multi-block precision:** Random coincidence probability decays exponentially as `(50/256)^n`: `19.53%` for `1` block, `3.82%` for `2`, `0.75%` for `3`, and `< 0.03%` for `5` blocks.
- **Drawbacks:**
  - Two unrelated 1-block 2009 wallets have a `3.82%` chance of both landing in the Patoshi band by luck (as seen with Satoshi Block `#9` vs. non-Patoshi Dec 2009 Block `#30,178`, which scored `82.0` on this check before other signals separated them).
  - Modern SHA-256 ASICs sweep nonces uniformly, leaving this check neutral (`50.0`, `wt 0.25`) post-2011.
  - Skipped (`N/A`) when either target has `0` mined blocks.

---

## 2. Nonce Hex Nibbles (`nonce_nibbles`)

**Category:** `miner_hardware` · **Score Range:** `20.0–82.0` · **Weight:** `0.15–1.40` · **Confidence:** `low` to `medium`  
**Cited Research:** [Oskarsdottir & Mallett (PLOS ONE 2021)](../research/citations.md), [Lerner (2013)](../research/citations.md)

### Plain-Language Explanation

Inspecting all **8 little-endian 4-bit hex nibbles** (`nibbles_le[0..7]`) of serialized nonces uncovers compiler and loop-stride artifacts invisible to coarse histograms. Oskarsdottir & Mallett (2021) documented two empirical early-Bitcoin clusters: the **Z-Anomaly** (penultimate nibble `nibbles_le[6] == 0` far above the `6.25%` baseline) and the **P-Anomaly** (first nibble `nibbles_le[0] ∈ {0, 1, 2, 3}` far above the `25.0%` baseline).

### Algorithm & Exact Thresholds

- **Sample gate:** If either wallet has `< 4` mined blocks, returns neutral **`50.0`** (`wt 0.15`, `low`).
- **Z-Anomaly (`nibbles_le[6] == 0`, baseline `1/16 = 6.25%`):** Flagged when `z_rate ≥ 30%` and exact binomial `p < 0.02`. Both Z-high → **`82.0`** (`wt 1.4`, `medium`); mismatch → **`20.0`** (`wt 1.2`, `medium`).
- **P-Anomaly (`nibbles_le[0] ∈ [0..3]`, baseline `4/16 = 25%`):** Flagged when `p_rate ≥ 65%` and exact binomial `p < 0.03`. Both P-high → **`78.0`** (`wt 0.85`, `medium`); mismatch → **`22.0`** (`wt 0.85`, `medium`).
- **Uniform fallback:** **`50.0`** (`wt 0.20`, `low`).

### Accuracy & Drawbacks

- Strong statistical specificity (`p < 0.02` / `p < 0.03`) on multi-block early datasets, with P-Anomaly capped at `wt 0.85` to reduce overlap with `nonce_patterns`.
- **Drawbacks:** Inert (`50.0`, `wt 0.15`) on `< 4`-block wallets (common for 2009 single-block P2PK addresses); partially correlated with Patoshi LSBs (`0..58` heavily populate first nibble `0..3`); provides zero signal on modern uniform ASIC nonces.
