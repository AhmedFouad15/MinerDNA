---
description: Endianness byte-order and extraNonce turnover classification distinguishing 2009 host-LE CPUs from 2010 ByteReverse/getwork GPUs and modern ASIC pools.
icon: computer
---

# Hardware Generation: 2009 CPUs vs. 2010 GPUs

**Analyzer:** `analyze_hardware_generation` (`miner_forensics/analyzer.py`, `extractor.extract_nonce_scan_profile`)  
**Category:** `miner_hardware` · **Score Range:** `16.0–82.0` · **Weight:** `0.25–1.35` · **Confidence:** `low` to `high`  
**Cited Research:** [2010 GPU Pioneers (Hanyecz, ArtForz, puddinpop, m0mchil, tcatm, Garzik, Slush)](../research/citations.md), [Lerner (2020 Machine)](../research/citations.md), [BitMEX Research (2018)](../research/citations.md)

## Plain-Language Explanation

Bitcoin's early hardware history left a clear byte-order fingerprint in block header nonces:
- **2009–2010 Stock Host Little-Endian CPUs (`bitcoind`):** Scanned nonces upward from `0` in native x86 little-endian order; at low difficulty, blocks were frequently solved before the nonce's most-significant byte rose past `15` (`MSB < 16`).
- **2010 OpenCL/CUDA GPUs (`poclbm`, `getwork`, `ByteReverse`):** Reversed byte order before hashing in GPU kernels, flipping the low-value concentration from the MSB to the **LSB** (`LSB < 16` outside Patoshi's `#0..#54,316` signature).
- **Custom & Multi-GPU Rigs:** Reverse downward scanners saturated `MSB ≥ 240`, split-range multi-threaded miners hit `MSB ∈ [0..15] ∪ [128..143]`, and multi-GPU farms rolled `extraNonce` at `25–350+ MH/s`—far beyond 2009 CPU rates (`< 15 MH/s`).

## Algorithm & Classification Tiers

`extract_nonce_scan_profile` computes exact binomial tail p-values (`p < 0.01`) on `MSB < 16` (`1/16`), `LSB < 16` (`1/16`), `MSB ≥ 240` (`1/16`), and split-half `MSB` (`2/16`), alongside median difficulty, pool markers, and median intra-wallet pre-BIP34 `extraNonce` turnover speed (`implied_mhs = median(ΔextraNonce / Δt) × 2³² / 10⁶`):

| Hardware Tier | Trigger Criteria |
| :--- | :--- |
| `modern_asic_or_pool` | `min_height ≥ 227,836`, or `median_difficulty ≥ 100,000`, or tagged mining pool |
| `patoshi_custom_cpu` | `max_height ≤ 54,316`, `patoshi_lsb_rate ≥ 80%`, `0` gap hits |
| `early_gpu_bytereverse` | `n ≥ 4`, `lsb_lt16_rate ≥ 22%`, `p < 0.01`, and (`max_height > 54,316` or gap hits `> 0`) |
| `reverse_scan_miner` | `n ≥ 4`, `msb_ge240_rate ≥ 25%`, `p < 0.01` |
| `multithread_split_range` | `n ≥ 4`, `split_half_rate ≥ 45%`, `p < 0.01`, `split_upper ≥ 2` |
| `stock_cpu_host_le` | `n ≥ 4`, `msb_lt16_rate ≥ 35%`, `p < 0.01` (or slow `< 15 MH/s` turnover below `#75,000`) |
| `multi_gpu_farm` / `early_gpu_fast` | `implied_mhs ≥ 350 MH/s` (`≥ 2` rates) or `≥ 25 MH/s` with `0` `extraNonce` reversals |
| `uniform_or_small_sample` | Insufficient blocks or uniform full-range scans |

### Pairwise Scoring Rules

- **Small sample (`< 4` blocks on either wallet):** Fires only on clear era incompatibility (`pre_gpu` vs. `modern_asic_or_pool` → **`16.0`**, `wt 1.0`) or strong turnover divergence (`≥ 30 MH/s` vs. `< 12 MH/s` → **`18.0`**, `wt 1.2`); otherwise returns **`N/A`**.
- **Full comparison (`≥ 4` blocks each):**
  - Incompatible regimes (CPU vs. GPU/ASIC, reverse-scan mismatch, or `stock_cpu_host_le` vs. `patoshi_custom_cpu`) → **`18.0`** (`wt 1.35`, `high`).
  - Host-LE CPU vs. high-difficulty (`≥ 500`) uniform GPU era → **`22.0`** (`wt 1.15`, `medium`).
  - Matching rare scan signature (`reverse_scan_miner`, `multithread_split_range`, `multi_gpu_farm`) → **`82.0`** (`wt 1.15`, `medium`).
  - Matching `stock_cpu_host_le`, `early_gpu_bytereverse`, or `early_gpu_fast` → **`76.0`** (`wt 1.15`, `medium`).
  - Matching `patoshi_custom_cpu` → **`78.0`** (`wt 0.60`, `medium`, intentionally down-weighted to prevent double-counting `nonce_patterns`).
  - Generic uniform fallback → **`52.0`** (`wt 0.25`, `low`).

## Accuracy & Drawbacks

- **Strength:** High-confidence **negative classifier** (`18.0`, `high`) ruling out single-device identity across incompatible hardware generations and byte-order conventions.
- **Drawbacks:**
  - **Class-level collisions:** Matching `stock_cpu_host_le` or `early_gpu_bytereverse` shows compatible client/hardware *classes*, not a unique machine serial number.
  - **Upgrades penalize same owner:** One miner upgrading from a 2009 CPU to 2010 GPUs triggers an `18.0` hardware mismatch.
  - **Difficulty saturation:** Once network difficulty passed `~500` in late 2010, even stock CPUs wrapped `2³²` nonces repeatedly, diluting `MSB < 16` skew into uniformity.
