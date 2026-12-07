# MinerDNA: Technical Reference to the 18 Pairwise Forensic Checks

> [!WARNING]
> <strong>Analytical Tool Notice:</strong> MinerDNA is a probabilistic forensic and analytical research engine. None of its statistical or heuristic signals constitute 100% confirmed cryptographic proof of real-world legal identity or ownership (with the sole exceptions of direct key-control events such as verified co-spending or identical ECDSA nonce collisions, which still carry operational caveats). All results must be interpreted cautiously alongside caveats and should never serve as the sole basis for financial, legal, or compliance decisions.

## Executive Summary

In **Investigate Mode**, MinerDNA compares every pair of target Bitcoin addresses or mined blocks across **18 independent pairwise forensic checks** defined in `miner_forensics/analyzer.py` (`ALL_ANALYZERS`). Rather than relying on a single brittle heuristic, the engine decomposes evidence across three orthogonal layers: **7 hardware and timing checks** (`miner_hardware`), **4 mining software and block-template checks** (`miner_software`), and **7 on-chain transaction graph and behavioral checks** (`onchain_graph`).

Each active check emits a normalized score from `0.0` to `100.0` (where scores above `65.0` indicate linkage evidence, `~50.0` is neutral/non-discriminating, and scores below `35.0` indicate divergence), an adaptive **weight** (`0.15` to `3.00`) reflecting statistical sample size and uniqueness, and a **confidence tier** (`low`, `medium`, or `high`). Checks that lack prerequisite data—such as hardware checks on wallets with zero mined blocks, or opt-in deep checks when disabled—return `N/A` (`weight = 0.0`) so missing telemetry never artificially inflates or depresses a score.

In live mainnet benchmarking across **10 verified 2009–2012 historical Bitcoin wallets** (`45` unique pairs spanning `7` distinct entities including Satoshi Nakamoto, the December 2009 Awakening Cluster, Hal Finney, Block 3,654, the 2011 80,000 BTC Whale, Slush Pool, and BitMinter), the 18-signal engine achieved **10/10 accuracy** on ground-truth evaluation pairs and exact **7/7 entity cluster recovery** (`TP = 3`, `FP = 0`, `TN = 7`, `FN = 0`) while filtering over `370` unsolicited tribute-dust spam transactions.

---

# Master Reference Index

To keep every signal immediately scannable, the 18 checks are organized into three compact tables matching MinerDNA's internal forensic categories.

### Group A: Miner Hardware & Timing Checks (`miner_hardware`, 7 Checks)

| # | Check ID | Core Forensic Target | Score Range | Max Weight | Primary Strength |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `nonce_patterns` | 32-bit header nonce LSB bands & KS uniformity | `14–94` | `2.40` | Pre-50k Patoshi & hardware bias |
| 2 | `nonce_nibbles` | Little-endian hex nibbles (Z- & P-Anomalies) | `20–82` | `1.40` | Multi-block early hardware quirks |
| 3 | `hardware_generation` | Host-LE CPU vs. ByteReverse GPU & MH/s turnover | `16–82` | `1.35` | Negative era/hardware separator |
| 4 | `extranonce_continuity` | Pre-BIP34 linear `extraNonce` slope / Stratum slot | `16–96` | `2.60` | Continuous pre-BIP34 CPU runs |
| 5 | `neighbor_ransac_cloud` | Neighboring-block piecewise RANSAC slope tracks | `14–92` | `2.40` | Links 1-block early wallets |
| 6 | `clock_skew_and_era` | Multi-year mining gap & `nTime − MTP` offset | `8–64` | `1.70` | Temporal impossibility filter |
| 7 | `block_time_differences` | Timestamp inversions, `0–60s` bursts, `300s` floor | `8–80` | `1.60` | Single-clock & burst detection |

### Group B: Mining Software & Block Template Checks (`miner_software`, 4 Checks)

| # | Check ID | Core Forensic Target | Score Range | Max Weight | Primary Strength |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 8 | `version_rolling` | Legacy vs. BIP9 `nVersion` & BIP320/custom bits | `12–85` | `1.80` | Regime split & custom firmware |
| 9 | `coinbase_structure` | Pool tags, custom ASCII tags, AuxPoW & tx defaults | `8–88` | `2.10` | Pool separation & solo tags |
| 10 | `coinbase_outputs` | Merged-mining `OP_RETURN` & payout script types | `12–82` | `1.40` | Sidechain bundle fingerprinting |
| 11 | `block_policy` | Empty-block rate & mean block weight utilization | `28–62` | `0.65` | Low-weight supporting context |

### Group C: On-Chain Graph & Behavioral Checks (`onchain_graph`, 7 Checks)

| # | Check ID | Core Forensic Target | Score Range | Max Weight | Primary Strength |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 12 | `onchain_graph` | Dust-filtered CIOH, direct transfers, sweeps, funders | `20–98` | `3.00` | Strongest direct key-control proof |
| 13 | `peel_chain_2hop` | Hub-guarded 2–4 hop `findNext2` & bidirectional BFS | `35–88` | `2.40` | Multi-hop indirect consolidation |
| 14 | `ecdsa_signatures` | DER `(r, s)` collisions, High-S, Low-R grinding | `20–96` | `2.80` | Cryptographic `r`-collision link |
| 15 | `dormant_awakening` | Synchronized first spend after `≥ 1 year` dormancy | `25–90` | `2.20` | Unlinked cold-storage sweeps |
| 16 | `crosschain_fork_reuse` | Post-fork BCH (`#478,558+`) & BSV (`#556,766+`) spends | `78–96` | `3.00` | Cross-chain shared key control |
| 17 | `circadian_sleep` | Circular 24h Rayleigh, MWW & 6h sleep-window scan | `26–72` | `0.80` | Antipodal timezone exclusion |
| 18 | `tx_behavior` | Tx version, RBF, locktime, BIP69, change & pubkeys | `18–75` | `0.65` | Supporting wallet-client profile |

<div style="page-break-before: always; break-before: page;"></div>

# Part I: Miner Hardware & Timing Forensics

These seven checks examine low-level Proof-of-Work header fields (`nonce`, `nTime`), pre-BIP34 coinbase `extraNonce` memory counters, and inter-block timing physics. Because hardware signatures are stamped permanently into block headers at mining time, they can link two wallets even if neither wallet has ever spent a single satoshi on-chain.

## 1. Nonce Patterns (`nonce_patterns`)

**Category:** `miner_hardware` · **Score Range:** `14.0–94.0` · **Weight:** `0.15–2.40` · **Confidence:** `low` to `high` · **Citations:** Lerner (2013, 2019); OrganOfCorti & TechMiX (2014)

### Plain-Language Explanation

When mining a Bitcoin block, a miner iterates a 32-bit number called a `nonce` until the SHA-256 block hash falls below the network target. Under normal unmodified software, winning nonces look uniformly random across all `256` possible last-byte values. Early custom mining software—most famously Satoshi Nakamoto's "Patoshi" miner—partitioned the nonce space unevenly across threads, leaving an unmistakable statistical footprint in the nonce's least-significant byte (LSB). On larger datasets, hardware bugs or restricted nonce loops similarly produce non-uniform 32-bit distributions.

### How It Works

The analyzer executes two tiered statistical tests across the mined blocks of Wallet A and Wallet B:

- **Patoshi Restricted LSB Band (`max_height < 50,000`):** Measures each wallet's hit rate inside `[0..9] ∪ [19..58]` (`50/256 = 19.53%` uniform chance) and classifies every block into OrganOfCorti & TechMiX's subbands (`B0: 0..9`, `GAP: 10..18`, `B1: 19..28`, `B2: 29..38`, `B3: 39..48`, `B4: 49..58`, `OUT: 59..255`). If both wallets hit `≥ 85%` inside the Patoshi band, it computes the exact one-sided binomial tail probability `p = P(X ≥ k | n, 50/256)` across the combined blocks, scoring `94.0` (`wt 2.4`, `high`) if `p < 0.001`, `88.0` (`wt 2.0`, `high`) if `p < 0.01`, or `82.0` (`wt 1.7`, `medium`) otherwise. If one wallet is `≥ 85%` and the other is `≤ 25%`, it flags a hardware mismatch at `14.0` (`wt 1.7`, `medium`).
- **Kolmogorov-Smirnov Distribution Tests (`≥ 5` blocks per wallet):** Normalizes nonces to `[0, 1)` and runs one-sample KS uniformity tests (`p_uni_a`, `p_uni_b`) alongside two-sample KS tests across full 32-bit nonces (`p_2samp`), LSBs (`p_lsb`), and MSBs (`p_msb`). If `min(p_2samp, p_lsb, p_msb) < 0.02`, it scores `18.0` (`wt 1.4`, `medium`). If both are strongly non-uniform (`p_uni < 0.03` each) yet mutually consistent (`p_2samp > 0.10`), it scores `78.0` (`wt 1.5`, `medium`). Uniform samples return neutral `50.0` (`wt 0.25`, `low`); `< 5` blocks without Patoshi bias return `50.0` (`wt 0.15`, `low`).

### Accuracy & Evidentiary Reliability

On multi-block pre-50,000 targets, statistical precision is exceptionally high: the random coincidence probability drops exponentially as `(50/256)^n`—from `19.53%` on `1` block to `3.82%` across `2` blocks, `0.75%` across `3` blocks, and `< 0.03%` across `5` blocks. It is equally strong as a negative separator (`14.0`) separating Patoshi wallets from non-Patoshi early miners like Hal Finney. For post-2011 ASICs with uniform nonces, the check accurately refrains from over-interpreting uniformity (`wt = 0.25`).

### Drawbacks & Failure Modes

- **Single-block coincidence risk (`3.82%`):** When comparing two 1-block pre-50,000 wallets, there is nearly a 1-in-26 chance that a non-Patoshi miner's single nonce randomly falls inside `[0..9] ∪ [19..58]`. In MinerDNA's live benchmark, Satoshi Block `#9` vs. non-Patoshi Block `#30,178` (`LSB = 53`) fired `82.0` (`p = 0.03815`) before era-gap and Patoshi-divergence safeguards held the pair below cluster threshold.
- **Blind to modern ASICs:** Modern SHA-256 ASICs sweep the full 32-bit nonce space uniformly and rely on `extraNonce` and `nVersion` rolling, rendering KS tests neutral (`50.0`).
- **Software-class vs. identity proof:** Matching the Patoshi band demonstrates shared custom mining code, not cryptographic key ownership; blocks above `#20,000` carry heightened overlap uncertainty documented by BitMEX Research (2018).
- **Requires mined blocks on both wallets:** Skipped (`N/A`) whenever either wallet is a non-mining wallet.

---

## 2. Nonce Nibbles (`nonce_nibbles`)

**Category:** `miner_hardware` · **Score Range:** `20.0–82.0` · **Weight:** `0.15–1.40` · **Confidence:** `low` to `medium` · **Citations:** Oskarsdottir & Mallett (PLOS ONE 2021); Lerner (2013)

### Plain-Language Explanation

Rather than looking only at whole bytes of the block nonce, this check inspects individual 4-bit hexadecimal digits ("nibbles") in little-endian memory order. Academic research by Oskarsdottir and Mallett (2021) uncovered anomalous early-Bitcoin mining rigs whose nonces disproportionately contained `0` in the penultimate nibble (the **Z-Anomaly**) or concentrated in `{0, 1, 2, 3}` in the first nibble (the **P-Anomaly**).

### How It Works

For every mined block, `extract_nonce_nibbles` encodes `nonce` as 4 little-endian bytes (`8` hex nibbles `nibbles_le[0..7]`) and flags `is_z_anomaly` (`nibbles_le[6] == 0`, uniform baseline `1/16 = 6.25%`) and `is_p_anomaly` (`nibbles_le[0] ∈ {0, 1, 2, 3}`, uniform baseline `4/16 = 25.0%`). It computes exact one-sided binomial tail probabilities (`p_val_z`, `p_val_p`) for each wallet:

- **Minimum sample gate:** If either wallet has `< 4` mined blocks, returns neutral `50.0` (`wt 0.15`, `low`).
- **Z-Anomaly evaluation:** A wallet is classified Z-high when `z_rate ≥ 30%` and `p_val_z < 0.02`. Both Z-high yields `82.0` (`wt 1.40`, `medium`); one Z-high vs. one normal yields `20.0` (`wt 1.20`, `medium`).
- **P-Anomaly evaluation:** A wallet is classified P-high when `p_rate ≥ 65%` and `p_val_p < 0.03`. Both P-high yields `78.0` (`wt 0.85`, `medium`); mismatch yields `22.0` (`wt 0.85`, `medium`).
- **Uniform fallback:** Returns `50.0` (`wt 0.20`, `low`).

### Accuracy & Evidentiary Reliability

With `≥ 4` blocks per wallet, the strict binomial thresholds (`p < 0.02` for Z-Anomaly, `p < 0.03` for P-Anomaly) keep random false positives low and capture unusual early-era nonce-generator bugs missed by Patoshi byte-band checks alone. The lower weight on P-Anomaly (`0.85` vs. `1.40` for Z-Anomaly) deliberately mitigates signal redundancy with `nonce_patterns`.

### Drawbacks & Failure Modes

- **Inert on small block counts:** Most 2009–2010 P2PK addresses mined only `1` block, forcing this check into its `50.0` (`wt 0.15`) neutral fallback.
- **Partial correlation with `nonce_patterns`:** Patoshi LSB values `[0..58]` heavily populate first nibble `[0..3]`, meaning P-Anomaly partially echoes Patoshi attribution rather than supplying a wholly independent observation.
- **Zero discrimination on modern miners:** Uniformly distributed modern ASIC nonces trigger the non-discriminating `50.0` fallback.
- **Cannot separate two uniform miners:** Two unrelated miners with normal nibble distributions both appear identical (`50.0`).

---

## 3. Hardware Generation & Byte-Order Scan (`hardware_generation`)

**Category:** `miner_hardware` · **Score Range:** `16.0–82.0` · **Weight:** `0.25–1.35` · **Confidence:** `low` to `high` · **Citations:** 2010 GPU Pioneers; Lerner (2020 Machine); BitMEX Research (2018)

### Plain-Language Explanation

Early Bitcoin miners went through sharp hardware and software transitions between 2009 and 2013: stock CPUs scanned nonces linearly starting from `0` in host little-endian order (concentrating solutions in low most-significant bytes, `MSB < 16`), 2010 OpenCL/CUDA GPU kernels (`poclbm`, `diablo`, `getwork`) introduced byte-swapped endianness (`LSB < 16` outside Patoshi) or reverse/split-range thread scans, and multi-GPU farms burned through `extraNonce` values orders of magnitude faster than desktop CPUs. This check infers each wallet's hardware generation and tests whether both targets are compatible.

### How It Works

`extract_nonce_scan_profile` computes binomial tail tests (`p < 0.01`) on `MSB < 16` (baseline `1/16`), `LSB < 16` (`1/16`), `MSB ≥ 240` (`1/16`), and split-half `MSB ∈ [0..15] ∪ [128..143]` (`2/16`), along with median difficulty, pool tags, and intra-wallet pre-BIP34 `extraNonce` turnover speed (`implied_mhs = median(ΔextraNonce / Δt) × 2³² / 10⁶`). Each wallet is assigned one tier: `modern_asic_or_pool` (`min_height ≥ 227,836`, `med_diff ≥ 100,000`, or tagged pool), `patoshi_custom_cpu`, `early_gpu_bytereverse`, `reverse_scan_miner`, `multithread_split_range`, `stock_cpu_host_le`, `multi_gpu_farm` (`≥ 350 MH/s`), `early_gpu_fast` (`≥ 25 MH/s`), or `uniform_or_small_sample`.

- **Small samples (`< 4` blocks):** Only fires if one wallet is pre-GPU (`height ≤ 54,316` or CPU tier) vs. `modern_asic_or_pool` (`16.0`, `wt 1.0`, `medium`), or if intra-wallet turnover differs sharply (`≥ 30 MH/s` vs. `< 12 MH/s` → `18.0`, `wt 1.2`, `medium`); otherwise returns `N/A`.
- **Full comparison (`≥ 4` blocks):** Incompatible regimes (CPU vs. GPU/ASIC, reverse-scan mismatch, or `stock_cpu_host_le` vs. `patoshi_custom_cpu`) score `18.0` (`wt 1.35`, `high`); host-LE CPU vs. high-difficulty (`≥ 500`) uniform GPU scores `22.0` (`wt 1.15`, `medium`). Matching rare tiers (`reverse_scan_miner`, `multithread_split_range`, `multi_gpu_farm`) score `82.0` (`wt 1.15`, `medium`); matching `stock_cpu_host_le` / `early_gpu_bytereverse` / `early_gpu_fast` score `76.0` (`wt 1.15`, `medium`); matching `patoshi_custom_cpu` scores `78.0` (`wt 0.60`, `medium`, reduced to avoid double-counting `nonce_patterns`); generic uniform fallback scores `52.0` (`wt 0.25`, `low`).

### Accuracy & Evidentiary Reliability

This check excels as a **high-confidence negative discriminator** (`18.0`, `high`) ruling out the possibility that two wallets were mined by the same physical machine across incompatible hardware architectures. As a positive signal, its accuracy is moderate because it identifies a *class* of hardware/client rather than a unique serial number.

### Drawbacks & Failure Modes

- **Class-level collision:** Hundreds of independent 2009 users ran stock `bitcoind` (`stock_cpu_host_le`), and thousands of 2010–2011 miners ran identical OpenCL kernels (`early_gpu_bytereverse`), yielding `76.0` even for unrelated operators.
- **Hardware upgrades create false negatives:** A single individual who mined on a laptop CPU in 2009 and upgraded to Radeon GPUs in late 2010 will trigger a `18.0` regime mismatch.
- **High block-count threshold:** Requires `≥ 4` blocks per wallet for full byte-order classification, returning `N/A` on most single-block Satoshi-era targets unless era/turnover contrasts sharply.
- **Difficulty saturation:** Once network difficulty exceeded ~`500` in late 2010, even host-LE CPUs wrapped the 32-bit nonce frequently, erasing `MSB < 16` skew into uniformity.

---

## 4. ExtraNonce Continuity (`extranonce_continuity`)

**Category:** `miner_hardware` · **Score Range:** `16.0–96.0` · **Weight:** `0.15–2.60` · **Confidence:** `low` to `high` · **Citations:** Lerner (2013, 2020 Machine); BitMEX Research (2018)

### Plain-Language Explanation

Before BIP34 activated at block `#227,836` (March 2013), Bitcoin's coinbase `scriptSig` contained a sequential numeric counter called `extraNonce` stored in the miner's RAM. Every time a CPU exhausted all `2³²` header nonces, it incremented `extraNonce` by `1` and kept hashing. Because a continuously running machine never reset this counter between blocks, plotting `extraNonce` against block timestamp across two wallets mined by the same machine traces a tight, monotonically rising straight line whose slope equals the machine's exact hashrate. After BIP34, Stratum pools replaced numeric counters with fixed-width binary slots, so MinerDNA shifts to comparing slot byte widths.

### How It Works

- **Pre-BIP34 (`max_height < 227,836`):** Parses integer `extraNonce` values from coinbase push token `1` and interleaves both wallets chronologically. If the temporal gap between wallets exceeds `14 days`, returns `18.0` (`wt 1.3`, `medium`). With `≥ 3` combined blocks, computes cross-wallet monotonicity (`mono_rate`) and linear regression (`stats.linregress`) yielding `R²`, slope, and implied speed `H = slope × 2³² / 10⁶ MH/s`:
  - Continuous linear match (`slope ≥ 0`, `mono_rate ≥ 0.80`, `R² ≥ 0.85`): scores `min(96.0, 82.0 + 14.0 × R²)` (`wt 2.60`, `high` — highest hardware weight in the engine).
  - Disjoint or resetting trajectory (`mono_rate < 0.50`, `R² < 0.35`, or `slope < 0`): scores `16.0` (`wt 2.10`, `medium`).
  - Partial alignment: scores `56.0` (`wt 1.00`, `low`).
  - Exactly `2` blocks combined (`1` block A + `1` block B): if `0 ≤ ΔextraNonce ≤ 50`, `Δt ≤ 24h`, and implied hashrate lies in `0.05–500 MH/s`, scores `86.0` (`wt 1.90`, `medium`); otherwise `18.0` (`wt 1.70`, `medium`).
- **Post-BIP34 (`height ≥ 227,836`):** Compares modal Stratum `extraNonce` byte length (`extra_nonce_len`). Mismatched lengths (e.g., `6B` vs. `9B`) score `22.0` (`wt 1.10`, `medium`); matching non-8-byte lengths score `68.0` (`wt 0.70`, `medium`); matching standard 8-byte slots score neutral `52.0` (`wt 0.25`, `low`).

### Accuracy & Evidentiary Reliability

On pre-BIP34 targets with `≥ 3` interleaved blocks, this is one of the most accurate hardware-level attribution signals in Bitcoin archaeology (`R² ≥ 0.85`, `wt 2.60`), because maintaining a single linear RAM counter across interleaved payouts strongly indicates one continuously running process. Post-BIP34, its positive accuracy drops to coarse software-slot matching, though differing byte lengths remain reliable for separating distinct pool architectures.

### Drawbacks & Failure Modes

- **Client reboots destroy continuity:** Restarting `bitcoind` reset `extraNonce` to `1`. Two wallets mined by the *same physical machine* across a reboot—or more than `14 days` apart—fail continuity and receive a negative score (`16.0–18.0`).
- **Two-block coincidence vulnerability:** With only `1` block per wallet (`2` points total), any two independent miners active on the same day whose `extraNonce` values happen to satisfy `0 ≤ Δen ≤ 50` and `0.05–500 MH/s` receive `86.0` unless disambiguated by `neighbor_ransac_cloud`.
- **No physical tracking post-BIP34:** Modern Stratum pools allocate randomized or per-worker `extraNonce1 + extraNonce2` spaces, eliminating numeric slope continuity; standard 8-byte slots are non-unique across pools.
- **Overlapping mid-2010 slopes:** As network participation expanded above block `#20,000`, multiple miners with comparable CPU speeds produced overlapping linear trajectories (BitMEX Research 2018).

---

## 5. Neighbor RANSAC ExtraNonce Cloud (`neighbor_ransac_cloud`)

**Category:** `miner_hardware` · **Score Range:** `14.0–92.0` · **Weight:** `2.00–2.40` · **Confidence:** `high` · **Citations:** Lerner (2013); OrganOfCorti & TechMiX (2014); BitMEX Research (2018)

### Plain-Language Explanation

Standard `extranonce_continuity` struggles when each wallet mined only a single block—two points always define a line, so you cannot tell whether both blocks belong to the same CPU run or two unrelated machines. This check solves that problem by fetching the surrounding neighborhood of pre-BIP34 blocks (`±N` blocks around each target, or querying an offline local Era Index) and reconstructing every active miner's continuous `extraNonce` slope track using RANSAC. Even with `1` block per wallet, placing both blocks onto the exact same `10+`-block linear track provides strong evidence of a shared uninterrupted CPU run—even for non-Patoshi miners.

### How It Works

`fit_ransac_extranonce_tracks` (`context_cloud.py`) pools all target and neighbor pre-BIP34 blocks with valid `extraNonce` integers and iteratively extracts up to `10` disjoint monotonic tracks:

1. Evaluates candidate anchor pairs `(bi, bj)` within `14 days` where `ΔextraNonce ≥ 0` and implied speed lies in `0.05–2,000 MH/s`.
2. Collects inlier blocks whose `extraNonce` residual falls within `tol = max(5.0, min(35.0, 0.04 × ΔextraNonce))`.
3. Walks contiguously forward and backward from the anchor, breaking cleanly whenever a reboot reset (`cur_en < prev_en − 5`) or a `> 3 day` gap occurs, requiring `≥ 4` contiguous inliers.
4. Fits OLS regression to the winning inlier run and accepts the track only if `slope ≥ 0` and `R² ≥ 0.85`, then removes its blocks and repeats.

If Wallet A and Wallet B share a recovered track, the check scores `92.0` (`inliers ≥ 6` and `R² ≥ 0.95`) or `88.0` (`wt 2.40`, `high`). If A and B sit on **separate concurrent tracks** with overlapping block-height intervals, it scores `14.0` (`wt 2.00`, `high`). If neighbor fetching is disabled or no track overlap exists, it returns `N/A`.

### Accuracy & Evidentiary Reliability

Among MinerDNA's strongest pre-BIP34 signals (`high` confidence both positively and negatively). In live mainnet validation, fetching just `±20` neighbor blocks enabled RANSAC to link Satoshi Block `#9` and Block `#10` onto an `11`-inlier track (`#2..#13`, `R² = 0.971`, `~42.24 MH/s`, scoring `92.0`) while separating concurrent Dec 2009 rigs (`14.0`). Importantly, unlike Patoshi LSB tests, RANSAC works equally well on **non-Patoshi** 2009–2012 solo miners.

### Drawbacks & Failure Modes

- **Pre-BIP34 only (`height < 227,836`):** Completely inapplicable to blocks mined after March 2013.
- **Requires neighbor-block retrieval:** Skipped (`N/A`) unless `--neighbor-window` / `--deep` is enabled or a local Era Index SQLite archive is present; larger windows increase API request latency.
- **Multi-rig same-owner false negatives:** If a single human ran two distinct CPUs simultaneously (as observed in the December 2009 Awakening cluster, where two siblings belonging to the same entity mined on separate concurrent slopes `[30163..30827]` and `[30170..30821]`), RANSAC accurately detects two separate machines (`14.0`), lowering `miner_score` unless on-chain signals override it.
- **Track crossing & narrow windows:** If two independent miners' slopes intersect at the exact same `(timestamp, extraNonce)` within `±5` tolerance, or if the `±N` window is too narrow to gather `≥ 4` inliers from the same run, track assignment can fragment or misassign an intersection point.

---

## 6. Clock Skew & Mining Era (`clock_skew_and_era`)

**Category:** `miner_hardware` · **Score Range:** `8.0–64.0` · **Weight:** `0.20–1.70` · **Confidence:** `low` to `high` · **Citations:** Lerner (2020 Timestamps); arXiv:2501.11091 (2025)

### Plain-Language Explanation

Every block header includes a miner-declared Unix timestamp (`nTime`). Comparing when two wallets mined their blocks immediately reveals whether a single physical machine could plausibly have mined both (a 2009 CPU and a 2016 ASIC separated by 7 years cannot be the same device). When two wallets mined in the same era, subtracting Bitcoin's Median Time Past (`mediantime`, the median timestamp of the prior 11 blocks) from each block's header timestamp reveals persistent local PC clock drift.

### How It Works

Computes `era_gap_years` between the two wallets' mined-block timestamp intervals and per-block skew `skew = timestamp − mediantime` (also recording negative parent-delta rates for evidence):

- **Multi-year era separation:** Gap `> 5.0 years` scores `8.0` (`wt 1.70`, `high`) and also triggers `scorer.py`'s global era-gap guardrail capping the pair's overall score at `35.0` unless strong on-chain proof (`≥ 75.0`) overrides it. Gap `1.0–5.0 years` scores `25.0` (`wt 1.10`, `medium`).
- **Co-temporal clock offset (`≤ 1.0 year` gap):** When both wallets have `≥ 4` blocks, runs a two-sided Mann-Whitney U test (`stats.mannwhitneyu`). If `p < 0.03` and median skew differs by `> 600s`, scores `24.0` (`wt 1.00`, `medium`); if median skew matches within `≤ 240s`, scores `64.0` (`wt 0.55`, `medium`). On smaller samples (`< 4` blocks), scores `60.0` (`wt 0.35`, `diff ≤ 300s`), `54.0` (`wt 0.20`, `diff ≤ 1500s`), or `32.0` (`wt 0.50`, `diff > 1500s`), all `low` confidence.

### Accuracy & Evidentiary Reliability

Highly reliable as a **temporal impossibility filter** preventing spurious cross-era hardware links (e.g., 2009 vs. 2015 wallets). Moderately informative when separating two contemporaneous rigs whose local clocks drifted apart by more than `10 minutes`. Appropriately assigned low positive weights (`0.20–0.55`) because clock agreement alone is non-unique.

### Drawbacks & Failure Modes

- **NTP synchronization kills uniqueness:** Almost every properly NTP-synced computer or mining server shares nearly identical `nTime − mediantime` offsets, so matching skew (`60–64`) offers minimal positive proof.
- **Poisson variance dominates small samples:** Because `mediantime` tracks the 6th-oldest of the preceding 11 blocks, normal randomness in block discovery intervals easily shifts `nTime − mediantime` by `1,000+` seconds on a 1–2 block sample even with a perfectly accurate clock.
- **Modern `nTime` rolling:** Modern ASICs intentionally increment header timestamps forward by several seconds to gain extra hash search space, obscuring true system-clock offset.
- **Separates devices, not necessarily long-term entities:** A single early adopter who mined on a laptop in 2009 and later bought ASICs in 2016 will be penalized at `8.0` (and capped at `35.0`) unless on-chain linkage connects their wallets.

---

## 7. Block Time Differences (`block_time_differences`)

**Category:** `miner_hardware` · **Score Range:** `8.0–80.0` · **Weight:** `0.20–1.60` · **Confidence:** `low` to `medium` · **Citations:** Lerner (2020 Timestamps); Neudecker & Hartenstein (FC 2019); Li, Campajola & Tessone (2020); arXiv:2501.11091 (2025)

### Plain-Language Explanation

Even within the same week, how consecutive block timestamps behave relative to one another exposes whether they came from one clock or competing miners. A single local PC clock advances monotonically—it should never stamp Block `N + 1` with an earlier timestamp than Block `N`. Conversely, when one miner solves two strictly consecutive blocks back-to-back without waiting for peer-to-peer block propagation, the inter-block interval is often ultra-short (`0–60s`). Finally, Satoshi's Patoshi miner exhibited a documented `≥ 300`-second minimum gap after bootstrap block `#500`.

### How It Works

Skipped (`N/A`) if `era_gap > 5.0 years`. Otherwise evaluates four ordered sub-checks:

1. **Cross-wallet timestamp inversions:** Sorts all blocks from A and B by height and counts pairs within `≤ 10` blocks where `h₂ > h₁` across opposite wallets but `t₂ < t₁`. Any inversion (`n > 0`) triggers `max(8.0, 20.0 − 4.0 × (n − 1))` (`wt 1.60`, `medium`).
2. **Consecutive ultra-short bursts (`0 ≤ Δt ≤ 60s`):** Checks adjacent heights (`|h_a − h_b| == 1`) with `0 ≤ Δt ≤ 60s`, explicitly excluding Patoshi-vs-Patoshi pairs (`≤ 54,316`) where the 300s rule applies. Any burst scores `80.0` (`wt 1.30`, `medium`).
3. **Patoshi `≥ 300s` floor consistency (`500 ≤ height ≤ 54,316`):** Computes each wallet's fraction of blocks with `timestamp − prev_block_timestamp ≥ 300s`. Both `≥ 85%` scores `74.0` (`wt 1.10`, `medium`); mismatch (`≥ 85%` vs. `≤ 40%`) scores `24.0` (`wt 1.10`, `medium`).
4. **Mined-block UTC hour cosine similarity (`≥ 4` blocks each):** Fallback computing `30.0 + 45.0 × max(0, cos)` (`wt 0.50`, `low`). Smaller samples with `0` inversions score `55.0` (`wt 0.20`, `low`).

### Accuracy & Evidentiary Reliability

Strong medium-confidence negative signal when cross-wallet timestamp inversions appear across close heights (historic independent-clock inversion rates average ~`2–3%` per arXiv:2501.11091, whereas Patoshi exhibited `0` inversions). Provides credible corroboration on consecutive `0–60s` zero-propagation bursts and multi-block Patoshi `≥ 300s` adherence.

### Drawbacks & Failure Modes

- **Multi-server pools and `nTime` rolling cause false inversions:** One mining pool running multiple Stratum nodes with slight clock skew—or ASICs rolling `nTime`—can legitimately stamp consecutive blocks out of order, falsely penalizing a same-entity pair.
- **Poisson chance rate on `0–60s` bursts (~`9.5%`):** Under Bitcoin's 600-second exponential block arrival distribution, even two totally unrelated miners finding adjacent blocks have a `1 − e^(−60/600) ≈ 9.52%` chance of occurring within `60s` purely by coincidence.
- **Single-block `300s` floor noise (~`60.7%`):** Any single random Poisson block has an `e^(−300/600) ≈ 60.65%` probability of having `Δt ≥ 300s`, meaning two unrelated 1-block 2009 wallets have a `~36.8%` chance of both satisfying the `≥ 300s` floor and scoring `74.0`.
- **24/7 mining pools trivially match UTC cosine:** Two unrelated always-on pools both mine uniformly across all 24 UTC hours (`cosine ≈ 1.0`), producing a generic `75.0` (`wt 0.50`) fallback score.

---

# Part II: Mining Software & Block Template Forensics

These four checks analyze block header version flags, coinbase `scriptSig` strings, merged-mining commitments, and mempool block-construction habits. Because they reflect software configuration and pool templates rather than physical silicon, they are strongest at **separating distinct mining operations** and identifying **custom solo setups**, while requiring explicit caution around shared public pools.

## 8. Version Rolling (`version_rolling`)

**Category:** `miner_software` · **Score Range:** `12.0–85.0` · **Weight:** `0.30–1.80` · **Confidence:** `low` to `high` · **Citations:** BIP9 & BIP320 Protocol Specifications

### Plain-Language Explanation

Every Bitcoin block header starts with a 4-byte `nVersion` integer. Early Bitcoin versions incremented sequentially (`v1`, `v2`, `v3`, `v4`), whereas post-2016 BIP9 blocks set the top bits to `0x20000000` and modern Overt AsicBoost hardware flips the 16 middle bits standardized by BIP320 (`0x1FFFE000`) as an extra nonce space. Comparing `nVersion` regimes immediately separates pre-BIP9 vs. modern miners and catches rare custom firmware that rolls non-standard bits.

### How It Works

`extract_version_rolling` decomposes every mined block header version into `base`, `rolled_bits = version & ~0x20000000`, `bip320_bits = version & 0x1FFFE000`, and `non_bip320_bits = rolled_bits & ~0x1FFFE000`, then bitwise-ORs masks across each wallet's sampled blocks:

- **Era regime mismatch (legacy `< 0x20000000` vs. BIP9 `≥ 0x20000000`):** Scores `12.0` (`wt 1.50`, `high`).
- **Both legacy pre-BIP9:** Identical version sets score `56.0` (`wt 0.35`, `low`); differing legacy versions (e.g., `0x1` vs. `0x2`) score `20.0` (`wt 1.20`, `medium`).
- **Both BIP9+ with non-BIP320 bits active:** Identical non-BIP320 bitmask scores `85.0` (`wt 1.80`, `medium`); mismatched non-BIP320 bits score `18.0` (`wt 1.50`, `medium`).
- **Standard BIP320 comparison:** One rolling vs. one static BIP9 scores `22.0` (`wt 1.30`, `medium`); both static BIP9 (`rolled_mask == 0`) scores `62.0` (`wt 0.60`, `medium`); both standard BIP320 rolling scores `55.0` (`wt 0.30`, `low`).

### Accuracy & Evidentiary Reliability

High reliability (`high` confidence) for separating legacy from modern BIP9 miners and medium confidence for separating AsicBoost from static-version miners. Appropriately down-weighted (`0.30–0.35`) when both wallets simply use universal protocol defaults (`0x1` or standard BIP320).

### Drawbacks & Failure Modes

- **BIP9 soft-fork signaling collides with `non_bip320_bits`:** Soft-fork signaling bits (such as SegWit or Taproot activation bits inside bits `0..12`) sit outside the `0x1FFFE000` BIP320 mask. Two completely unrelated pools signaling the same soft fork during an activation window will share identical `non_bip320_bits` and spuriously score `85.0` (`wt 1.80`).
- **Low discriminatory value on standard defaults:** Almost all 2009–2012 miners produced `0x1` blocks, and almost all post-2018 ASIC pools roll standard BIP320 bits.
- **Bitwise-OR sample-size bias:** Because masks are OR'd across sampled blocks, a wallet with `2` blocks may fail to expose a non-standard or rolling bit that appears in a `20`-block wallet, causing a false mismatch.
- **Firmware upgrades:** One miner updating from non-AsicBoost firmware to BIP320 across separate wallets triggers a `22.0` penalty.

---

## 9. Coinbase Structure & Pool Tags (`coinbase_structure`)

**Category:** `miner_software` · **Score Range:** `8.0–88.0` · **Weight:** `0.75–2.10` · **Confidence:** `medium` to `high` · **Citations:** Romiti, Judmayer, Zamyatin & Haslhofer (WEIS 2019)

### Plain-Language Explanation

The coinbase transaction of every mined block carries an arbitrary `scriptSig` byte string where mining pools stamp their brand names (such as `/Foundry USA/`, `/AntPool/`, or `/slush/`), solo miners sometimes embed personal ASCII tags, and merged miners insert AuxPoW headers (`0xfabe6d6d`). Even untagged coinbase transactions carry structural software fingerprints in their transaction version, locktime, input sequence number, and script push-token count.

### How It Works

`parse_scriptsig` (`extractor.py`) decodes raw coinbase push tokens, extracts printable ASCII runs (`≥ 3` bytes), matches against `33` known pool regex signatures (`KNOWN_POOLS`), detects AuxPoW magic (`fabe6d6d`), and captures `(tx_version, tx_locktime, sequence)` and token-count tuples:

- **Known pool comparisons:** Two *different* known pools score `8.0` (`wt 2.10`, `high`). One tagged public pool vs. one untagged/solo wallet scores `14.0` (`wt 1.70`, `high`). Both using the *same* public pool score `66.0` (`wt 1.20`, `medium`) if ASCII tag Jaccard similarity `≥ 0.75` and AuxPoW matches, or `52.0` (`wt 1.00`, `medium`) with distinct worker sub-tags—and `scorer.py` automatically appends an explicit public-pool caveat.
- **Custom non-pool ASCII tags:** Both carrying custom non-pool tags with Jaccard `≥ 0.60` score `88.0` (`wt 2.00`, `high`); disjoint custom tags score `15.0` (`wt 1.80`, `high`); one custom-tagged vs. one untagged scores `20.0` (`wt 1.50`, `medium`).
- **Both untagged (early CPU / minimalist solo):** Matching `(tx_version, tx_locktime, sequence)`, push-token count, and AuxPoW flag scores `64.0` (`wt 0.75`, `medium`); mismatched defaults score `24.0` (`wt 1.20`, `medium`).

### Accuracy & Evidentiary Reliability

High accuracy (`high` confidence) for distinguishing rival mining pools (`8.0`) and for linking private/solo miners who embed identical distinctive custom tags (`88.0`). Capping shared public pools at `66.0` prevents naive false-positive clustering of unrelated pool payout wallets.

### Drawbacks & Failure Modes

- **Coinbase strings are unauthenticated and spoofable:** Bitcoin consensus imposes no authenticity check on coinbase ASCII bytes; a malicious or playful miner can copy another pool's or solo miner's tag verbatim.
- **Shared public pools are not single entities:** Hundreds of thousands of independent miners hash through Foundry USA, AntPool, or ViaBTC; while `66.0` alone barely exceeds the `65.0` cluster boundary, pairing it with neutral/compatible software signals can still nudge unrelated pool payout addresses toward false linkage unless the public-pool caveat is heeded.
- **Multi-pool operations suffer false negatives:** A single large farm pointing half its rigs at AntPool and half at F2Pool receives a harsh `8.0` (`wt 2.10`) divergence penalty.
- **Untagged early-era uniformity:** Every stock 2009–2010 `bitcoind` miner emitted identical untagged coinbase templates `(v1, locktime=0, seq=0xFFFFFFFF, 2 push tokens)`, giving unrelated early hobbyists a mild `64.0` match.

---

## 10. Coinbase Outputs & Merged Mining (`coinbase_outputs`)

**Category:** `miner_software` · **Score Range:** `12.0–82.0` · **Weight:** `0.20–1.40` · **Confidence:** `low` to `high` · **Citations:** BIP141 SegWit & Merged-Mining Sidechain Specifications

### Plain-Language Explanation

Modern coinbase transactions contain more than just the block reward payout: they embed `OP_RETURN` outputs committing to SegWit witnesses (`aa21a9ed`) and optional merged-mining or sidechain protocols (such as Rootstock `RSKBLOCK`, Syscoin, ExSat, CoreDAO, or Omni). They also reveal what address format the miner uses to receive rewards (`P2PK`, `P2PKH`, `P2SH`, `P2WPKH`, or `P2TR`). Matching an exact combination of merged-mining sidechains points to shared pool/template software.

### How It Works

`decode_op_returns` extracts protocol tags from all coinbase `OP_RETURN` outputs while `build_coinbase_info` records non-`OP_RETURN` payout script types. The analyzer strips standard `witness_commitment` first and evaluates Jaccard similarity across non-SegWit merged-mining protocols:

- **Merged-mining `OP_RETURN` active on either target:** Identical protocol set (`Jaccard = 1.0`) scores `82.0` (`wt 1.40`, `medium`); partial overlap scores `48.0` (`wt 1.00`, `medium`); disjoint protocols (`Jaccard = 0.0`) score `12.0` (`wt 1.40`, `high`).
- **No merged-mining protocols:** If both carry only standard SegWit `witness_commitment`, scores neutral `52.0` (`wt 0.20`, `low`). If payout script types are completely disjoint (e.g., `p2pk` vs. `p2pkh`), scores `20.0` (`wt 1.00`, `medium`). Compatible payout script types score `60.0` (`wt 0.45`, `low`).

### Accuracy & Evidentiary Reliability

High reliability for separating incompatible merged-mining stacks (`12.0`, `high`) and different reward script eras (`20.0`, `medium`). Sensibly down-weighted (`0.20–0.45`) when wallets share only universal defaults like SegWit commitments or standard `P2PK`/`P2PKH` payouts.

### Drawbacks & Failure Modes

- **Pool-template level, not hardware level:** Merged-mining combinations are configured by pool software, and multiple independent pools merge-mine the same popular sidechains (`RSKBLOCK`, `COREDAO`).
- **Template evolution causes false negatives:** A single miner or pool that turns on CoreDAO merged mining in 2024 or upgrades coinbase custody from `P2PKH` to `P2WPKH` triggers a strong divergence penalty (`12.0` or `20.0`).
- **Non-discriminating across early Bitcoin:** Nearly all 2009–2011 blocks had zero `OP_RETURN` outputs and paid to raw `P2PK`, returning `60.0` (`wt 0.45`) for all early miners alike.

---

## 11. Block Construction Policy (`block_policy`)

**Category:** `miner_software` · **Score Range:** `28.0–62.0` · **Weight:** `0.20–0.65` · **Confidence:** `low` · **Citations:** Bitcoin Core Mempool & Block-Template Forensics

### Plain-Language Explanation

Miners choose which mempool transactions to pack into a block—or whether to mine empty header-first ("SPV") blocks immediately after a new tip arrives. Comparing empty-block rates and average block fullness provides a light contextual check on whether two co-temporal wallets follow similar block-assembly policies.

### How It Works

Computes each wallet's empty-block fraction (`tx_count ≤ 1`) and mean block weight utilization (`mean(min(1.0, weight / 4,000,000))`). If the era gap exceeds `1 year`, scores `35.0` (`wt 0.20`, `low`). Within overlapping eras (`≤ 1 year`), if both `|empty_a − empty_b| ≤ 0.15` and `|util_a − util_b| ≤ 0.15`, scores `62.0` (`wt 0.50`, `low`); otherwise scores `28.0` (`wt 0.65`, `low`).

### Accuracy & Evidentiary Reliability

Intentionally MinerDNA's **weakest software check** (`confidence = "low"`, `wt ≤ 0.65`). It functions strictly as minor corroborating texture when comparing active pools within the same fee-market regime, and can never drive a link or separation by itself.

### Drawbacks & Failure Modes

- **External mempool demand overwhelms miner preference:** In 2009–2010, every miner mined nearly empty blocks because almost nobody was transacting; today, almost every competitive pool mines `~99.8%` full blocks whenever the mempool is backlogged. Thus unrelated miners trivially match (`62.0`) in both regimes.
- **Extreme small-sample sensitivity:** A single empty block mined during a `3`-block sample shifts `empty_rate` by `33%`, exceeding the `15%` threshold and triggering a spurious `28.0` mismatch.
- **Weight-unit distortion on pre-SegWit blocks:** Dividing pre-2017 block sizes (`≤ 1 MB`) by `4,000,000` weight units compresses real differences in historical soft block-size caps (e.g., `250 KB` vs. `750 KB`).

---

# Part III: On-Chain Graph & Behavioral Forensics

These seven checks examine transaction histories, spending graphs, cryptographic signature structure, multi-year dormancy patterns, cross-chain hard forks, and wallet software habits. Crucially, `scorer.py` splits them into **Strong On-Chain Signals** (direct key-control or tightly synchronized graph evidence that can link wallets independently of hardware) and **Supporting Behavioral Habits** (strictly capped so matching software defaults or timezones can never create a false-positive cluster).

## 12. Direct & 1-Hop On-Chain Transaction Graph (`onchain_graph`)

**Category:** `onchain_graph` *(Strong On-Chain)* · **Score Range:** `20.0–98.0` · **Weight:** `0.50–3.00` · **Confidence:** `low` to `high` · **Citations:** Meiklejohn et al. (ACM IMC 2013); Romiti et al. (WEIS 2019); Nick (2015); Harrigan & Fretter (2016)

### Plain-Language Explanation

The most established technique in Bitcoin forensics is tracing how coins move directly between addresses. If Wallet A and Wallet B both sign inputs inside the exact same regular transaction (**Common-Input-Ownership Heuristic, or CIOH**), the entity constructing that transaction necessarily possessed both private keys at once. Sweeping coins into the same destination address, transferring funds directly, or receiving payouts from the same non-dust funding address provide progressively weaker 1-hop graph links.

### How It Works

For `block:<height>` targets, checks whether the partner address directly appears in the block's coinbase payout outputs (`98.0`, `wt 2.50`, `high`). For standard addresses, inspects `wa.txs ∪ wb.txs` through two mandatory pre-filters before scoring:

- **CoinJoin Shield (`_is_likely_coinjoin`):** Transactions with `≥ 10` distinct input addresses and `≥ 3` equal-value outputs are quarantined from CIOH and sweep/funder sets.
- **Tribute/Dust Spam Shield (`is_dust_or_spam_tx`):** Unsolicited incoming receipts `< 50,000 sats` (or `< 100,000 sats` in batch transactions with `≥ 10` outputs) are stripped from direct transfers and shared funders, neutralizing modern dusting campaigns targeting famous early addresses.

Signals are then scored in strict evidentiary priority:

1. **Non-CoinJoin CIOH co-spend:** `95.0` (`wt 3.00`, `high` — maximum weight in MinerDNA; enforces an overall score floor `≥ 82.0` / `≥ 85.0` and `high` confidence in `scorer.py`).
2. **Direct transfer + shared sweep destination:** `88.0` (`wt 2.50`, `high`).
3. **Shared outgoing sweep/consolidation destination(s):** `82.0` (`wt 2.20`, `high` if `≥ 2` sinks else `medium`).
4. **Direct non-dust transfer:** `76.0` (`wt 1.80`, `medium`).
5. **Shared non-dust funding source:** `65.0` (`wt 1.20`, `low`).
6. **CoinJoin-only co-input:** `20.0` (`wt 0.50`, `low`).
7. **No 1-hop link found:** `N/A` (`wt 0.00` — never penalizes separated cold wallets).

### Accuracy & Evidentiary Reliability

CIOH co-spending delivers the highest empirical precision of any standard Bitcoin heuristic (documented `~95–99%+` precision on non-CoinJoin wallets by Meiklejohn et al. 2013 and Nick 2015). Combined with MinerDNA's dust filter—which stripped over `370` spam receipts across Satoshi Block 9, Block 3,654, and the 2011 Whale benchmark without a single false merge—it is extremely robust. Lower tiers (`direct_transfer = 76.0`, `shared_funders = 65.0`) reflect genuine transactional association rather than proof of unified ownership.

### Drawbacks & Failure Modes

- **PayJoin (BIP78) & small CoinJoins defeat CIOH:** A 2-party PayJoin or a collaborative CoinJoin with `< 10` inputs bypasses `_is_likely_coinjoin` and falsely links sender and recipient at `95.0`.
- **Reused merchant/exchange deposit addresses mimic shared sweeps:** Two independent users sending coins to the same static merchant or exchange deposit address trigger `shared_sweeps` (`82.0`).
- **Direct payments are not always self-transfers:** Sending payment to a counterparty (e.g., Satoshi sending `10 BTC` from Block `#9` to Hal Finney in Block `#170`) scores `76.0` even though sender and recipient are distinct people.
- **Transaction window truncation:** High-volume wallets (thousands of txs) are capped at `max_txs` (`50–250`), so older linking transactions outside the fetched window produce false negatives.
- **Zero coverage of unspent coins:** Dormant coinbases never spent have no outgoing edges (`N/A`).

---

## 13. Multi-Hop Peel Chain & Bidirectional Graph (`peel_chain_2hop`)

**Category:** `onchain_graph` *(Strong On-Chain when `score ≥ 75.0`)* · **Score Range:** `35.0–88.0` · **Weight:** `0.45–2.40` · **Confidence:** `low` to `high` · **Citations:** Kappos et al. (USENIX Security 2022); Moser & Narayanan (FC 2022); Meiklejohn et al. (ACM IMC 2013)

### Plain-Language Explanation

Cautious entities often avoid co-spending two wallets directly, instead peeling funds through one or more intermediate change or sweep addresses before consolidating them downstream. This opt-in deep check (`--trace-hops 2..4` or `--deep`) follows high-confidence change/sweep outputs forward and funding inputs backward up to `4` hops while automatically halting at high-degree exchange or service hubs so clusters never collapse across innocent intermediaries.

### How It Works

Execution proceeds in three guarded stages across `fetcher.py`, `extractor.py`, and `analyzer.py`:

1. **Precision-Guarded Hop-1 Selection:** Selects up to `5` highest-value (`≥ 50,000 sats`) outgoing single-output sweeps or guarded change outputs (`detect_guarded_change_output`, requiring either self-address reuse or `≥ 2` unanimous independent votes with `0` conflicts among optimal change, power-of-ten rounding asymmetry, Satoshi-safe script-type preservation explicitly exempting `P2PK`, and fresh-vs-hub degree). Abstains on CoinJoins, equal outputs, and `≠ 2` spendable outputs.
2. **Dust-Aware Hub Shield (`_assess_hop_address`):** Blocks intermediate addresses exceeding `10` transactions (and immediately rejects `> 200` hard hubs) so exchange hot wallets are never traversed, **except** rescues addresses with `raw_tx_count ≤ 200` whose real non-dust count is `≤ 10` (`dust_rescued = True`). Shared Hop-2 sinks exceeding `20` transactions are also excluded.
3. **Convergence & Bidirectional Meet-in-the-Middle BFS:** Scores in priority order:
   - **2-hop `findNext2` CIOH convergence** (shared Hop-2 txids or co-inputs across non-hub Hop-1 addresses): `88.0` (`wt 2.40`, `high`).
   - **Direct Hop-1 transfer to partner target or partner's Hop-1 address:** `80.0` (`wt 1.90`, `medium`).
   - **Shared low-degree (`≤ 20 tx`) Hop-2 sweep sink:** `82.0` if peel tx templates `(version, rbf, locktime_nonzero)` match, else `80.0` (`wt 2.00`, `medium`).
   - **Bidirectional `2..4`-hop meet-in-the-middle path:** `82.0` (`wt 2.10`) for `≤ 3` hops, `78.0` (`wt 1.80`) for `4` hops (`medium`).
   - **Multi-hop forward convergence into shared low-degree sink:** `80.0` (`wt 1.90`, `medium`).
   - **Multi-hop backward shared funding ancestor:** `68.0` (`wt 1.30`, `low`).
   - **Hop-2 peel-step template match/mismatch only:** `62.0` / `35.0` (`wt 0.45`, `low`).

### Accuracy & Evidentiary Reliability

2-hop `findNext2` CIOH convergence is extremely precise: Kappos et al. (USENIX Security 2022) measured a `0.02%` false discovery rate under strict purity rules, strengthened here by consensus-voting change abstention and dust-aware exchange-hub blocking (proven in the 2011 Whale case study where Kraken deposit hubs were cleanly blocked). Accuracy tapers gradually at `3–4` hops and is weakest for backward shared funding ancestors (`68.0`, `low`).

### Drawbacks & Failure Modes

- **Conservative hub blocking creates false negatives:** Legitimate busy personal consolidation wallets with `> 10` real transactions are marked `hub_blocked`, severing valid multi-hop trails in favor of protecting precision.
- **Top-5 candidate cap & API latency:** Only the `5` largest-value Hop-1 outputs per wallet are expanded; smaller linking branches are ignored, and multi-hop BFS is off by default (`trace_hops = 1`) due to API overhead.
- **Change-heuristic error compounding over 3–4 hops:** Although single-hop abstention is strict, a single-output payment to an OTC broker or merchant looks indistinguishable from a self-sweep and can link distinct owners across `3–4` hops at `78–82`.
- **Batched transactions skipped:** Multi-output transactions (`> 2` spendable outputs) abstain from change selection, missing links routed through batched exchange/custody spends.

---

## 14. ECDSA DER Signatures (`ecdsa_signatures`)

**Category:** `onchain_graph` *(Strong On-Chain ONLY when `score ≥ 90.0`)* · **Score Range:** `20.0–96.0` · **Weight:** `0.35–2.80` · **Confidence:** `low` to `high` · **Citations:** Breitner & Heninger (FC 2019); Kalodner et al. (USENIX Security 2020 / BlockSci)

### Plain-Language Explanation

Whenever a legacy Bitcoin address spends funds, it broadcasts a DER-encoded ECDSA cryptographic signature `(r, s)` in its `scriptSig`. Different wallet libraries generate these signatures in measurably distinct ways: early 2009–2015 OpenSSL wallets produced "High-S" signatures half the time, modern Bitcoin Core (`v0.17+`) actively grinds nonces to guarantee compact "Low-R" (`≤ 32B`) signatures, and broken or custom random-number generators can accidentally reuse the exact same 256-bit `r` value across two different wallets.

### How It Works

`parse_der_signature` and `extract_ecdsa_fingerprint` (`extractor.py`) decode outgoing `scriptSig` DER signatures for each wallet, extracting normalized 256-bit `r` values, High-S rate (`s > SECP256K1_N / 2`), High-R rate (`r_len ≥ 33` or `r ≥ 2²⁵⁵`), DER lengths, and pubkey compression (`65B` vs. `33B`). Each wallet is profiled as `legacy_openssl_high_s` (`high_s > 0`), `modern_low_r_grinder` (`n_sigs ≥ 3` and `high_r == 0`), `standard_low_s_non_grinding` (`high_r > 0`), or `small_sample_low_s`:

- **Shared ECDSA `r`-value collision (`unique_r_a ∩ unique_r_b ≠ ∅`):** Scores `96.0` (`wt 2.80`, `high` — triggers Strong On-Chain elevation and `high` pair confidence).
- **Both `legacy_openssl_high_s`:** Scores `72.0` (`wt 0.90`, `medium` — supporting era clue only; does NOT qualify as Strong On-Chain).
- **Incompatible signing libraries** (`legacy_openssl_high_s` vs. `modern_low_r_grinder`, or `modern_low_r_grinder` vs. `standard_low_s_non_grinding`): Scores `20.0` (`wt 1.15`, `medium`).
- **Compatible generic Low-S traits:** Scores `56.0` (`wt 0.35`, `low`). Skipped (`N/A`) if either wallet has `0` parsed outgoing DER signatures.

### Accuracy & Evidentiary Reliability

A genuine `r`-value collision (`96.0`) carries near-certain mathematical specificity under standard cryptography (chance collision is `~2⁻¹²⁸`). Library-profile incompatibility (`20.0`) reliably distinguishes historic OpenSSL spends from modern Low-R grinding custody software (for example, cleanly separating Satoshi Block `#9` from the 2011 Whale's modern sweeps at `20.0` in MinerDNA's benchmark). Positive non-collision matches (`56–72`) are intentionally weak because millions of users share OpenSSL or Bitcoin Core.

### Drawbacks & Failure Modes

- **Blind to SegWit (`bc1q...`) and Taproot (`bc1p...`):** `extract_ecdsa_fingerprint` parses `inp.scriptsig_hex` only and does not read SegWit `witness` stacks or Schnorr signatures, returning `N/A` on modern native-SegWit/Taproot addresses.
- **Small-sample Low-R misclassification (`12.5%`):** With exactly `3` signatures, a standard non-grinding library has a `(1/2)³ = 12.5%` chance of drawing `3` Low-R signatures by chance and being mislabeled `modern_low_r_grinder`, falsely penalizing a sibling wallet (`20.0`).
- **Wallet migration across time:** One user who spent Wallet A with `bitcoind` in 2011 (`legacy_openssl_high_s`) and swept Wallet B with Bitcoin Core in 2025 (`modern_low_r_grinder`) receives a `20.0` mismatch penalty.
- **Systemic RNG bugs across unrelated victims:** Widespread flawed RNG implementations (e.g., the 2013 Android `SecureRandom` flaw or weak brainwallets using fixed nonces) can produce identical `r` values across completely unrelated users.

---

## 15. Synchronized Dormant Awakening (`dormant_awakening`)

**Category:** `onchain_graph` *(Strong On-Chain when `score ≥ 75.0`)* · **Score Range:** `25.0–90.0` · **Weight:** `0.35–2.20` · **Confidence:** `low` to `high` · **Citations:** Le Calvez / Coin Metrics (2020); Whale Alert (2020)

### Plain-Language Explanation

Long-term Bitcoin holders and early miners frequently sweep multiple cold-storage wallets during a single maintenance session—even when they carefully avoid co-spending inputs or reusing destination addresses. If two wallets each sat completely untouched for years and then suddenly broadcast their very first spends within the same hour (or the exact same block), the probability of independent coincidence is tiny.

### How It Works

`_dormancy_profile` inspects each wallet's confirmed transaction history to find the earliest non-dust (`≥ 50,000 sats` or coinbase) incoming receipt and the earliest outgoing spend. Both wallets must exhibit `≥ 365 days` (`≥ 1 year`) of dormancy before first spend; otherwise the check returns `N/A`. It computes `wake_dh = |wake_height_a − wake_height_b|`, `wake_dt`, and whether both first spends output to a shared destination script type (e.g., both migrating into `P2WSH`):

- **Within `≤ 6 blocks` (~1 hour):** Scores `90.0` (`wt 2.20`, `high`).
- **Within `≤ 144 blocks` (~24 hours):** Scores `84.0` if destination script types match, else `80.0` (`wt 1.80`, `medium`).
- **Within `≤ 1,008 blocks` (~1 week) and `min_dormancy ≥ 2.0 years`:** Scores `68.0` (`wt 1.10`, `low`).
- **More than `52,560 blocks` (> 1 year) apart:** Scores `25.0` (`wt 0.70`, `low`).
- **Intermediate separation (`1,009..52,560` blocks):** Scores `45.0` (`wt 0.35`, `low`).

### Accuracy & Evidentiary Reliability

Exceptionally high empirical accuracy for multi-year dormant vaults awakening within `≤ 6 blocks` (`90.0`, `high`). In MinerDNA's live benchmark, this signal was the decisive true-positive driver linking both the December 2009 Awakening siblings (`0` blocks apart in `#978,871` after `17` years dormant → overall `82.0`) and the 2011 80,000 BTC Whale wallets (`5` blocks apart after `14.3+` years dormant → overall `85.0`) despite zero direct CIOH co-spending.

### Drawbacks & Failure Modes

- **External market shocks induce correlated behavior:** Extreme price rallies, exchange solvency panics, wallet vulnerability disclosures, or major hard-fork claim rushes can cause *unrelated* dormant holders to move coins within the same day (`≤ 144 blocks`) or week (`≤ 1,008 blocks`), causing false positives at `68–84`.
- **Staggered cold-storage liquidation:** A single whale intentionally spacing out wallet sweeps over months or years triggers a negative score (`25.0` when `> 1 year` apart).
- **Pagination truncation errors:** If `max_txs` truncates a wallet's earliest receipt or earliest spend, measured dormancy or first-spend height can be miscalculated.
- **Narrow eligibility:** Skipped (`N/A`) for active wallets (`< 1 year` hold) and permanently unspent addresses.

---

## 16. Cross-Chain Fork Key Reuse (`crosschain_fork_reuse`)

**Category:** `onchain_graph` *(Strong On-Chain when `score ≥ 75.0`)* · **Score Range:** `78.0–96.0` · **Weight:** `1.80–3.00` · **Confidence:** `medium` to `high` · **Citations:** Harrigan et al. / TU Wien Cross-Chain Studies (2021); Kalodner et al. (USENIX Security 2020 / BlockSci)

### Plain-Language Explanation

When Bitcoin Cash (BCH, Block `#478,558`, August 2017) and Bitcoin SV (BSV, Block `#556,766`, November 2018) forked from Bitcoin, every pre-fork BTC holder received identical balances controllable by the **exact same private keys**. Many users who maintained flawless privacy on Bitcoin mainnet later swept their lower-value BCH or BSV fork coins together in a single transaction to dump them on an exchange—inadvertently broadcasting cryptographic proof that those BTC wallets share the same owner.

### How It Works

Opt-in check (`--cross-chain` or `--deep`) applicable to pre-fork legacy `1...` (`P2PKH`/`P2PK`) and `3...` (`P2SH`) addresses. `CrossChainForkFetcher` (`fork_checker.py`) queries Haskoin's public BCH API (converting to CashAddr and fetching up to `50` txs) and WhatsOnChain's public BSV API (inspecting up to `12` post-fork txs), filtering dust (`< 50,000 sats`), and evaluates four post-fork linkage tiers:

- **Shared post-fork co-spend txid on BCH or BSV:** `96.0` (`wt 3.00`, `high` — cryptographic proof of shared key control).
- **Shared BCH co-input addresses across post-fork spends:** `92.0` (`wt 2.80`, `high`).
- **Shared post-fork sweep/consolidation destination (`≥ 50,000 sats`) on BCH or BSV:** `86.0` (`wt 2.40`, `high`).
- **Direct post-fork transfer between targets on BCH or BSV:** `78.0` (`wt 1.80`, `medium`).
- **Disabled, post-fork address (`bc1...`), or no shared fork activity:** `N/A` (`wt 0.00`).

### Accuracy & Evidentiary Reliability

Cryptographic-grade precision (`96.0`, `high`) whenever a shared post-fork co-spend is observed, because signing inputs on BCH or BSV proves simultaneous control over the identical underlying secp256k1 private keys valid on Bitcoin mainnet.

### Drawbacks & Failure Modes

- **Legacy pre-fork addresses only:** SegWit (`bc1q...`) and Taproot (`bc1p...`) addresses did not exist at the 2017 BCH fork and are skipped automatically.
- **Reused fork-splitting or exchange deposit addresses:** Sweeping fork coins to a shared public exchange deposit address or third-party splitting service can falsely trigger `shared_sweeps` (`86.0`, `high`).
- **Third-party API rate limits & pagination caps:** Public Haskoin (`limit=50`) and WhatsOnChain (`[:12]` recent post-fork txs) endpoints enforce strict rate limits (`HTTP 429`, observed on Block `#3,654` during live benchmarking), which can cause silent false negatives on active addresses or during outages.
- **Indirect BSV input inference:** Because WhatsOnChain's history endpoint does not inline input addresses without extra calls, `_fetch_bsv` infers an outgoing spend when the target address is absent from `vout` (after filtering dust receipts), providing less input-level precision than BCH's full transaction endpoint.
- **Unclaimed fork coins produce no signal:** Holders who never touched BCH or BSV leave `crosschain_fork_reuse = N/A`.

---

## 17. Circadian Sleep & Activity Rhythm (`circadian_sleep`)

**Category:** `onchain_graph` *(Supporting Habit — never Strong On-Chain)* · **Score Range:** `26.0–72.0` · **Weight:** `0.20–0.80` · **Confidence:** `low` to `medium` · **Citations:** Mardia & Batschelet (1972); Berens (2009) / Zar (1999); Androulaki et al. (FC 2013); Monaco (SPIE 2015); Karaivanov (2020)

### Plain-Language Explanation

Humans live in specific timezones and typically stop initiating manual wallet transactions during their `6–8 hour` overnight sleep window. By mapping event timestamps onto a circular 24-hour clock (properly wrapping midnight `23:00 → 01:00`), MinerDNA tests whether each wallet follows a statistically real human circadian rhythm rather than 24/7 automation, and whether two wallets sleep during compatible or opposite hours of the day.

### How It Works

Selects the highest-signal timestamp channel available: prefers confirmed `outgoing_spends` (`≥ 6` per wallet), falling back to `mined_blocks` (`≥ 8` per wallet), while recording `extraNonce` restart timestamps (`≥ 4`) as supplementary evidence. For each wallet, `extract_circadian_profile` calculates circular mean UTC hour `μ`, resultant length `R̄`, the **finite-sample Rayleigh uniformity test** (`p_rayleigh`, Berens 2009 / Zar 1999 Eq. 27.4), a midnight-wrapping 6-hour and 8-hour minimum-activity scan (`_best_circular_quiet_window`, with `1,000`-permutation scan p-value), and Karaivanov's `05:00–11:00 UTC` quiet benchmark. Between wallets, `_mardia_watson_wheeler` runs the non-parametric two-sample **Mardia-Watson-Wheeler (MWW)** circular uniform-scores test (`χ²` for `min(n) ≥ 10`, or `1,000` permutations for smaller samples), circular phase distance `Δφ`, and 6-hour sleep-window Jaccard overlap:

- **24/7 mined-block guard:** On the `mined_blocks` channel, if both rigs are statistically uniform (`p_rayleigh ≥ 0.10` each), returns non-discriminating `52.0` (`wt 0.20`, `low`); if one is 24/7 (`p ≥ 0.15`) and the other is strongly circadian (`p < 0.01`), scores `28.0` (`wt 0.65`, `low`).
- **Antipodal schedules:** `p_mww < 0.02`, `Δφ ≥ 6.5h`, and `sleep_jaccard ≤ 0.25` scores `26.0` (`wt 0.80`, `medium`).
- **Aligned circadian rhythm:** At least one statistically periodic (`p_rayleigh < 0.05`) and (`p_mww ≥ 0.20`, `sleep_jaccard ≥ 0.50`, `Δφ ≤ 3.0h`) or (`sleep_jaccard ≥ 0.65`, `Δφ ≤ 1.5h`) scores `72.0` (`wt 0.80`, `medium`).
- **Loosely compatible (`p_mww ≥ 0.10`, `Δφ ≤ 4.5h`):** `60.0` (`wt 0.45`, `low`); ambiguous alignment: `45.0` (`wt 0.30`, `low`).

### Accuracy & Evidentiary Reliability

Statistically rigorous circular hypothesis testing that avoids classic linear-clock midnight boundary artifacts. Most accurate as a **corroborating exclusion check** (`26.0`) separating operators on opposite sides of the globe or distinguishing a 24/7 automated rig from a part-time human desktop miner. Low standalone positive precision because shared timezones are common across millions of people.

### Drawbacks & Failure Modes

- **Massive population collision:** Entire continents share identical 6-hour sleep windows (e.g., Europe or US East Coast), making positive phase alignment (`72.0`) strictly circumstantial.
- **Mempool confirmation jitter:** Block timestamps record *confirmation time*, not when the user clicked "send"; during network congestion, low-fee transactions can confirm hours into the user's sleep window.
- **Automated bots, travel & multi-person teams:** Scheduled treasury sweeps, exchange bots, shift workers, international travel, or multi-timezone corporate teams blur or erase individual sleep gaps.
- **High minimum event threshold:** Skipped (`N/A`) on dormant or low-activity wallets with `< 6` outgoing spends and `< 8` mined blocks.

---

## 18. Outgoing Transaction Software Behavior (`tx_behavior`)

**Category:** `onchain_graph` *(Supporting Habit — never Strong On-Chain)* · **Score Range:** `18.0–75.0` · **Weight:** `0.65` (fixed) · **Confidence:** `low` · **Citations:** Moser & Narayanan (FC 2022); Kalodner et al. (USENIX Security 2020 / BlockSci); Kappos et al. (USENIX Security 2022)

### Plain-Language Explanation

Different Bitcoin wallet apps construct outgoing transactions with distinct default quirks: whether they use transaction `v1` or `v2`, opt into Replace-By-Fee (RBF), set anti-fee-sniping `nLockTime` equal to the current block height, sort inputs and outputs lexicographically (BIP69), place change always first/last or randomly, emit uncompressed 65-byte vs. compressed 33-byte public keys, or broadcast historic zero-fee transactions. Comparing these traits checks whether two wallets were likely operated by the same wallet software family.

### How It Works

Requires `≥ 2` outgoing non-coinbase transactions per wallet (otherwise `N/A`). `extract_tx_fingerprint` extracts up to `7` behavioral traits and averages their sub-scores into a single score with fixed `weight = 0.65` and `confidence = "low"`:

1. **Tx version overlap:** `70.0` if version sets intersect, else `25.0`.
2. **RBF rate (`sequence < 0xFFFFFFFE`):** `max(15.0, 75.0 − 60.0 × |Δrbf|)`.
3. **Anti-fee-sniping locktime rate (`0 ≤ height − locktime ≤ 100`):** `max(15.0, 75.0 − 60.0 × |Δafs|)`.
4. **BIP69 canonical sorting rate:** `max(20.0, 75.0 − 55.0 × |Δbip69|)`.
5. **Uncompressed 65B vs. compressed 33B pubkey rate:** `max(15.0, 75.0 − 55.0 × |Δuncomp|)`.
6. **Zero-fee tx rate:** `max(20.0, 72.0 − 50.0 × |Δzf|)`.
7. **Guarded change-position bias** (requires `≥ 5` guarded change detections per wallet): `76.0` for matching `always_first` (`≥ 90%`) or `always_last` (`≤ 10%`), `64.0` for both `randomized` (`25–75%`), `24.0` for fixed vs. randomized, `48.0` for mixed.

*(UTC hour histograms are computed for telemetry but deliberately excluded from the numeric score to avoid double-counting `circadian_sleep`.)*

### Accuracy & Evidentiary Reliability

Purely a **low-confidence software-class corroborator**. It reliably flags gross client-era divergence (e.g., 2009 zero-fee `v1` uncompressed-key `bitcoind` vs. modern RBF/anti-fee-sniping Bitcoin Core), while `scorer.py` hard-caps weak on-chain habits so matching wallet defaults can never create a false-positive cluster.

### Drawbacks & Failure Modes

- **Millions of users share identical wallet defaults:** Any two independent modern Bitcoin Core or Electrum users share almost every single trait and trivially score `~70–75` against one another.
- **Software migrations cause false negatives:** One individual upgrading from legacy Bitcoin-Qt to Electrum, Ledger, or Sparrow across different years changes nearly every construction trait.
- **Small-sample noise (`≥ 2` spends):** On a single `1`-input, `2`-output transaction, outputs appear BIP69-sorted `50%` of the time purely by luck; meanwhile `change_index_bias` requires `≥ 5` guarded detections and frequently abstains.
- **SegWit/Taproot pubkey omission:** Pubkey compression inspection parses `scriptSig` only, skipping SegWit witness pubkeys.

---

# Part IV: Composite Scoring & False-Positive Guardrails

Understanding how `miner_forensics/scorer.py` combines these 18 individual signals is essential for interpreting final pairwise correlation scores accurately.

> [!IMPORTANT]
> <strong>Decomposed Two-Track Architecture:</strong> MinerDNA never dumps all 18 signals into a single flat average. Instead, it computes <code>miner_score</code> (weighted mean of active hardware + software checks <code>1–11</code>) and <code>onchain_score</code> (weighted mean of active graph + behavioral checks <code>12–18</code>) separately, then blends them using strict evidentiary guardrails that prevent weak software or behavioral coincidences from overriding physical impossibility or creating false merges.

### Blending & Guardrail Rules (`score_pair`)

| Active Evidence Regime | Composite Formula / Guardrail | Rationale |
| :--- | :--- | :--- |
| **Miner + Strong On-Chain** (`onchain_graph`, `peel ≥ 75`, `ecdsa ≥ 90`, `dormant ≥ 75`, `fork ≥ 75`) | `0.55 × miner_score + 0.45 × onchain_score`; floor `≥ 82.0` if `max_strong_onchain ≥ 90.0` | Allows verified key-control or synchronized vault sweeps to link one entity operating multiple rigs. |
| **Miner + Supporting Habits Only** (`tx_behavior`, `circadian_sleep`, non-collision `ecdsa`) | `miner_score + clamp((onchain_score − 50) × 0.15, −5.0, +5.0)` | Prevents shared legacy software habits (e.g., OpenSSL High-S + zero-fee `v1`) from overpowering hardware divergence. |
| **Strong On-Chain Only** (`miner_score = N/A`) | `onchain_score`; floor `≥ 85.0` if `max_strong_onchain ≥ 90.0` | Links non-mining whale or treasury wallets via direct graph, peel, dormancy, or fork evidence. |
| **Supporting Habits Only** (no mined blocks, no strong on-chain) | Hard cap at `min(55.0, onchain_score)` | Guarantees weak timezone or wallet-client habits can never cross the `65.0` clustering threshold. |
| **Multi-Year Era-Gap Guard** (`era_gap > 5.0 years` without strong on-chain `≥ 75.0`) | Hard cap at `min(35.0, overall)` | Blocks implausible single-machine attributions across `> 5`-year hardware spans. |

### Final Verdict & Clustering Thresholds

| Overall Score | Verdict Classification | Default Clustering (`threshold = 65.0`) |
| :--- | :--- | :--- |
| `80.0 – 100.0` | **Strongly Linked** | Merged into same connected entity cluster |
| `65.0 – 79.9` | **Probably Linked** | Merged into same connected entity cluster |
| `45.0 – 64.9` | **Weakly / Ambiguously Linked** | Kept separate (requires deeper evidence) |
| `25.0 – 44.9` | **Unlikely Linked** | Kept separate |
| `0.0 – 24.9` | **Independent / Unrelated** | Kept separate |

---

# References

1. **Mardia, K. V. & Batschelet, E. (1972).** *Statistics of Directional Data (Mardia-Watson-Wheeler Uniform Scores Test).* Academic Press.
2. **Berens, P. (2009) / Zar, J. H. (1999).** *CircStat: A MATLAB Toolbox for Circular Statistics.* Journal of Statistical Software, 31(10), 1–21.
3. **2010 GPU Pioneers (Hanyecz, ArtForz, puddinpop, m0mchil, tcatm, Garzik, Slush, 2010).** *Early Bitcoin OpenCL/CUDA GPU Mining, ByteReverse/SSE2 & getwork Protocol Transitions.* Bitcoin Historical Source Archives.
4. **Androulaki, E., Karame, G. O., Roeschlin, M., Scherer, T., & Capkun, S. (2013).** *Evaluating User Privacy in Bitcoin.* Financial Cryptography and Data Security (FC 2013).
5. **Lerner, S. D. (2013, 2019, 2020).** *The Well Deserved Fortune of Satoshi Nakamoto* (2013); *The Return of the Deniers and the Revenge of Patoshi* (2019); *A New Mystery in Patoshi Timestamps* (2020); *The Patoshi Mining Machine* (2020). Bitslog.
6. **Meiklejohn, S., Pomarole, M., Jordan, G., Levchenko, K., McCoy, D., Voelker, G. M., & Savage, S. (2013).** *A Fistful of Bitcoins: Characterizing Payments Among Men with No Names.* ACM Internet Measurement Conference (IMC 2013).
7. **OrganOfCorti & TechMiX (2014).** *Satoshi's Hashrate / Neighborhood Pool Watch (Patoshi Nonce Subrange Analyses).* Neighborhood Pool Watch.
8. **Monaco, J. V. (2015).** *Identifying Bitcoin Users by Transaction Behavior.* SPIE Defense + Security (Proc. SPIE 9497).
9. **Nick, J. (2015).** *Data-Driven De-Anonymization in Bitcoin.* ETH Zurich Master's Thesis.
10. **Harrigan, M. & Fretter, C. (2016).** *The Unreasonable Effectiveness of Address Clustering.* IEEE UIC 2016.
11. **BitMEX Research (2018).** *Satoshi's 1 Million Bitcoin.* BitMEX Research Blog.
12. **Breitner, J. & Heninger, N. (2019).** *Biased Nonce Sense: Lattice Attacks against Weak ECDSA Signatures in Cryptocurrencies.* Financial Cryptography and Data Security (FC 2019).
13. **Neudecker, T. & Hartenstein, H. (2019).** *Short Paper: An Empirical Analysis of Blockchain Forks in Bitcoin.* Financial Cryptography and Data Security (FC 2019).
14. **Romiti, M., Judmayer, A., Zamyatin, A., & Haslhofer, B. (2019).** *A Deep Dive into Bitcoin Mining Pools: An Empirical Analysis of Mining Shares.* WEIS 2019.
15. **Kalodner, H., Moser, M., Lee, K., Goldfeder, S., Plattner, M., Chator, A., & Narayanan, A. (2020).** *BlockSci: Design and Applications of a Blockchain Analysis Platform.* USENIX Security Symposium 2020.
16. **Karaivanov, D. (2020).** *Where Was Satoshi Nakamoto?* — The Chain Bulletin.
17. **Le Calvez, A. / Coin Metrics (2020).** *Block 3,654 / February 2009 50 BTC Coinbase Movement Analysis.* Coin Metrics.
18. **Li, S.-N., Campajola, C., & Tessone, C. J. (2020).** *Statistical Detection of Selfish Mining in Proof-of-Work Blockchain Systems.* Scientific Reports / IEEE ICBC.
19. **Whale Alert (2020).** *The Satoshi Fortune.* Whale Alert Research.
20. **Oskarsdottir, M. & Mallett, J. (2021).** *Strangely Mined Bitcoins: Empirical Analysis of Anomalies in the Bitcoin Blockchain Transaction Network.* PLOS ONE 16(9): e0258001.
21. **Harrigan, M. et al. / TU Wien Cross-Chain Research (2021).** *Reuse of Public Keys and Hard-Fork Clustering Across UTXO Cryptocurrencies.* arXiv.
22. **Kappos, G., Yousaf, H., Stutz, R., Rollet, S., Haslhofer, B., & Meiklejohn, S. (2022).** *How to Peel a Million: Validating and Expanding Bitcoin Clusters.* 31st USENIX Security Symposium.
23. **Moser, M. & Narayanan, A. (2022).** *Resurrecting Address Clustering in Bitcoin.* Financial Cryptography and Data Security (FC 2022).
24. **arXiv:2501.11091 Authors (2025).** *Bitcoin: A Non-Continuous Time System.* arXiv preprint.
