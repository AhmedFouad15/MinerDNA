# MinerDNA: Multi-Layer Hardware, Clock-Drift, and Cross-Chain Forensics for Satoshi-Era Bitcoin Miner Attribution and Dormant Cohort De-Anonymization

**Draft Manuscript v1.0 (Pre-Awakening Empirical Evaluation) — December 2026**
**Author:** Ahmed Fouad · **Repository:** `github.com/AhmedFouad15/MinerDNA` · **Docs:** `minerdna.gitbook.io/minerdna-docs`

---

## Abstract

Attributing early Bitcoin coinbase wallets (2009–2014) to their underlying physical mining rigs or real-world entities remains an unsolved forensic challenge whenever targets mined only a single block, never co-spent funds on-chain, or accumulated hundreds of unsolicited tribute-dust transactions over more than a decade of dormancy. Public blockchain commentary routinely conflates single-block Satoshi-era coinbase awakenings with Satoshi Nakamoto on the basis of isolated nonce coincidences (19.53% random false-positive rate per block), while standard Common-Input-Ownership heuristics (CIOH) fail entirely on unspent pay-to-public-key (P2PK) coinbases or suffer catastrophic false merges across exchange deposit hubs and dusting campaigns.

We present **MinerDNA**, an open-source, five-layer Bitcoin miner forensics framework grounded in **30 peer-reviewed and primary blockchain research studies**. MinerDNA strictly separates **Layer 0 per-wallet Patoshi attribution** (7 weighted Satoshi-era criteria with hard least-significant-byte caps and Whale Alert spend modifiers) from **18 independent pairwise correlation checks** decomposed into mining hardware/software signals (`miner_score`, 11 checks) and on-chain graph, cryptographic, temporal, and cross-chain signals (`onchain_score`, 7 checks). To penetrate the single-block, zero-transaction barrier without sacrificing precision, we introduce four domain-specific methodological advances: (i) **Track-Level Cohort Expansion** (N = 1 → N = 20+), projecting reboot-separated single-block wallets onto piecewise linear pre-BIP34 `extraNonce` RANSAC trajectories; (ii) **Two-Sided Neighbor-Bracket PC Clock Residuals** with a ±360 s NTP dead-zone and **Theil-Sen quartz crystal (RTC) drift extrapolation (ppm/day)** across reboots; (iii) **Byte-Level Coinbase, AuxPoW, Unspent-P2PK, and Intra-Block Template Policy Micro-Forensics**; and (iv) **5-Chain Fork and Airdrop Key Reuse** spanning live Bitcoin Cash (BCH), Bitcoin SV (BSV), and native protobuf eCash (XEC), plus deterministic CLAM and Bitcoin Gold (BTG) derivation. All evidence is governed by **five automated anti-false-positive guardrails**, including a **Single-Block / Zero-Tx Information Ceiling (≤ 62.0, low confidence)** that forbids clustering unspent single-block wallets on generic software defaults alone.

Across **77 automated `pytest` tests** (75 fast offline unit/integration/UI tests and 2 live mainnet calibration tests across 13 modules) and two live mainnet ground-truth benchmarks spanning blocks #9 to #323,095, MinerDNA achieves **10/10 pairwise ground-truth accuracy** and **7/7 exact entity cluster recovery** on the 2009–2012 cohort (45 pairs, TP = 3, FP = 0, TN = 7, FN = 0, neutralizing 370+ tribute-dust transactions) and **100.0% precision / 100.0% specificity (0 FP across 13 negative controls)** across an expanded 18-wallet, 153-pair 2009–2014 evaluation. Finally, Section 7 establishes a reproducible empirical evaluation protocol and structured reporting template prepared for our forthcoming live forensic study of the recently awakened Satoshi-era dormant wallet cohort.

**Keywords:** *Bitcoin Forensics, Proof-of-Work Fingerprinting, Patoshi Attribution, ExtraNonce RANSAC, Quartz Crystal Clock Drift, Dormant Coinbase Awakening, Cross-Chain Hard-Fork Clustering, Tribute-Dust Hygiene.*

---

## 1. Introduction

Since Bitcoin's genesis in January 2009, every movement of long-dormant 50 BTC coinbase rewards from the 2009–2010 "Satoshi era" has attracted intense scientific, market, and forensic scrutiny. Yet Bitcoin block headers and legacy pay-to-public-key (`P2PK`) coinbase outputs contain no hardware serial numbers, MAC addresses, or network identities. Consequently, ad-hoc forensic analyses routinely fail along two opposite axes:

1. **False-Positive Misattribution (Conflation):** Unsolicited "tribute" and spam dusting attacks send sub-50,000 satoshi outputs from common modern addresses to hundreds of famous 2009–2010 coinbases—creating spurious shared-funder edges between completely unrelated early miners. Meanwhile, isolated single-block nonce coincidences lead public analysts to mislabel independent 2009 hobbyists as Satoshi Nakamoto: because the empirically documented Patoshi nonce least-significant-byte (LSB) band `[0..9] ∪ [19..58]` spans `50` of `256` possible byte values, nearly **1 in 5 random blocks (`19.53%`)** satisfies the band purely by chance.
2. **False-Negative Blindness (The Single-Block / Zero-Transaction Wall):** Conversely, traditional blockchain clustering algorithms—most notably the Common-Input-Ownership Heuristic (CIOH) and change-address tracing—require wallets to spend coins together or route payouts through shared intermediaries. Early solo miners routinely generated a fresh `P2PK` keypair per mined block and never co-spent those UTXOs on Bitcoin mainnet, leaving `0` outgoing transactions and `N = 1` mined block per wallet.

### 1.1 Research Questions

To eliminate conceptual conflation between *identifying a shared device* and *identifying Satoshi Nakamoto*, this work explicitly separates three orthogonal research questions:

- **RQ1 (Same-Miner / Same-Device Attribution):** Given two or more Bitcoin addresses or mined block heights (`block:<height>`), can multi-layer Proof-of-Work, block-template, clock-drift, cryptographic, and cross-chain evidence reliably determine whether they were mined or controlled by the same physical machine or human entity—even when they never interacted directly on Bitcoin mainnet?
- **RQ2 (Patoshi / Satoshi Attribution):** Does a specific 2009–2010 coinbase target exhibit the composite hardware, timing, height-window, and spend-discipline signature of the **Patoshi** miner widely attributed to Satoshi Nakamoto, or can it be affirmatively excluded as an independent early hobbyist?
- **RQ3 (Information-Theoretic Precision Under Sparsity):** When comparing two unspent, single-block wallets (`N = 1`, `0` outgoing transactions) or multi-year public mining pools, how can an automated attribution engine maximize signal recovery (via neighbor-block context, crystal-clock drift, template forensics, and fork reuse) while enforcing strict statistical ceilings that keep false-positive merges at zero?

### 1.2 Summary of Contributions

This paper makes six concrete contributions to empirical cryptocurrency forensics:

1. **Unified Five-Layer Architecture Grounded in 30 Studies:** We synthesize 30 peer-reviewed papers and primary Bitcoin archaeological analyses into a single reproducible forensic engine (**MinerDNA**), cleanly decoupling Layer 0 Patoshi scoring (`7` criteria) from `18` pairwise analyzers partitioned into `miner_score` (`11` checks) and `onchain_score` (`7` checks).
2. **Track-Level Cohort Expansion (`N = 1 → N = 20+`):** Rather than comparing isolated single blocks directly, we fit piecewise linear RANSAC `extraNonce` trajectories across surrounding pre-BIP34 blocks (`±N` or offline SQLite `EraIndex`) and compare full sibling cohorts across reboots on hashrate tier, nonce distributions, clock offsets, and circadian phase.
3. **Two-Sided Neighbor-Bracket Clock Residuals & Quartz Crystal (RTC) Drift Extrapolation:** We replace lag-biased Median Time Past (`MTP`) offsets with two-sided Theil-Sen neighbor brackets (`h−5..h+5` or `h±1`), enforce a `±360 s` NTP dead-zone so synchronized clocks never trigger false links, detect fast-clock spikes and slow-clock dips directly, and extrapolate unsynced PC crystal drift (`ppm/day`) across rebooted RANSAC runs.
4. **Expanded Single-Block Micro-Forensics & 5-Chain Fork Reuse:** We integrate Bayesian Patoshi likelihood ratios, invariant fixed nonce bitmasks, disjoint BIP320 ASICBoost mask exclusion, AuxPoW tree geometry `(merkle_size, merkle_nonce)`, non-minimal `OP_PUSHDATA` quirks, unspent `P2PK` byte-level checks, intra-block mempool selection policy, and 5-chain fork/airdrop reuse (`BCH`, `BSV`, live Chronik protobuf `XEC`, plus deterministic `CLAM` and `BTG`).
5. **Five Automated Anti-False-Positive Guardrails:** We formalize and verify five explicit structural defenses—including Habit-Only Capping, 5-Year Era-Gap Capping, Tribute-Dust Hygiene, Dust-Aware Exchange-Hub Blocking, and the **Single-Block / Zero-Tx Information Ceiling (`≤ 62.0`, `low` confidence)**—verified across **77 automated `pytest` tests** (`13` modules).
6. **Live Mainnet Benchmarks & Awakened Satoshi-Era Cohort Protocol:** We report exact empirical results across two live 2009–2014 mainnet benchmarks (`10/10` accuracy on 2009–2012; `100.0%` precision / `0 FP` across `13` controls on 2009–2014) and provide a reproducible, publication-ready experimental framework (Section 7) for evaluating the newly awakened Satoshi-era dormant wallet cohort.

---

## 2. Background and Related Work

MinerDNA synthesizes five distinct streams of blockchain forensics, statistical physics, and security research encompassing **30 registered citations** (`miner_forensics/citations.py`).

### 2.1 Satoshi/Patoshi Archaeology and Early Hardware Physics

Sergio Demian Lerner [5, 16, 22, 24] established the foundational archaeology of early Bitcoin mining, identifying the **Patoshi** pattern across blocks `#0..#36,288` (later extended to `#54,316` in May 2010): (i) continuous, monotonically rising pre-BIP34 `extraNonce` slopes without per-block resets, (ii) restriction of the 32-bit header nonce's least-significant byte (`nonce & 0xFF`) to `[0..9] ∪ [19..58]` (`50/256 = 19.53%`), (iii) zero negative timestamp inversions across Patoshi blocks pointing to a single PC clock, and (iv) a post-bootstrap (`height ≥ 500`) minimum inter-block delta of `≥ 300 s`. OrganOfCorti and TechMiX [8] refined the LSB distribution into five 10-value sub-bands (`B0: 0..9`, `B1: 19..28`, `B2: 29..38`, `B3: 39..48`, `B4: 49..58`) separated by the forbidden gap `GAP: 10..18`, while documenting staged hashrate step-downs.

Crucially, subsequent studies introduced essential skeptical guardrails. BitMEX Research [14] demonstrated that late-2009 and 2010 `extraNonce` slopes (`> #20,000`, especially `#36,289..#54,316`) exhibit rising overlap with independent hobbyists, revising the high-confidence Satoshi tally to ~600,000–700,000 BTC. Whale Alert [23] audited `22,503` Patoshi blocks (~1,125,150 BTC) and established that core Patoshi coinbases remain overwhelmingly unspent aside from documented January 2009 test sends (e.g., Block `#9` spent at height `#170` to Hal Finney). Le Calvez / Coin Metrics [21] illustrated how Patoshi non-membership distinguishes an independent February 2009 miner (Block `#3,654`) moving 50 BTC rewards from Satoshi's reserve. Beyond Patoshi, historical Bitcoin archives [3] document the 2010 hardware transition from host little-endian stock CPUs (low `MSB < 16`) to `ByteReverse`/`getwork` OpenCL and CUDA GPUs (low `LSB < 16`), while Oskarsdottir and Mallett [26] identified two statistically persistent early nonce nibble anomalies in *PLOS ONE*: the penultimate-zero **Z-Anomaly** and extended first-nibble **P-Anomaly**.

### 2.2 Block Timing, Selfish Mining, and Non-Continuous Blockchain Clocks

Neudecker and Hartenstein [17] showed empirically that ultra-short intervals (`0 ≤ Δt ≤ 60 s`) between consecutive blocks occur disproportionately when the same miner discovers consecutive blocks with zero peer-to-peer block-propagation latency. Li, Campajola, and Tessone [25] extended consecutive-block run analysis via Miner Sequence Bootstrapping to detect non-Poisson mining streaks. Most recently, *Bitcoin: A Non-Continuous Time System* (`arXiv:2501.11091`) [30] modeled discrepancies between miner-declared header timestamps, Median Time Past (MTP), PC clock drift, and negative inter-block timestamp inversions (`Δt < 0`, historically ~2–3% across independent unsynchronized clocks). Our two-sided neighbor-bracket estimator and Theil-Sen RTC crystal-drift extrapolator directly operationalize and extend this clock-physics framework for single-block and rebooted early-miner attribution.

### 2.3 Mining Pool Signatures and Transaction-Graph Forensics

Romiti et al. [18] combined coinbase `scriptSig` ASCII pool markers with payout address clustering to map multi-address pool reward structures while highlighting why shared public pools must not be conflated with identical individual miners. On the spending graph, Meiklejohn et al. [6] and Ron and Shamir [7] established Common-Input-Ownership (CIOH) and change-address heuristics, while Spagnuolo et al. (*BitIodine*) [9] integrated graph clustering with off-chain attribution labels. Nick [11] and Harrigan and Fretter [12] quantified empirical CIOH accuracy and super-cluster dynamics, whereas Ermilov et al. [13] and Moser and Narayanan [28] demonstrated how unguarded heuristics trigger catastrophic cluster collapse. Kappos et al. [29] formalized `findNext2` peel-chain clustering at USENIX Security 2022, achieving a `0.02%` false discovery rate (FDR) via strict input-cluster purity and transaction-template consistency (`version`, `RBF`, `locktime`, script type).

### 2.4 Cryptographic Leakage, Cross-Chain Forks, and Circadian Biometrics

Breitner and Heninger [15] proved that weak ECDSA nonce generators leak structural biases and shared `r`-values across separate public keys, while Kalodner et al. (*BlockSci*) [19] introduced composable wallet-fingerprint heuristics (DER Low-R grinding vs. legacy OpenSSL High-S, locktime anti-fee-sniping) and cross-chain UTXO analysis. Cross-chain hard-fork studies [27] established that claiming or sweeping pre-2017 UTXOs on Bitcoin Cash (`BCH`) or Bitcoin SV (`BSV`) leaks shared private-key control linking otherwise untouched BTC addresses. Finally, directional-statistics foundations from Mardia and Batschelet [1] (Mardia–Watson–Wheeler uniform-scores test) and Berens / Zar [2] (finite-sample Rayleigh uniformity test) underpin behavioral time-of-day biometrics explored by Androulaki et al. [4], Monaco [10], and Karaivanov [20] (documenting Satoshi's `05:00–11:00 UTC` circadian sleep trough across 742 historical timestamps).

### 2.5 Research Gap Addressed by MinerDNA

| Prior Approach | Core Strength | Critical Failure Mode on Satoshi-Era Wallets | How MinerDNA Resolves It |
| :--- | :--- | :--- | :--- |
| **Isolated Patoshi LSB Check** | High recall on 2009 Patoshi blocks | `19.53%` single-block false positive rate; mislabels Dec 2009 awakenings | 7-criterion Layer 0 + Bayesian LR + hard LSB caps + Whale Alert spend penalties |
| **Pure Transaction-Graph CIOH** | Cryptographically strong when coins co-spend | Fails on `0`-tx unspent `P2PK` coinbases; poisoned by tribute dust & exchange hubs | Dust hygiene (`<50k sat`), dust-aware hub shield, plus 11 hardware/software PoW checks |
| **Single-Block ExtraNonce Inspection** | Links uninterrupted multi-block CPU sessions | Fails when target wallet has `N = 1` block or rebooted between blocks | Neighbor RANSAC Cloud + **Track-Level Cohort Expansion (`N = 1 → N = 20+`)** |
| **One-Sided MTP Clock Offset** | Captures extreme clock misconfigurations | `~55 min` one-sided lag confounds signal; synced clocks cause false matches | **Two-sided neighbor bracket** + `±360 s` NTP dead-zone + **Theil-Sen RTC drift (`ppm`)** |
| **BTC-Only / 2-Chain Fork Checks** | Catches main-chain or BCH/BSV sweeps | Misses eCash (`XEC`), 2014 `CLAM` airdrops, and `BTG` fork claims | **5-chain fork engine** (live `BCH`, `BSV`, Chronik protobuf `XEC` + `CLAM`/`BTG`) |

---

## 3. The MinerDNA Five-Layer Forensic Methodology

MinerDNA processes `2` to `200` Bitcoin targets—either standard addresses (`P2PKH`, `P2SH`, `Bech32`/`P2WPKH`, `P2WSH`, `Taproot`) or direct coinbase height tokens (`block:<height>`)—extracting normalized block headers, coinbase `scriptSig` tokens, payout scripts, intra-block transaction samples, `±N` neighbor blocks, spending graphs (`1–4` hops), ECDSA DER signatures, and multi-chain fork histories.

```
Targets (Wallets / block:<height>)
  ├─ Layer 0: Patoshi Attribution (7 checks, patoshi.py) ───────┐
  ├─ Layer 1: Hardware, Nonces, RANSAC & Cohort Exp. (5) ──┐    │
  ├─ Layer 2: Software, Coinbase Bytes & Block Policy (4) ─┼─► Miner Score (11)
  ├─ Layer 3: Two-Sided Clock/RTC, Timing & Circadian (3) ─┤    │
  │                                                        ├─► Scorer + 5 Guardrails
  └─ Layer 4: Graph, Peel, ECDSA, Dormancy & 5-Chain (6) ──┴─► On-Chain Score (7)
                                                               │
                                                               ▼
                                                   Verdicts, Clusters & Reports
```

### 3.1 Master Inventory of All 18 Pairwise Analyzers (`ALL_ANALYZERS`)

| # | Analyzer ID | Layer & Category | Primary Era | Max Weight | Evidentiary Tier / Breakthrough Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `nonce_patterns` | L1 · `miner_hardware` | 2009–2010 & biased ASICs | `2.40` | Bayesian Patoshi LR, sub-bands, invariant fixed nonce bitmasks |
| 2 | `nonce_nibbles` | L1 · `miner_hardware` | 2009–2011 (`≥ 4` blocks) | `1.40` | Penultimate-zero (Z) & first-nibble (P) `χ²` anomalies |
| 3 | `hardware_generation` | L1 · `miner_hardware` | 2009–2013 CPU→GPU→ASIC | `1.35` | Host-LE CPU (`MSB<16`) vs. ByteReverse GPU (`LSB<16`) & MH/s |
| 4 | `extranonce_continuity` | L1 · `miner_hardware` | Pre-BIP34 (`<#227,836`) & Stratum | `2.60` | Continuous RAM counter slope (`R² ≥ 0.85`) & Stratum byte widths |
| 5 | `neighbor_ransac_cloud` | L1 · `miner_hardware` | Pre-BIP34 via `±N` / EraIndex | `2.40` | Same-track RANSAC, **Track-Level Cohort Expansion**, **RTC drift** |
| 6 | `version_rolling` | L2 · `miner_software` | BIP9 / BIP320 ASICBoost | `1.40` | Rolling bitmask Jaccard + **disjoint BIP320 bitmask exclusion** |
| 7 | `coinbase_structure` | L2 · `miner_software` | All eras (33 pools + solo) | `2.20` | Pool tags, **AuxPoW `(size, nonce)`**, **non-minimal `OP_PUSHDATA`**, BIP141 witness |
| 8 | `coinbase_outputs` | L2 · `miner_software` | All eras (`P2PK`..`Taproot`) | `1.60` | **Unspent P2PK exact pubkey reuse**, `65B`/`33B`, merged-mining `OP_RETURN` |
| 9 | `clock_skew_and_era` | L3 · `miner_hardware` | All eras (`>5y` guard) | `1.50` | **Two-sided bracket residuals**, `±360 s` NTP dead-zone, fast/slow spikes |
| 10 | `block_time_differences` | L3 · `miner_hardware` | Pre-2011 & consecutive runs | `1.60` | Zero inversions, `≥ 300 s` Patoshi floor, `0–60 s` zero-latency bursts |
| 11 | `block_policy` | L2 · `miner_software` | All eras (sampled block txs) | `1.30` | **Intra-block tx selection**, fee-rate ordering, soft-cap, fee forfeiture |
| 12 | `onchain_graph` | L4 · `onchain_graph` | All spending eras | `3.00` | **Strong On-Chain**: CoinJoin-guarded CIOH, dust-filtered funders/sinks |
| 13 | `peel_chain_2hop` | L4 · `onchain_graph` | All spending eras (`1–4` hops) | `2.40` | **Strong On-Chain** (`≥ 75`): `findNext2` bidirectional BFS + hub shield |
| 14 | `ecdsa_signatures` | L4 · `onchain_graph` | Legacy & modern spends | `2.80` | **Strong On-Chain ONLY on `r`-collision (`≥ 90`)**; High-S/Low-R supporting |
| 15 | `dormant_awakening` | L4 · `onchain_graph` | `≥ 365 d` dormant vaults | `2.20` | **Strong On-Chain** (`≥ 75`): synchronized wakes (`≤ 6` / `≤ 144` blocks) |
| 16 | `crosschain_fork_reuse` | L4 · `onchain_graph` | Pre-fork UTXOs (**5 chains**) | `3.00` | **Strong On-Chain** (`≥ 75`): `BCH`, `BSV`, live protobuf `XEC`, `CLAM`, `BTG` |
| 17 | `circadian_sleep` | L3 · `onchain_graph` | `≥ 6` spends / `≥ 8` blocks | `0.80` | Supporting: Rayleigh uniformity, `6h/8h` sleep scan, MWW circular test |
| 18 | `tx_behavior` | L4 · `onchain_graph` | `≥ 3` outgoing spends | `0.65` | Supporting only: version, RBF, locktime, fee rate, output script template |

### 3.2 Layer 0: Per-Wallet Patoshi Attribution (`patoshi.py`)

Before pairwise comparisons run, Layer 0 independently scores each wallet's likelihood of belonging to Satoshi Nakamoto's Patoshi miner across seven structured checks: (1) presence of direct mined blocks, (2) active height window (`#0..#20,000` high-confidence core `[92.0, w=1.3]`, `#20,001..#36,288` Lerner core `[84.0, w=1.2]` with BitMEX caveat, `#36,289..#54,316` tail `[72.0, w=1.1]`, or post-`#54,316` hard exclusion `0.0`), (3) Patoshi nonce LSB rate in `[0..9] ∪ [19..58]` with exact binomial coincidence probability `p = P(X ≥ k | n, 50/256)` and OrganOfCorti sub-band decomposition, (4) zero timestamp inversions (`0` inversions vs. `≥ 1` inversion penalty), (5) Lerner's post-bootstrap (`height ≥ 500`) `≥ 300 s` parent-block floor, (6) Whale Alert spend discipline (`unspent` = `0` penalty; `early_2009_test_spend ≤ #1,000` = `0` penalty; `spent_2009_2010` = `-10.0` modifier; `spent_post_satoshi > #54,316` = `-25.0` modifier), and (7) clean legacy `v1` + `P2PK` + untagged coinbase template.

Two hard disqualification ceilings prevent false Patoshi positives regardless of era defaults: if `patoshi_lsb_rate == 0.0`, `satoshi_score` is capped at **`≤ 28.0`** (`high` confidence Non-Patoshi); if `patoshi_lsb_rate < 0.50`, `satoshi_score` is capped at **`≤ 48.0`**. Final verdicts classify wallets into **Likely Patoshi** (`≥ 72.0`), **Possible Patoshi / Inconclusive** (`52.0–71.9`), **Satoshi-Era Non-Patoshi Miner** (`< 52.0`), or **Post-Satoshi Era** (`0.0`).

### 3.3 Layer 1: Bayesian Nonces, Piecewise Linear RANSAC, and Track-Level Cohort Expansion

**Bayesian Patoshi Likelihood Ratios & Invariant Nonce Bitmasks (`nonce_patterns`):** For blocks mined at height `≤ 54,316`, we compute an era-calibrated per-block Bayesian likelihood ratio contrasting Patoshi's empirical distribution against a uniform 32-bit miner:

- `LR_inband = 0.995 / (50 / 256) ≈ 5.094×` for `LSB ∈ [0..9] ∪ [19..58]`
- `LR_gap = 0.0005 / (9 / 256) ≈ 0.0142×` for the forbidden OrganOfCorti/TechMiX gap `LSB ∈ [10..18]`
- `LR_out = 0.0045 / (197 / 256) ≈ 0.00585×` for `LSB ∈ [59..255]`

Multiplicative evidence across blocks cleanly quantifies how strongly a single out-of-band block excludes Patoshi (`0.00585×`) while preventing a single in-band block (`5.094×`) from masquerading as certainty. For multi-block wallets (`≥ 3` blocks each) outside the Patoshi era, we additionally compute the 32-bit invariant bitmask across all observed nonces (`fixed_zero = ~OR(nonces)` and `fixed_one = AND(nonces)`), detecting shared custom FPGA/ASIC nonce-partitioning firmware whenever `≥ 3` identical bit positions remain locked across both wallets.

**Piecewise Linear RANSAC ExtraNonce Decomposition (`fit_ransac_extranonce_tracks`):** Prior to BIP34 activation (`height < 227,836`), Bitcoin's coinbase `scriptSig` encoded an incrementing RAM `extraNonce` counter. MinerDNA fits iterative RANSAC linear slopes across neighboring blocks (`±20` to `±1,000` blocks via public Esplora or zero-API local `EraIndex` SQLite), requiring `inliers ≥ 4`, linear `R² ≥ 0.85`, physically plausible implied CPU/GPU hashrate `Ĥ = (ΔextraNonce / Δt) × 2³² ∈ [0.05, 2000.0] MH/s`, and monotonic run splitting so client reboots (`extraNonce` resets or `> 3 d` gaps) cleanly partition into distinct tracks.

**Track-Level Cohort Expansion (`N = 1 → N = 20+`):** When two single-block wallets (`A` and `B`) mined blocks separated by a client reboot or days/weeks of downtime, they lie on *different* RANSAC tracks (`T_A ≠ T_B`) and standard same-track matching fails. Track-Level Cohort Expansion (`compare_track_cohorts` in `context_cloud.py`) promotes wallet `A` (`N = 1`) to all `|T_A|` sibling blocks mined during the same continuous process run, and wallet `B` to all `|T_B|` siblings on track `T_B`. The engine then evaluates five hardware-level axes across the expanded cohorts: (i) implied physical hashrate ratio `max(Ĥ_A, Ĥ_B) / min(Ĥ_A, Ĥ_B)` (`+16.0` if `≤ 1.35×`; `-24.0` if `≥ 3.2×`), (ii) hardware regime equivalence (`patoshi_lsb`, `host_le_cpu`, `bytereverse_gpu`) with hard contradiction exclusions (`12.0` for Patoshi vs. non-Patoshi cohorts; `16.0` for `host_le_cpu` vs. `bytereverse_gpu`), (iii) two-sample Kolmogorov–Smirnov nonce LSB/MSB tests, (iv) Mann–Whitney U clock-skew comparison, and (v) circular 24-hour circadian phase alignment.

### 3.4 Layer 2: Byte-Level Coinbase, AuxPoW, Unspent-P2PK, and Intra-Block Template Micro-Forensics

When two single-block targets share no RANSAC track and zero outgoing transactions, deterministic software artifacts inside the coinbase transaction and block body remain permanently readable on-chain:

- **Disjoint BIP320 Version-Rolling Exclusion (`version_rolling`):** Modern Stratum/ASICBoost miners roll subset masks of the 16 BIP320 bits (`0x1FFFE000`). While overlapping masks indicate common firmware, *strictly disjoint* rolling masks (`mask_A & mask_B == 0`) with `≥ 2` bits each provide affirmative hardware/firmware exclusion.
- **AuxPoW Tree Geometry & Non-Minimal Push Encoders (`coinbase_structure`):** Beyond matching `33` historical and modern pool signatures and custom solo ASCII tags, `parse_scriptsig` decodes the exact 40-byte AuxPoW merged-mining commitment after magic `0xfabe6d6d`, extracting `(auxpow_merkle_size, auxpow_merkle_nonce)` tree geometry, flags non-minimal `OP_PUSHDATA` encoder quirks (`0x4c`/`0x4d` used where direct push suffices), tracks exact byte offsets of `extraNonce`, and detects non-zero BIP141 witness reserved values (`witness_nonce ≠ 00...00`).
- **Zero-Spend Unspent P2PK Micro-Forensics (`coinbase_outputs`):** Directly inspects raw coinbase `scriptPubKey` hex bytes without requiring any spending transaction: exact 65-byte (`4104...ac`) or 33-byte (`2102.../2103...ac`) public-key reuse across blocks yields high-confidence attribution (`90.0`), while compressed `33B` vs. uncompressed `65B` key-format divergence and coinbase output slot ordering (payout-first vs. `OP_RETURN`-first, plus merged-mining commitments `RSKBLOCK`, `syscoin`, `EXSAT`, `COREDAO`, `omni`) distinguish custom miner builds.
- **Intra-Block Transaction Selection Policy (`block_policy`):** Samples confirmed non-coinbase transactions inside mined blocks (`fetch_block_txs_sample`) to extract an empirical block-template fingerprint: empty-block rate, soft block-size cap adherence, non-coinbase fee-rate ordering adherence (strict descending `sat/vB` vs. priority/FIFO ordering), SegWit/RBF inclusion preferences, and explicit subsidy or transaction-fee forfeiture (a rare, highly distinctive solo-miner bug).

### 3.5 Layer 3: Two-Sided PC Crystal-Clock Residuals and Unsynced RTC Drift Extrapolation

A fundamental physical question in early Bitcoin forensics is whether each mining PC's motherboard quartz crystal oscillator (Real-Time Clock, RTC) leaves a trackable fingerprint in block header timestamps. Standard `32.768 kHz` PC quartz crystals exhibit manufacturing frequency tolerances of `±10` to `±100 ppm` (~`0.86` to `8.64 s/day` drift), and early 2009–2011 Windows/Linux hobbyists frequently ran unsynchronized or misconfigured system clocks. However, naive timestamp comparison fails for two critical reasons: (i) Bitcoin's one-sided `timestamp − mediantime` offset carries a built-in `~55 min` lag (the median of the prior 11 blocks), and (ii) the vast majority of NTP-synchronized machines cluster near `0 s` true offset—meaning two unrelated NTP-synced miners always appear "matched" unless guarded!

MinerDNA resolves both pitfalls through a three-part statistical model (`extractor.py`, `analyzer.py`, `context_cloud.py`):

1. **Two-Sided Neighbor-Bracket Residual (`compute_two_sided_clock_residual`):** For any mined block at height `h`, we estimate true network wall-clock time `t̂(h)` using a robust Theil-Sen linear intercept over surrounding external blocks `h−5..h−1` and `h+1..h+5` (requiring `≥ 2` blocks on each side; falling back to the immediate bracket `0.5 · (t[h−1] + t[h+1])`). The signed local PC clock residual is `r(h) = t(h) − t̂(h)`, canceling the `~55 min` MTP lag completely.
2. **Outlier-Only Matching & `±360 s` NTP Dead-Zone (`clock_skew_and_era`):** A block is classified as a **confirmed fast-clock spike** when `r(h) ≥ +600 s` *and* the next block reverses backward (`t[h+1] < t[h]`), or a **confirmed slow-clock dip** when `r(h) ≤ −600 s` *and* the block itself reverses behind its parent (`t[h] < t[h−1]`). Residuals inside `|r| < 360 s` fall inside the **NTP Dead-Zone** (`normal_synced`) and strictly return neutral weight so synchronized PCs never create false links. Conversely, two temporally nearby targets (`≤ 90 d`) exhibiting matching-sign outlier spikes within tolerance score **`78.0`**, while an extreme fast-clock outlier vs. a slow-clock or synced baseline scores **`16.0`** (affirmative exclusion).
3. **Theil-Sen Unsynced RTC Crystal-Drift Extrapolation (`fit_clock_drift_ppm`):** Across any RANSAC track with `≥ 6` bracketed external blocks spanning `≥ 2` days, we fit a robust Theil-Sen slope (`α = 0.90` confidence interval) of `r(h)` against elapsed wall time, yielding `drift_ppm = slope × 10⁶` (capped at `|ppm| ≤ 2000`). A track carries a statistically significant crystal-clock signal only if `|drift_ppm| ≥ 20 ppm` with a strictly non-zero 90% confidence interval and residual `MAD ≤ 240 s`, or a persistent unsynced offset `|median(r)| ≥ 300 s` with tight dispersion. When comparing two reboot-separated RANSAC tracks within `90` days (`compare_track_cohorts`), MinerDNA extrapolates the chronologically earlier track's linear RTC trajectory forward to the later track's midpoint:

`pred_later = intercept_earlier + (drift_ppm_earlier × 10⁻⁶) × (t_mid_later − t0_earlier)`

If `pred_later` and `obs_later` share the same outlier sign (`|obs_later| ≥ 280 s`) and fall within `tol = max(180 s, 0.30 · max(|pred|, |obs|))`, the cohort gains **`+12.0`** attribution points; if the extrapolated clock contradicts the later track by `≥ 540 s` on an extreme outlier (`≥ 600 s`), the cohort receives a **`−16.0`** exclusion penalty.

### 3.6 Layer 4: Dust-Immune Transaction Graph, Multi-Hop Peel Chains, ECDSA, Dormancy, and 5-Chain Fork Reuse

Layer 4 guards every transaction-graph check against adversarial spam and service hubs before scoring:

- **Tribute-Dust Hygiene (`is_dust_or_spam_tx`):** Strips non-coinbase inputs/outputs carrying `< 50,000 sat`, multi-output spray transactions (`≥ 10` recipients), and post-2013 micro-receipts (`< 0.001 BTC`) sent to pre-2013 addresses before evaluating shared funding sources, direct transfers, or change outputs.
- **Guarded CIOH & 2–4 Hop Bidirectional `findNext2` Peel Tracing (`onchain_graph`, `peel_chain_2hop`):** Rejects CoinJoin transactions (`≥ 10` distinct inputs with `≥ 3` equal-value outputs), applies a 5-vote change-output classifier (preventing the classic Satoshi `P2PK` trap where 50 BTC coinbase spends paid to a recipient `P2PK` and returned change to a fresh `P2PK`), enforces a dust-aware exchange-hub shield (`hub_blocked` whenever clean non-dust fan-in/fan-out exceeds service thresholds while rescuing heavily dusted solo wallets), and runs bidirectional meet-in-the-middle BFS up to `4` hops (`Kappos et al. 2022` `findNext2` rules, `FDR = 0.02%`).
- **ECDSA DER Signature Forensics & Synchronized Dormant Awakening (`ecdsa_signatures`, `dormant_awakening`):** Parses raw scriptSig/witness DER `(r, s)` pairs to detect exact nonce `r`-collisions (`score ≥ 90.0`, cryptographic Strong On-Chain proof) alongside supporting wallet-library profiles (`legacy_openssl_high_s` vs. `modern_low_r_grinder`). Independently, `dormant_awakening` flags coinbase UTXOs dormant `≥ 365` days that move within `≤ 6` blocks (`90.0`, Strong On-Chain) or `≤ 144` blocks (`80.0`) into matching destination script templates, even without co-spending.
- **5-Chain Cross-Chain Fork & Airdrop Key Reuse (`crosschain_fork_reuse`):** Even if two Bitcoin wallets never move a single satoshi on BTC mainnet, claiming their forked UTXOs on any post-snapshot ledger reveals shared private-key control. MinerDNA queries three live public mainnet APIs out of the box—**Bitcoin Cash (`BCH`, Haskoin, `#478,558+`)**, **Bitcoin SV (`BSV`, WhatsOnChain, `#556,766+`)**, and **eCash (`XEC`, live stdlib protobuf decoder against `chronik.e.cash`, `#661,648+`)**—and provides deterministic Base58Check address derivation plus configurable indexer hooks (`MINERDNA_CLAM_API_URL`, `MINERDNA_BTG_API_URL`) for **CLAM (`0x89` version prefix, May 2014 snapshot)** and **Bitcoin Gold (`BTG`, `0x26`/`0x17`, `#491,407+`)**.

---

## 4. Composite Scoring, Decomposition, and Five Anti-False-Positive Guardrails

A central design lesson from Ermilov et al. [13] and Moser and Narayanan [28] is that naively averaging strong cryptographic proofs with noisy behavioral habits produces both false merges (when two unrelated users share common wallet defaults) and false splits (when a single owner migrates old coins across new hardware). MinerDNA resolves this via explicit evidence decomposition (`scorer.py`):

1. **Dual Sub-Score Computation:** Active signals (`score ≠ None`, `weight > 0`) are aggregated separately into `miner_score` (weighted mean of `11` hardware/software signals) and `onchain_score` (weighted mean of `7` graph/cryptographic/behavioral signals).
2. **Strong On-Chain Classification:** Only five high-precision signals qualify as **Strong On-Chain Evidence**: any active `onchain_graph` link, `peel_chain_2hop ≥ 75.0`, `dormant_awakening ≥ 75.0`, `crosschain_fork_reuse ≥ 75.0`, or `ecdsa_signatures ≥ 90.0` (exact `r`-collision). `tx_behavior`, `circadian_sleep`, and non-collision ECDSA library profiles are strictly **Supporting Habits**.
3. **Asymmetric Evidence Blending:**
   - When *both* `miner_score` and Strong On-Chain evidence exist: `overall = 0.55 · miner_score + 0.45 · onchain_score`, with a floor `overall ≥ 82.0` if `max_strong_onchain ≥ 90.0`.
   - When *only* `miner_score` and Supporting Habits exist: `overall = miner_score + clamp((onchain_score − 50) × 0.15, −5.0, +5.0)`, ensuring shared legacy OpenSSL or zero-fee habits can nudge a score by at most `±5.0` points.
   - When *only* Strong On-Chain evidence exists (non-mining whale wallets): `overall = onchain_score` (floor `≥ 85.0` if `max_strong_onchain ≥ 90.0`).
   - When *only* Supporting Habits exist: `overall = min(55.0, onchain_score)` (hard-capped below the `65.0` cluster boundary).

### 4.1 The Five Automated Anti-False-Positive Guardrails

| # | Guardrail | Trigger Condition | Enforced Action (scorer.py / analyzer.py) |
| :--- | :--- | :--- | :--- |
| **G1** | **Supporting-Habit Cap** | No mined-block comparison and no Strong On-Chain signal (only `tx_behavior`, `circadian_sleep`, or non-collision `ecdsa_signatures`) | Hard-caps `overall ≤ 55.0` alone, or `±5.0` pt nudge alongside `miner_score` |
| **G2** | **5-Year Era-Gap Cap** | `era_gap_years > 5.0` between mined blocks without Strong On-Chain proof (`≥ 75.0`) | Hard-caps `overall ≤ 35.0` (`Unlikely Linked`) with explicit era caveat |
| **G3** | **Tribute-Dust Hygiene Shield** | Non-coinbase tx `< 50,000 sat`, `≥ 10`-recipient spray, or post-2013 micro-receipt (`< 0.001 BTC`) on pre-2013 wallet | Filtered out before CIOH, shared-funder, and Hop-1 expansion |
| **G4** | **Dust-Aware Exchange-Hub Shield** | Hop-1/Hop-2 intermediary exhibits high clean (non-dust) fan-in/fan-out degree | Marks `hub_blocked = True`, halting traversal while rescuing dusted solo wallets |
| **G5** | **Single-Block / Zero-Tx Information Ceiling** | Both targets have exactly `1` mined block, `0` outgoing txs, no Strong On-Chain proof, and zero breakthrough signals (`neighbor_ransac_cloud ≥ 72`, `extranonce ≥ 80`, `nonce ≥ 80`, `coinbase_structure ≥ 80`, `coinbase_outputs ≥ 80`, `block_policy ≥ 74`, `version_rolling ≥ 80`, `clock_skew ≥ 76`) | Hard-caps **`overall ≤ 62.0`** (strictly below the `65.0` clustering threshold) and forces **`confidence = low`** |

Pairwise verdicts map cleanly onto five calibrated bands: **Strongly Linked** (`80.0–100.0`), **Probably Linked** (`65.0–79.9`), **Weakly / Ambiguously Linked** (`45.0–64.9`), **Unlikely Linked** (`25.0–44.9`), and **Independent / Unrelated** (`0.0–24.9`). Connected-component entity clustering (`cluster_wallets`) creates edges exclusively where `overall ≥ 65.0`.

---

## 5. System Architecture, Resilience, and Automated Verification (`77` Tests)

MinerDNA is implemented in Python (`miner_forensics/`) with three interfaces—a CLI (`minerdna analyze|inspect|index-era|serve`), an interactive single-page web application (`Investigate`, `Inspect`, `Era Index`, plus `/docs` GitBook proxy), and publication exports (`JSON`, standalone `HTML`, `Markdown`, and `PDF`).

- **Multi-Provider Failover & Local Infrastructure:** Public lookups automatically fail over across `blockchain.info` (preserving oldest+newest legacy pagination), `api.blockchain.info/haskoin-store/btc`, `blockstream.info`, `mempool.space`, Haskoin `BCH`, WhatsOnChain `BSV`, and `chronik.e.cash` (`XEC` protobuf), governed by persistent SQLite response caching (`cache.sqlite`) and a per-host `HostRateLimiter` that automatically bypasses throttling on `localhost`. Operators can attach local **Bitcoin Core RPC**, **Electrum**, private **Esplora**, or the offline **`EraIndex` SQLite archive (`#0..#227,835`)** for zero-API neighbor RANSAC and cohort-expansion queries.
- **Strict OSINT Separation:** Optional Arkham Intelligence attribution (`ARKHAM_API_KEY`) is strictly read-only metadata; entity labels never influence `overall_score`, `miner_score`, `onchain_score`, `satoshi_score`, or cluster boundaries, and explicitly flag **CONFLICTING ENTITIES** if distinct external tags collide inside a single forensic cluster.

### 5.1 Automated Test Suite Inventory (`77` Tests Across `13` Modules)

Every forensic branch, guardrail, API failover, export format, and web endpoint is verified continuously via `pytest`:

| Test Module | Tests | Mode | Scope Verified |
| :--- | :--- | :--- | :--- |
| `tests/test_comprehensive_analyzers.py` | `13` | Offline | Full branch coverage across all 18 analyzers, 30 citations, RANSAC edge cases, scorer blending & caveats |
| `tests/test_tier1_indexing_and_hops.py` | `8` | Offline | `HostRateLimiter`, Electrum/RPC backends, `EraIndex` SQLite ingest & discovery, dust-aware hub shield, 4-hop BFS, `P2PK` derivation |
| `tests/test_fetcher_fork_cli_reports.py` | `7` | Offline | SQLite cache concurrency, provider failover, cross-chain partial-outage guards, HTML/MD/PDF exports, CLI validation |
| `tests/test_single_block_forensics.py` | `7` | Offline | Track-Level Cohort Expansion, intra-block template policy, XEC protobuf & CLAM/BTG forks, AuxPoW/P2PK micro-forensics, Bayesian LR, disjoint BIP320, Single-Block Ceiling `≤ 62.0`, two-sided clock spikes, Theil-Sen RTC drift extrapolation |
| `tests/test_arkham_attribution.py` | `6` | Offline | Arkham payload variants, caching/fail-fast, source-wallet provenance, conflict flagging, XSS/PDF sanitization |
| `tests/test_extractor.py` | `6` | Offline | Target validation, pre-/post-BIP34 `scriptSig` parsing, Patoshi LSB, BIP320 rolling, 2011–2014 pool signatures |
| `tests/test_phase2.py` | `6` | Offline | Dust hygiene blocking false funders, Z/P nibble anomalies, ECDSA DER parser, dormant awakening, RANSAC separation, fork PDF |
| `tests/test_analyzer.py` | `5` | Offline | Patoshi same-device linking, modern pool separation, public-pool caveats, CoinJoin-guarded CIOH, clustering |
| `tests/test_scenarios_satoshi_era.py` | `5` | Offline | 200-tx tribute dust storms, 1-block non-Patoshi RANSAC, dormant+2-hop+fork chains, adversarial FP resilience, 5-era matrix |
| `tests/test_phase3.py` | `5` | `4` Offline + `1` Live | CPU vs. ByteReverse GPU, Rayleigh/MWW circadian tests, Satoshi `P2PK` change trap, `findNext2` peel chains, live 2010 CPU/GPU |
| `tests/test_patoshi.py` | `4` | Offline | Citation registry, OrganOfCorti sub-bands, Patoshi score classifications, block-time differences, report citations |
| `tests/test_web_frontend.py` | `4` | Offline | All Web UI routes, async job progress & cancellation, Inspect/Era Index APIs, GitBook `/docs` proxy & offline fallback |
| `tests/test_live_smoke.py` | `1` | Live | End-to-end live Bitcoin mainnet calibration (Satoshi vs. Hal Finney vs. modern pools) |
| **Total Verified Suite** | **`77`** | **`75` Offline + `2` Live** | **`77 passed` (`0` failures, `0` regressions across all 13 modules)** |

---

## 6. Empirical Mainnet Evaluation (2009–2014 Ground-Truth Benchmarks)

Prior to evaluating the newly awakened Satoshi-era cohort (Section 7), we validated MinerDNA end-to-end against live Bitcoin, Bitcoin Cash, and Bitcoin SV mainnet APIs across two complementary ground-truth benchmarks.

### 6.1 Benchmark I: 2009–2012 Core Entity Recovery (`10` Wallets, `45` Pairs, `7` Entities)

Evaluated across `10` verified 2009–2012 Bitcoin addresses (`max_blocks = 4`, `max_txs = 250`, `neighbor_window = 20`, `check_forks = True`, `trace_hops = 2`, `cluster_threshold = 65.0`, total runtime `126.47 s`), MinerDNA achieved **10/10 ground-truth pairwise accuracy** (`TP = 3`, `FP = 0`, `TN = 7`, `FN = 0`) and recovered **exact 7/7 real-world entity clusters** while neutralizing **`370+` unsolicited tribute-dust spam transactions**.

| Ground-Truth Pair Comparison | Expected | Overall | Miner / On-Chain | Verdict & Decisive Forensic Drivers |
| :--- | :--- | :--- | :--- | :--- |
| **Satoshi Blk `#9` ↔ Satoshi Blk `#10`** | Same | **`78.9`** | `78.9` / `N/A` | **Probably Linked** (`neighbor_ransac_cloud = 92.0` on `#2..#13`, `11` inliers `R² = 0.971`; `extranonce = 86.0`) |
| **Dec 2009 Blk `#30,178` ↔ Sibling `#30,808`** | Same | **`82.0`** | `28.4` / `85.3` | **Strongly Linked** (`dormant_awakening = 90.0` at `0` blocks apart in `#978,871` into `P2WSH`) |
| **2011 80k Whale `#1` ↔ 2011 Whale `#2`** | Same | **`85.0`** | `N/A` / `78.8` | **Strongly Linked** (`dormant_awakening = 90.0` at `5` blocks, `onchain = 65.0`; Hop-1 exchange hubs blocked) |
| **Satoshi Blk `#9` ↔ Hal Finney Blk `#78`** | Distinct | **`35.3`** | `34.0` / `58.1` | **Unlikely Linked** (`nonce = 14.0`, `extranonce = 18.0`, Patoshi `85.4` vs. Non-Patoshi `15.5`) |
| **Satoshi Blk `#9` ↔ Dec 2009 Blk `#30,178`** | Distinct | **`57.9`** | `57.0` / `56.0` | **Weakly Linked** (`342.9 d` gap, Patoshi `85.4` vs. Non-Patoshi `35.0` divergence caveat) |
| **Satoshi Blk `#9` ↔ Feb 2009 Blk `#3,654`** | Distinct | **`57.6`** | `56.7` / `56.0` | **Weakly Linked** (`31.6 d` gap, `extranonce = 18.0`, Patoshi `85.4` vs. Non-Patoshi `47.1`) |
| **Dec 2009 Blk `#30,178` ↔ Feb 2009 `#3,654`** | Distinct | **`49.0`** | `51.2` / `35.3` | **Weakly Linked** (`dormant = 25.0` at `347,813` blocks apart, `300s = 24.0`) |
| **Slush Pool 2012 ↔ BitMinter 2012** | Distinct | **`23.8`** | `24.4` / `46.5` | **Independent** (`coinbase_structure = 8.0` Braiins vs. BitMinter, Stratum `6B` vs. `9B`) |
| **Satoshi Blk `#9` ↔ Slush Pool 2012** | Distinct | **`23.6`** | `21.0` / `67.8` | **Independent** (`4.1 y` gap, habit cap neutralized `ecdsa = 72.0` + `tx_behavior = 62.0` overlap) |
| **2011 Whale `#1` ↔ Satoshi Blk `#9`** | Distinct | **`20.0`** | `N/A` / `20.0` | **Independent** (`ecdsa_signatures = 20.0` Low-R grinder vs. legacy High-S OpenSSL) |

> [!TIP]
> <strong>Key Empirical Finding — Programmatic Resolution of the Block #30,178 Controversy:</strong> When 50 BTC from Block #30,178 (<code>16pLdM4...</code>, Dec 18, 2009) moved after 17 years dormant in Block #978,871, public screenshots briefly misattributed it to Satoshi Nakamoto because its nonce LSB (53) lies inside [19..58]. MinerDNA's Layer 0 immediately scored it <strong>35.0/100 (Non-Patoshi)</strong> after catching its 121 s parent-block delta (violating Lerner's ≥ 300 s floor) and post-#54,316 spend (−25.0 modifier), while simultaneously linking it at <strong>82.0/100 (Strongly Linked)</strong> to its co-awakening sibling Block #30,808 (<code>1NWSAnv...</code>, Patoshi score 20.9/100, LSB = 109).

### 6.2 Benchmark II: Expanded 2009–2014 Historical Miners (`18` Wallets, `153` Pairs, `10` Entities)

To evaluate hardware-era transitions from 2009 CPUs through 2011–2014 multi-wallet mining pools (`Braiins/Slush Pool`, `BTC Guild`, `50BTC`, `EclipseMC`, `Eligius`), we expanded the live mainnet suite strictly within 2009–2014 (`#9` to `#323,095`, `ALL_WITHIN_2009_2014 = True`), evaluating `22` ground-truth pairs (`9` same-entity, `13` cross-entity controls):

| Evaluation Metric | Result | Forensic Interpretation |
| :--- | :--- | :--- |
| **Precision (`TP / (TP + FP)`)** | **`100.0%`** (`5 / 5`) | Zero false merges across all 153 evaluated pairs |
| **Specificity (`TN / (TN + FP)`)** | **`100.0%`** (`13 / 13`) | All 13 cross-entity negative controls remained strictly unmerged (even with cross-pool on-chain overlap: `Braiins ↔ BTC Guild = 47.9`) |
| **Recall (`TP / (TP + FN)`)** | **`55.6%`** (`5 / 9`) | 100% recall (`5/5`) on 2009–2011 solo miners & whales (3-block Satoshi cluster `#9/#10/#13` at `78.7–78.9`, Dec 2009 `82.0`, 2011 Whale `85.0`) |
| **Multi-Year Public Pool Rotations (`4 FN`)** | **`50.1 – 62.0`** | Deliberate anti-conflation trade-off: `BTC Guild` (`62.0`, on-chain `74.7`), `EclipseMC` (`57.5`, on-chain `73.1`), `Braiins` (`53.9`, on-chain `71.8`), `50BTC` (`50.1`, on-chain `67.0`) stayed below `65.0` so distinct pool customers are never falsely merged |

---

## 7. Live Case Study: Newly Awakened Satoshi-Era Dormant Wallet Cohort

> [!NOTE]
> <strong>Draft Status — Ready for Empirical Insertion:</strong> This section defines the exact reproducible experimental protocol, research hypotheses, and publication tables for our forthcoming live forensic run on the recently awakened Satoshi-era dormant wallet chunk. Once the test run completes (<code>awakening_cohort.json</code>), every <em>TBD</em> cell below will be populated verbatim from MinerDNA's deterministic JSON output and re-compiled into the final camera-ready PDF.

### 7.1 Cohort Overview and Experimental Hypotheses

When a multi-wallet chunk of 2009–2010 coinbase rewards awakens after more than a decade of dormancy, four concrete forensic hypotheses must be tested simultaneously:

- **Hypothesis H1 (Patoshi Exclusion vs. Confirmation):** Do the awakened coinbases exhibit true Layer 0 Patoshi membership (`≥ 72.0` across LSB sub-bands, `≥ 300 s` gaps, and `0` inversions—minus spend penalty), or do they fail Patoshi LSB (`GAP`/`OUT` hits) and timing invariants like previously documented non-Patoshi awakenings (`#3,654`, `#30,178`, `#30,808`)?
- **Hypothesis H2 (Single Entity vs. Coordinated Multi-Miner Sweep):** Do the wallets belong to one physical mining machine (linked by shared pre-BIP34 RANSAC tracks, Track-Level Cohort Expansion hashrate/hardware equivalence, or RTC clock-drift continuity), or multiple concurrent machines owned by the same entity (low `miner_score` combined with `≥ 80.0` `dormant_awakening` / `peel_chain_2hop` / `onchain_graph` convergence)?
- **Hypothesis H3 (Single-Block Breakthrough Signal Efficacy):** For any wallets in the chunk that mined only `N = 1` block, which specific newly engineered signals—Track-Level Cohort Expansion, two-sided PC clock spikes/RTC drift, intra-block template policy, unspent-`P2PK` / `scriptSig` micro-forensics, or 5-chain `BCH`/`BSV`/`XEC` fork claims—produce verified linkage above the Single-Block Information Ceiling (`62.0`)?
- **Hypothesis H4 (Adversarial Dust & Exchange-Hub Resilience):** How many unsolicited tribute-dust transactions and high-degree consolidation/exchange hubs are automatically filtered without inducing false cross-entity links against known control addresses (`Satoshi Block #9`, `Hal Finney Block #78`, `Feb 2009 Block #3,654`)?

### 7.2 Reproducible Execution Protocol

To ensure exact auditability and zero parameter drift, the awakened cohort will be evaluated alongside three negative-control anchors (`12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S` [Satoshi Blk `#9`], `1AiBYt8XbsdyPAFvB8ELnL4eb2bArMf` [Hal Finney Blk `#78`], and `17XiVVooLcdCUCMf9s4t4jTExacxwFS5uh` [Feb 2009 Blk `#3,654`]) under fixed settings:

```bash
minerdna analyze --deep --trace-hops 2 --neighbor-window 50 --max-blocks 10 --max-txs 250 --cluster-threshold 65.0 --json awakening_cohort.json --pdf awakening_cohort_report.pdf <cohort_addresses_or_watchlist.xlsx>
```

*(Optionally paired with a pre-synced local `era_index.sqlite` covering the cohort's mining heights so all `±50`–`±200` neighbor RANSAC and RTC crystal-drift calculations execute offline with zero public API rate limiting.)*

### 7.3 Cohort Inventory and Layer 0 Patoshi Attribution (Table 7.1)

| Wallet ID / Label | Address | Mined Height(s) & Date | Nonce LSB & Sub-Band | Parent Δt (s) | Wake Block & Dormancy (yrs) | Layer 0 Patoshi Score & Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Awakened #1** | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* |
| **Awakened #2** | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* |
| **Awakened #3** | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* |
| **Awakened #4..N** | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* |
| **Control: Satoshi #9** | `12cbQLT...` | #9 (Jan 2009) | 0x1b (27, B1) | Exempt (<#500) | Early test #170 | **85.4** (Likely Patoshi) |
| **Control: Finney #78** | `1AiBYt8...` | #78 (Jan 2009) | 0x52 (82, OUT) | Exempt (<#500) | Post-Satoshi | **15.5** (Non-Patoshi, high) |

### 7.4 Pairwise Correlation, Cluster Recovery, and Breakthrough Telemetry (Table 7.2)

| Representative Pair / Cluster Edge | Overall | Miner / On-Chain | RANSAC / Cohort Expansion | Two-Sided Clock / RTC Drift (ppm) | 5-Chain Fork (BCH/BSV/XEC) | Dormant / Peel / CIOH | Verdict & Guardrail Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Intra-Cohort Pair A ↔ B** | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* |
| **Intra-Cohort Pair A ↔ C** | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* |
| **Cohort ↔ Satoshi #9 Control** | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* | *TBD (Expect < 65.0)* |
| **Cohort ↔ Finney #78 Control** | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* | *TBD (Expect < 65.0)* |

### 7.5 Preliminary Analytical Observations *(To Be Completed Post-Execution)*

- **Recovered Cluster Topology:** *TBD — Insert number of connected components at τ = 65.0, internal edge density, and whether all awakened addresses collapsed into one entity cluster or split into distinct historical mining cohorts.*
- **Hardware vs. On-Chain Attribution Balance:** *TBD — Document whether linkage was driven primarily by pre-BIP34 hardware/RANSAC/RTC tracks, synchronized awakening block deltas, destination script consolidation, or cross-chain BCH/BSV/XEC sweeps.*
- **Dust & Hub Neutralization Count:** *TBD — Report total spam/dust receipts stripped and Hop-1/Hop-2 exchange hubs blocked across the cohort.*
- **Patoshi Hypothesis Outcome (H1):** *TBD — Report aggregate Patoshi LSB rate across the awakened cohort, exact binomial coincidence p-value, ≥ 300 s rule compliance, and definitive classification.*

---

## 8. Threats to Validity, Methodological Limitations, and Ethics

Rigorous forensic research requires stating explicitly what a system **cannot** prove:

1. **Probabilistic Inference vs. Cryptographic Proof:** Except for exact ECDSA nonce `r`-collisions, direct private-key reuse across `P2PK` coinbases, and co-signed multi-input transactions under strict CoinJoin filtering, mining-header signals (nonce LSBs, `extraNonce` slopes, crystal-clock residuals, template policies) yield *probabilistic forensic evidence*, never mathematical identity proofs.
2. **Indistinguishability of Identical Stock Hobbyists:** Two unrelated 2009 miners running unmodified stock `bitcoind v0.1.5` weeks apart on NTP-synchronized commodity CPUs produce identical `v1` headers, uniform nonces, empty blocks, and near-zero clock residuals. MinerDNA's **Single-Block / Zero-Tx Information Ceiling (`≤ 62.0`, `low` confidence)** explicitly prevents false clustering in this regime rather than fabricating certainty.
3. **Quartz Crystal Noise and Modern Timestamp Rolling:** Real-world PC clock offsets are subject to periodic NTP re-synchronization, manual clock corrections, and modern ASIC timestamp rolling (`nTime` rolling as extra nonce space). Restricting clock attribution strictly to confirmed two-sided outliers (`|r| ≥ 600 s` with directional block inversions) and `≥ 6`-block Theil-Sen drift fits (`|ppm| ≥ 20`, `90% CI` non-zero) minimizes false positives at the deliberate cost of lower recall on synced rigs.
4. **Public Pool Rotation Recall Trade-Off:** As observed in Benchmark II (Section 6.2), MinerDNA intentionally prevents public pool ASCII tags alone from merging separate addresses (`coinbase_structure = 52.0`), trading recall on multi-year pool key rotations for `100.0%` cross-entity precision (`0 FP`).
5. **Upstream API Coverage & Non-Public Fork Indexers:** Free public blockchain endpoints impose pagination limits and transient `HTTP 429` throttling, while public `CLAM` and `BTG` explorers currently suffer widespread downtime—addressed in MinerDNA via multi-provider failover, local `EraIndex`/RPC/Electrum support, and self-hosted indexer URL hooks.
6. **Ethical Conduct & Research Scope:** All data analyzed by MinerDNA consists exclusively of publicly broadcast, immutable blockchain ledger records and opt-in authenticated OSINT metadata. MinerDNA never attempts to compromise private keys, scrape gated services, or assert legal attribution of real-world individuals; every exported report carries explicit analytical caveats.

---

## 9. Conclusion and Future Work

We presented **MinerDNA**, a transparent, five-layer forensic framework bridging early Proof-of-Work hardware archaeology with dust-immune transaction-graph and cross-chain analysis across **30 published studies**, **18 pairwise checks**, **7 Layer 0 Patoshi criteria**, **5 automated anti-false-positive guardrails**, and **77 automated verification tests**. By combining Track-Level Cohort Expansion (`N = 1 → N = 20+`), two-sided neighbor-bracket PC clock residuals with Theil-Sen quartz crystal drift extrapolation, byte-level coinbase/template micro-forensics, and 5-chain fork reuse under an explicit Single-Block Information Ceiling (`≤ 62.0`), MinerDNA recovers early mining entities accurately while maintaining **`0` false positives** across all evaluated 2009–2014 negative controls.

In our immediate next step, we will execute the Section 7 protocol against the newly awakened Satoshi-era dormant wallet cohort and integrate the live empirical tables, cluster graphs, and Patoshi verdicts into Version 2.0 of this manuscript. Longer-term future work includes indexing the complete pre-BIP34 chain (`#0..#227,835`) into `EraIndex` for network-wide unsupervised 2009–2012 miner-census reconstruction, calibrating learned log-likelihood posterior fusion across all 18 signals, and expanding AuxPoW merge-mining correlation across historical Namecoin (`NMC`) coinbase trees.

---

## References

1. K. V. Mardia and E. Batschelet, *Statistics of Directional Data (Mardia-Watson-Wheeler Uniform Scores Test)*, Academic Press, 1972.
2. P. Berens (implementing J. A. Greenwood & D. Durand 1955; J. H. Zar 1999 Eq. 27.4), "CircStat: A MATLAB Toolbox for Circular Statistics," *Journal of Statistical Software*, vol. 31, no. 10, pp. 1–21, 2009.
3. L. Hanyecz, ArtForz, puddinpop, m0mchil, tcatm, J. Garzik, and M. Palatinus (Slush), "Early Bitcoin 2010 OpenCL/CUDA GPU Mining, ByteReverse/SSE2 & getwork Protocol Transitions," *Bitcoin Historical Source Archives & Bitcointalk*, 2010.
4. E. Androulaki, G. O. Karame, M. Roeschlin, T. Scherer, and S. Capkun, "Evaluating User Privacy in Bitcoin," in *Proc. Financial Cryptography and Data Security (FC 2013)*, 2013.
5. S. D. Lerner, "The Well Deserved Fortune of Satoshi Nakamoto, Bitcoin creator, Visionary and Genius," *Bitslog*, 2013.
6. S. Meiklejohn, M. Pomarole, G. Jordan, K. Levchenko, D. McCoy, G. M. Voelker, and S. Savage, "A Fistful of Bitcoins: Characterizing Payments Among Men with No Names," in *Proc. ACM Internet Measurement Conference (IMC 2013)*, 2013.
7. D. Ron and A. Shamir, "Quantitative Analysis of the Full Bitcoin Transaction Graph," in *Proc. Financial Cryptography and Data Security (FC 2013)*, 2013.
8. OrganOfCorti and TechMiX, "Satoshi's Hashrate / Neighborhood Pool Watch (Patoshi Nonce Subrange Analyses)," *Neighborhood Pool Watch*, 2014.
9. M. Spagnuolo, F. Maggi, and S. Zanero, "BitIodine: Extracting Intelligence from the Bitcoin Network," in *Proc. Financial Cryptography and Data Security (FC 2014)*, 2014.
10. J. V. Monaco, "Identifying Bitcoin Users by Transaction Behavior," in *Proc. SPIE Defense + Security (SPIE 9497)*, 2015.
11. J. Nick, "Data-Driven De-Anonymization in Bitcoin," Master's Thesis, ETH Zurich, 2015.
12. M. Harrigan and C. Fretter, "The Unreasonable Effectiveness of Address Clustering," in *Proc. IEEE Ubiquitous Intelligence and Computing (UIC 2016)*, 2016.
13. D. Ermilov, M. Panov, and Y. Yanovich, "Automatic Bitcoin Address Clustering," in *Proc. IEEE ICMLA 2017*, 2017.
14. BitMEX Research, "Satoshi's 1 Million Bitcoin," *BitMEX Research Blog*, 2018.
15. J. Breitner and N. Heninger, "Biased Nonce Sense: Lattice Attacks against Weak ECDSA Signatures in Cryptocurrencies," in *Proc. Financial Cryptography and Data Security (FC 2019)*, 2019.
16. S. D. Lerner, "The Return of the Deniers and the Revenge of Patoshi," *Bitslog*, Apr. 2019.
17. T. Neudecker and H. Hartenstein, "Short Paper: An Empirical Analysis of Blockchain Forks in Bitcoin," in *Proc. Financial Cryptography and Data Security (FC 2019)*, 2019.
18. M. Romiti, A. Judmayer, A. Zamyatin, and B. Haslhofer, "A Deep Dive into Bitcoin Mining Pools: An Empirical Analysis of Mining Shares," in *Proc. Workshop on the Economics of Information Security (WEIS 2019)*, 2019.
19. H. Kalodner, M. Moser, K. Lee, S. Goldfeder, M. Plattner, A. Chator, and A. Narayanan, "BlockSci: Design and Applications of a Blockchain Analysis Platform," in *Proc. USENIX Security Symposium 2020*, 2020.
20. D. Karaivanov (building on S. Thomas), "Where Was Satoshi Nakamoto?," *The Chain Bulletin*, 2020.
21. A. Le Calvez (Coin Metrics), "Block 3,654 / February 2009 50 BTC Coinbase Movement Analysis," *Coin Metrics*, 2020.
22. S. D. Lerner, "A New Mystery in Patoshi Timestamps," *Bitslog*, Jun. 2020.
23. Whale Alert, "The Satoshi Fortune," *Whale Alert Research*, 2020.
24. S. D. Lerner, "The Patoshi Mining Machine," *Bitslog*, Aug. 2020.
25. S.-N. Li, C. Campajola, and C. J. Tessone, "Statistical Detection of Selfish Mining in Proof-of-Work Blockchain Systems," *Scientific Reports* (and IEEE ICBC), 2020.
26. M. Oskarsdottir and J. Mallett, "Strangely Mined Bitcoins: Empirical Analysis of Anomalies in the Bitcoin Blockchain Transaction Network," *PLOS ONE*, vol. 16, no. 9, e0258001, 2021.
27. M. Harrigan et al. / TU Wien Cross-Chain Research, "Reuse of Public Keys and Hard-Fork Clustering Across UTXO Cryptocurrencies," *arXiv / Blockchain Security Literature*, 2021.
28. M. Moser and A. Narayanan, "Resurrecting Address Clustering in Bitcoin," in *Proc. Financial Cryptography and Data Security (FC 2022)*, 2022.
29. G. Kappos, H. Yousaf, R. Stutz, S. Rollet, B. Haslhofer, and S. Meiklejohn, "How to Peel a Million: Validating and Expanding Bitcoin Clusters," in *Proc. 31st USENIX Security Symposium (USENIX Security 2022)*, 2022.
30. arXiv:2501.11091 Authors, "Bitcoin: A Non-Continuous Time System," *arXiv preprint arXiv:2501.11091*, 2025.
