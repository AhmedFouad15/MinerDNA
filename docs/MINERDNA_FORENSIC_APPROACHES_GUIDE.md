# MinerDNA: Forensic Approaches & Core Concepts

<style>
h1, h2, h3, h4 { break-after: avoid; page-break-after: avoid; }
</style>

**Comprehensive Technical Monograph covering Layer 0 Patoshi Attribution, All 16 Research-Backed Forensic Approaches (18 Pairwise Analyzers), Anti-False-Positive Guardrails, Decomposed Scoring, and Literature Citations**

**Target Scope:** Multi-layer Bitcoin miner & entity attribution (`1...`, `3...`, `bc1q...`, `bc1p...`, and `block:<height>`) engineered for 2009–2010 Satoshi-era ~200-transaction wallets through modern Stratum/ASIC pools.

---

## Executive Overview & Master Taxonomy

Bitcoin blocks and transactions contain **no hardware serial numbers, MAC addresses, or IP identifiers**. Attempting to attribute wallets solely through raw coinbase heuristics or naïve transaction matching causes catastrophic false positives—especially on famous 2009–2010 addresses flooded with tribute dust or 2020s pools masking thousands of independent ASICs behind one template.

**MinerDNA** resolves this through a **5-layer forensic architecture** that separates **who ran the mining hardware** (`miner_hardware` and `miner_software`), **how and when the wallet was operated** (`circadian_sleep`, `tx_behavior`, `ecdsa_signatures`), and **whether private keys ever converged on-chain or across hard forks** (`onchain_graph`, `peel_chain_2hop`, `dormant_awakening`, `crosschain_fork_reuse`).

> [!IMPORTANT]
> <strong>Core Design Principle — Weak Habits Cannot Override Physical Evidence:</strong> Software habits (timezone coincidence, uncompressed keys, BIP69 ordering) are capped at <strong>&le; 55.0/100</strong> on their own and bounded to a <strong>&plusmn;5 point nudge</strong> when mining data exists. High-confidence linkage (&ge; 80.0) requires convergence across physical/statistical miner fingerprints or cryptographic/graph ownership proof.

### Master Architecture: Layer 0 + All 16 Approaches (18 Analyzers)

| Layer | Approach & Analyzer ID | Core Concept | Key Stat / Threshold | Max Weight |
| :--- | :--- | :--- | :--- | :--- |
| **L0** | **Patoshi Attribution** (`patoshi.py`) | Early-2009 Satoshi multi-indicator profile | `#0..#54,316`, LSB `[0..9]∪[19..58]`, `Δt ≥ 300s` | Per-Wallet |
| **L1** | **#1 Nonce LSB & KS** (`nonce_patterns`) | Patoshi LSB band & 32-bit KS bias | `p = 50/256` binomial; KS `p < 0.02` | `2.40` |
| **L1** | **#2 Nonce Nibbles** (`nonce_nibbles`) | Z-Anomaly & P-Anomaly hex concentration | Penultimate `'0'` `≥30%`; Nibble-0 `[0..3]` `≥65%` | `1.40` |
| **L1** | **#3 CPU vs. 2010 GPU** (`hardware_generation`) | Endianness byte-order flip & `extraNonce` speed | Host-LE `MSB<16` vs. `ByteReverse` `LSB<16` | `1.35` |
| **L1** | **#4 ExtraNonce Continuity** (`extranonce_continuity`) | Monotonic `extraNonce` counter slope (`MH/s`) | Pre-BIP34 `R² ≥ 0.85`, `mono ≥ 80%`, `≤14d` | `2.60` |
| **L1** | **#5 Neighbor RANSAC** (`neighbor_ransac_cloud`) | `±50` context cloud linking 1-block wallets | Piecewise RANSAC `inliers ≥ 4`, `R² ≥ 0.85` | `2.40` |
| **L1** | **#6 Version Rolling** (`version_rolling`) | `nVersion` regime & BIP320 ASICBoost mask | `0x20000000` base; non-BIP320 bitmask | `1.80` |
| **L2** | **#7 Coinbase Structure** (`coinbase_structure`) | 26 pool signatures, ASCII tags & AuxPoW | Pool tag diff vs. custom solo tags `≥ 0.6` | `2.10` |
| **L2** | **#8 Outputs & Policy** (`coinbase_outputs`, `block_policy`) | Merged-mining `OP_RETURN` & weight fullness | `RSK`/`Syscoin`/`ExSat`; empty rate `Δ ≤ 0.15` | `1.40` / `0.65` |
| **L3** | **#9 Timing & Clock** (`clock_skew_and_era`, `block_time_differences`) | Clock skew, `>5y` guard, inversions & bursts | Mann-Whitney U; inversions `t₂ < t₁`; `0..60s` burst | `1.70` / `1.60` |
| **L3** | **#10 Circadian Sleep** (`circadian_sleep`) | Circular 24h UTC sleep-window statistics | Rayleigh, 6h scan, `05–11 UTC`, MWW test | `0.80` |
| **L4** | **#11 ECDSA DER Sigs** (`ecdsa_signatures`) | OpenSSL High-S, Low-R grinding, `r` collision | Shared `r` key leak; `65B` vs. `33B` pubkeys | `2.80` |
| **L4** | **#12 Wallet Habits & 2-Hop** (`tx_behavior`, `peel_chain_2hop`) | 5-vote guarded change + `findNext2` peel | Hop-1 hub `≤ 10 tx`; Hop-2 hub `≤ 20 tx` | `0.65` / `2.40` |
| **L4** | **#13 & #15 Graph & Dust** (`onchain_graph` + hygiene) | CIOH, sweeps, direct sends & dust hygiene | Filters `<50k` sat & CoinJoin (`≥10 in, ≥3 eq`) | `3.00` |
| **L4** | **#14 Dormant Awakening** (`dormant_awakening`) | Simultaneous wake of `≥1y` cold coinbases | Wake within `≤6` (`90.0`) or `≤144` blocks (`80–84`) | `2.20` |
| **L4** | **#16 Cross-Chain Forks** (`crosschain_fork_reuse`) | Shared BTC keys swept on BCH or BSV | BCH `≥#478,558` (Haskoin); BSV `≥#556,766` (WoC) | `3.00` |

---

## Layer 0 — Per-Wallet Satoshi / Patoshi Attribution

**Module:** `miner_forensics/patoshi.py` (`assess_satoshi_attribution`)

### Core Concept

Before comparing two wallets to each other, MinerDNA evaluates each target individually against six empirical fingerprints established by Sergio Demian Lerner (2013, 2019, 2020), OrganOfCorti & TechMiX (2014), BitMEX Research (2018), and Whale Alert (2020). No single heuristic proves Satoshi authorship alone—especially on single-block wallets where the restricted nonce LSB band still occurs with `50/256 = 19.53%` random probability—so six orthogonal checks are weighted and bounded by hard disqualification guards.

### The Six Attribution Checks

#### Check 1 — `patoshi_height_window` (Active Mining Window)
- `#0 .. #20,000`: BitMEX Research (2018) highest-confidence early core (`92.0`, weight `1.3`).
- `#20,001 .. #36,288`: Lerner (2013) primary study window (`84.0`, weight `1.2`) with a BitMEX sensitivity caveat.
- `#36,289 .. #54,316`: Extended Patoshi cessation tail (`72.0`, weight `1.1`) noting increased hobbyist miner overlap.
- **Mixed or Post-`#54,316` Blocks:** Blocks above `#54,316` contradict documented Patoshi cessation (`0.0` if post-only; `15.0` weight `1.5` if mixed, forcing `confidence = "high"`).

#### Check 2 — `patoshi_nonce_lsb` (Restricted LSB Byte Set & Forbidden Gap)
- Tests the fraction of blocks whose `nonce & 0xFF` lies inside `[0..9] ∪ [19..58]` and decomposes hits across OrganOfCorti's five subbands (`B0: 0..9`, `B1: 19..28`, `B2: 29..38`, `B3: 39..48`, `B4: 49..58`), the forbidden gap `GAP (10..18)`, and outside `OUT (59..255)`.
- `100%` hit rate scores `94.0` (`≥ 3` blocks) or `86.0` (`1–2` blocks), weight `2.8`. `80–99%` scores `76.0` (weight `2.5`) and flags any `GAP (10..18)` hits.

#### Check 3 — `zero_timestamp_inversions` (Single-Clock Monotonicity)
- Verifies zero negative timestamp deltas (`timestamp < prev_block_timestamp` or height-ordered internal inversions `t[j] < t[i]` for `h[j] > h[i]`), reflecting Satoshi's single-machine clock (`84.0` vs. `10.0`).

#### Check 4 — `patoshi_300s_gap_rule` (Lerner 2020 Inter-Block Floor)
- Bootstrap blocks `< #500` are exempt (`INFO`). Across heights `#500 .. #54,316`, tests `block.timestamp - prev_block.timestamp ≥ 300s` (`100% → 88.0`, `75–99% → 65.0`, `< 75% → 18.0`).

#### Check 5 — `coinbase_spend_status` (Whale Alert 2020 Dormancy Modifier)
- `"unspent"` (`88.0`, modifier `0.0`) or `"early_2009_test_spend"` at height `≤ #1,000` (`80.0`, modifier `0.0`, e.g., Block 9 sent in Block `#170`) support Patoshi status.
- Spending at `#1,001 .. #54,316` (`"spent_2009_2010"`) applies a `-10.0` score modifier; spending post-`#54,316` or unconfirmed (`"spent_post_satoshi"`) applies `-25.0`.

#### Check 6 — `legacy_coinbase_template` (Header & Output Purity)
- Requires `block.version == 1`, `p2pk` coinbase reward script, and no detected pool ASCII tags (`82.0` vs. `25.0`).

> [!WARNING]
> <strong>Hard Disqualification Caps:</strong> Failing the Patoshi LSB band enforces strict mathematical upper bounds regardless of block height or P2PK defaults: <code>lsb_rate == 0%</code> caps <code>satoshi_score &le; 28.0</code> (<code>confidence = "high"</code>), and <code>lsb_rate &lt; 50%</code> caps <code>satoshi_score &le; 48.0</code>. Classification tiers: <code>&ge; 72.0</code> Likely Patoshi, <code>52.0..71.9</code> Possible Patoshi, <code>&lt; 52.0</code> Non-Patoshi Early Miner.

---

## Layer 1 — Block-Header, Nonce & Hardware-Class Forensics

### Approach #1 — Nonce Byte Distribution & Patoshi LSB Band

**Analyzer:** `analyze_nonce_patterns` (`analyzer.py`) | **Category:** `miner_hardware`

#### Core Concept

Under standard Proof-of-Work brute-forcing, the 32-bit block `nonce` (`0 .. 2^32 - 1`) and every byte slice (`LSB = nonce & 0xFF`, `MSB = (nonce >> 24) & 0xFF`) should follow a discrete uniform distribution. In Bitcoin's first year, modified multi-threaded CPU clients constrained which least-significant byte values their worker threads ever tested—most famously the Patoshi client's `50 / 256` subband `[0..9] ∪ [19..58]`, leaving an unmistakable signature across mined headers.

#### Technical Implementation & Scoring

- **Early-Block Regime (`max_height < 50,000` on both targets):**
    - If both targets achieve `≥ 85%` Patoshi LSB hits, MinerDNA computes the **exact binomial survival tail** `p_coincidence = P(X ≥ k)` across all `n = n_a + n_b` pooled blocks under null probability `p = 50/256 = 0.1953125`:
        - `p < 0.001` → `94.0` (`high`, `w = 2.4`); `p < 0.01` → `88.0` (`high`, `w = 2.0`); `p ≥ 0.01` → `82.0` (`medium`, `w = 1.7`). Any `[10..18]` gap hits are surfaced in the summary.
    - If one target hits `≥ 85%` while the other hits `≤ 25%`, it flags a strong early-era miner divergence (`14.0`, `medium`, `w = 1.7`).
- **Two-Sample Kolmogorov–Smirnov Regime (`≥ 5` blocks per wallet):**
    - Normalizes nonces into `[0, 1)` and runs KS uniform tests per wallet plus three 2-sample KS comparisons (full 32-bit `nonce`, `LSB`, and `MSB`).
    - Statistically distinct distributions (`min(p_2samp, p_lsb, p_msb) < 0.02`) score `18.0` (`w = 1.4`); shared non-uniform hardware bias (`p_uni_a < 0.03`, `p_uni_b < 0.03`, `p_2samp > 0.10`) scores `78.0` (`w = 1.5`); standard uniform hardware returns `50.0` at suppressed weight `0.25` so modern uniform ASICs never create false positives.

---

### Approach #2 — Nonce Hex Nibbles: Z-Anomaly & P-Anomaly

**Analyzer:** `analyze_nonce_nibbles` (`analyzer.py`, `extractor.extract_nonce_nibbles`) | **Category:** `miner_hardware`

#### Core Concept

Building on Óskarsdóttir & Mallett (*PLOS ONE*, 2021), inspecting the **8 little-endian hexadecimal nibbles** (`nibbles_le[0..7]`) of serialized block nonces exposes compiler, loop-stride, and endianness artifacts missed by simple byte histograms. Two distinct anomalies appear in historical early blocks:

- **Z-Anomaly (Penultimate Zero Nibble):** Serialized little-endian nibble at index 6 (`nibbles_le[6]`, corresponding to the upper nibble of the header's most-significant byte) equals `0` far above the `1/16 = 6.25%` uniform expectation—revealing low-nonce-range exhaustion before restarting `extraNonce`.
- **P-Anomaly (First-Nibble `[0..3]` Excess):** Serialized little-endian nibble `nibbles_le[0]` falls inside `{0, 1, 2, 3}` far above the `4/16 = 25.0%` baseline.

#### Technical Implementation & Scoring

- Requires `≥ 4` mined blocks per target (`< 4` blocks yields a low-weight neutral `50.0`, `w = 0.15` while still reporting observed nibble rates).
- **Z-Anomaly Match / Mismatch:** Both targets exhibit `z_rate ≥ 30%` and binomial tail `p < 0.02` → `82.0` (`medium`, `w = 1.4`). Only one exhibits Z-Anomaly → `20.0` (`medium`, `w = 1.2`).
- **P-Anomaly Match / Mismatch:** Both exhibit `p_rate ≥ 65%` and `p < 0.03` → `78.0` (`w = 0.85`); only one exhibits it → `22.0` (`w = 0.85`). Normal distributions score `50.0` (`w = 0.20`).

---

### Approach #3 — Early CPU vs. Mid-2010 GPU Hardware Generation & Endianness

**Analyzer:** `analyze_hardware_generation` (`analyzer.py`, `extractor.extract_nonce_scan_profile`) | **Category:** `miner_hardware`

#### Core Concept

Between mid-2010 and late-2010, Bitcoin mining underwent a sharp hardware-architecture transition documented in Bitcoin v0.3 and early OpenCL/CUDA miner archives (Laszlo Hanyecz, ArtForz, puddinpop, m0mchil, tcatm):

1. **Stock 2009–mid-2010 Host Little-Endian CPUs (`stock_cpu_host_le`):** Satoshi's original CPU miner incremented `nonce` from `0` upward in host little-endian order at `~1–5 MH/s`. Because `extraNonce` reset every `4–10` minutes or blocks solved quickly at low difficulty, solving nonces remained small (`MSB = (nonce >> 24) < 16` in `78–88%` of empirical May–July 2010 blocks `#56,441..#70,610`, vs. `6.25%` random).
2. **Late-2010 `ByteReverse` / `getwork` GPUs (`early_gpu_bytereverse`):** Early GPU kernels and `getwork` pool protocols incremented `nonce` in byte-reversed order or full 32-bit sweeps (`~50–300+ MH/s`), flipping the bias from `MSB < 16` (`0–2%` empirical in Oct–Dec 2010) to **`LSB < 16`** (`26–30%` empirical in `#85,001..#97,890`).
3. **Custom Scan Variants:** Downward/reverse-scan miners (`MSB ≥ 240`), dual-thread split-range miners (`0x00..0x0F ∪ 0x80..0x8F`), and rapid `extraNonce` turnover rigs.

> [!NOTE]
> <strong>Critical Safeguard — Byte-Order Before Turnover Speed:</strong> In July 2010 mixed-miner batches, consecutive network blocks from different miners create artificial jumps in <code>ΔextraNonce / Δt</code>. MinerDNA therefore classifies statistical byte-order regimes (<code>patoshi_custom_cpu</code>, <code>early_gpu_bytereverse</code>, <code>reverse_scan_miner</code>, <code>multithread_split_range</code>, <code>stock_cpu_host_le</code>) <strong>before</strong> turnover speed, and enforces <code>en_reversals == 0 and len(rates) &ge; 2</code> before classifying <code>multi_gpu_farm</code> (&ge; 350 MH/s) or <code>early_gpu_fast</code> (&ge; 25 MH/s).

#### Technical Implementation & Scoring

- When either wallet has `< 4` blocks: abstains (`score = None`) unless one is clearly pre-GPU (`≤ #54,316` or CPU) vs. `modern_asic_or_pool` (`16.0`), or intra-wallet `extraNonce` turnover shows `≥ 30 MH/s` vs. `< 12 MH/s` (`18.0`).
- When both have `≥ 4` blocks:
    - Distinct endianness/era regimes (e.g., `stock_cpu_host_le` vs. `early_gpu_bytereverse` / `multi_gpu_farm` / `modern_asic_or_pool`, or reverse-scan vs. normal, or stock CPU vs. Patoshi) → `18.0` (`high`, `w = 1.35`).
    - `stock_cpu_host_le` vs. high-difficulty (`≥ 500`) uniform GPU scan (`MSB < 16 ≤ 15%`) → `22.0` (`medium`, `w = 1.15`).
    - Matching rare hardware tiers (`reverse_scan_miner`, `multithread_split_range`, `multi_gpu_farm`) → `82.0` (`w = 1.15`); matching `stock_cpu_host_le` or `early_gpu_bytereverse` or `early_gpu_fast` → `76.0` (`w = 1.15`); matching `patoshi_custom_cpu` → `78.0` at modest `w = 0.6` to prevent double-counting `nonce_patterns`.

---

### Approach #4 — Pre-BIP34 ExtraNonce Continuity & Post-BIP34 Stratum Slots

**Analyzer:** `analyze_extranonce_continuity` (`analyzer.py`) | **Category:** `miner_hardware`

#### Core Concept

Before BIP34 (`height < 227,836`), stock Bitcoin miners maintained an in-memory integer counter (`extraNonce`) pushed in the coinbase `scriptSig` that incremented monotonically every time the 32-bit `nonce` wrapped (`2^32` hashes) until the node restarted. Because that state lived only in RAM on one physical machine, blocks mined days apart by the same continuous process obey a straight line `extraNonce(t) ≈ a + b × t`, whose slope directly measures physical machine hashrate:

`implied_MH/s = (ΔextraNonce / Δt_seconds) × 2^32 / 1,000,000`

#### Technical Implementation & Scoring

- **Pre-BIP34 (`≥ 3` combined blocks within `≤ 14 days`):** Interleaves Wallet A and Wallet B chronologically, computes OLS linear regression (`R²` and implied `MH/s`) and cross-wallet transition monotonicity (`cur_en ≥ prev_en` whenever owner flips A ↔ B).
    - Continuous fit (`slope ≥ 0`, `mono ≥ 0.80`, `R² ≥ 0.85`) → `min(96.0, 82.0 + 14.0 × R²)` (`high`, `w = 2.6`).
    - Disjoint / resetting interleaved counters (`mono < 0.50` or `R² < 0.35` or `slope < 0`) → `16.0` (`medium`, `w = 2.1`).
    - `> 14 day` gap between wallets → `18.0` (`w = 1.3`); intermediate noisy trend → `56.0` (`w = 1.0`).
- **Pre-BIP34 (`2` blocks total — 1 block per wallet):** Tests step physics (`0 ≤ ΔE ≤ 50`, `Δt ≤ 86,400s`, and realistic single-rig `0.05 ≤ MH/s ≤ 500.0`) → `86.0` (`medium`, `w = 1.9`), otherwise `18.0` (`w = 1.7`).
- **Post-BIP34 (`≥ #227,836`):** Numeric slopes disappear once pools take over via Stratum, so the analyzer compares modal `extraNonce` slot byte length: mismatched widths → `22.0` (`w = 1.1`), standard `8-byte` Stratum → `52.0` (`w = 0.25`, non-unique), matching non-`8B` custom slot → `68.0` (`w = 0.7`).

---

### Approach #5 — Neighbor-Block Context Cloud & Piecewise Linear RANSAC

**Module:** `miner_forensics/context_cloud.py` (`fit_ransac_extranonce_tracks`) + `analyze_neighbor_ransac_cloud` | **Category:** `miner_hardware`

#### Core Concept

A common Satoshi-era failure mode occurs when Wallet A mined only **1 block** (e.g., Block `#15,002`) and Wallet B mined only **1 block** (`#15,017`) while several independent hobbyists were simultaneously mining in between. Standalone regression on two non-Patoshi blocks cannot distinguish whether those two blocks sat on the same continuous slope or on two parallel tracks. Fetching the **surrounding ±50 network blocks** (`--neighbor-window 50` or `--deep`) reconstructs the full multi-miner tapestry, allowing **piecewise linear RANSAC** to peel off each continuous miner's trajectory cleanly.

#### Technical Implementation & Scoring

- `fit_ransac_extranonce_tracks` filters pre-BIP34 blocks with valid integer `extraNonce`, iteratively tests pairs `(bi, bj)` whose implied hashrate lies within physical 2009–2012 CPU/GPU bounds (`0.05 .. 2000.0 MH/s`, `Δt ≤ 14 days`), and evaluates inliers within adaptive tolerance `max(5.0, min(35.0, 0.04 × ΔE))`.
- **Contiguous Run Walk (Reboot Guard):** Around each candidate `(bi, bj)` anchor, RANSAC walks forward and backward, terminating immediately if `extraNonce` drops (`counter reset`) or `Δt > 3 days`—preventing unrelated post-reboot runs from merging. Extracted tracks must have `inliers ≥ 4`, `slope ≥ 0`, and `R² ≥ 0.85` before their blocks are peeled from the remaining pool (`max_tracks = 10`).
- **Pairwise Verdict:** Both targets sitting on the same recovered RANSAC track score `92.0` (`inliers ≥ 6` and `R² ≥ 0.95`) or `88.0` (`inliers 4–5`), `high` confidence, `w = 2.4`. Sitting on separate height-overlapping concurrent tracks scores `14.0` (`high`, `w = 2.0`).

---

### Approach #6 — Block Header `nVersion` & AsicBoost Version Rolling

**Analyzer:** `analyze_version_rolling` (`analyzer.py`, `extractor.extract_version_rolling`) | **Category:** `miner_software`

#### Core Concept

Block headers allocate `nVersion` for soft-fork signaling (`BIP9` base `0x20000000`), and BIP320 standardized bits `13..28` (`0x1FFFE000`) as an extra search-space channel for **overt ASICBoost** firmware. Bitwise OR-accumulation across a wallet's blocks reveals its firmware mask.

#### Technical Implementation & Scoring

- Legacy pre-BIP9 (`< 0x20000000`) vs. BIP9+ regime mismatch → `12.0` (`high`, `w = 1.5`).
- Matching legacy versions (e.g., both `v1`) → `56.0` (`w = 0.35`); mismatched legacy versions → `20.0` (`w = 1.2`).
- Rolling rare **non-BIP320 bits** (`rolled_bits & ~0x1FFFE000`): identical custom bitmask → `85.0` (`medium`, `w = 1.8`); differing non-BIP320 masks → `18.0` (`w = 1.5`).
- Static vs. rolling mismatch → `22.0` (`w = 1.3`); both static BIP9 (`mask == 0`) → `62.0` (`w = 0.6`); both standard BIP320 rolling → `55.0` (`w = 0.3`, common across modern ASICs).

---

## Layer 2 — Coinbase, Pool & Block-Construction Software Forensics

### Approach #7 — Coinbase ScriptSig Structure, Pool Tags & AuxPoW

**Analyzer:** `analyze_coinbase_structure` (`analyzer.py`, `extractor.parse_scriptsig`) | **Category:** `miner_software`

#### Core Concept

A block's coinbase `scriptSig` is free-form binary data structured by the mining node or pool server. Parsing its exact push-opcode sequence (`OP_0`, `OP_1..OP_16`, `OP_PUSHDATA1/2/4`), decoded BIP34 block height, printable ASCII substrings (`≥ 3` chars), 26 known pool signatures (ordered from most specific, e.g., `Foundry USA`, `AntPool`, `ViaBTC`, `F2Pool`, `MARA Pool`, `Luxor`, `Braiins Pool`, `OCEAN`, `Solo CKPool`), AuxPoW merged-mining commitment magic (`fabe6d6d` + 32-byte root), Witness hex, and `(tx_version, tx_locktime, sequence)` exposes pool identity vs. custom solo software templates.

#### Technical Implementation & Scoring

- **Different Public Pools Identified** → `8.0` (`high`, `w = 2.1`); **Public Pool vs. Untagged** → `14.0` (`high`, `w = 1.7`).
- **Same Public Pool:** Matching sub-tags/worker formatting & AuxPoW → `66.0` (`w = 1.2`), distinct sub-tags → `52.0` (`w = 1.0`). Crucially, `scorer.py` always emits a **public pool caveat** warning that matching pool tags prove shared pool software/infrastructure—not one physical ASIC.
- **Custom Non-Pool ASCII Tags:** Private tags with Jaccard `≥ 0.60` → `88.0` (`high`, `w = 2.0`); distinct custom tags → `15.0` (`w = 1.8`); tagged vs. untagged → `20.0`.
- **Both Untagged:** Matching `(tx_version, tx_locktime, sequence)` + push-token count + AuxPoW state → `64.0` (`w = 0.75`), else `24.0` (`w = 1.2`).

---

### Approach #8 — Coinbase Outputs, Merged-Mining `OP_RETURN`s & Block Policy

**Analyzers:** `analyze_coinbase_outputs` + `analyze_block_policy` (`analyzer.py`) | **Category:** `miner_software`

#### Core Concept

Coinbase transaction outputs reveal multi-chain infrastructure and node configuration beyond the `scriptSig`, while non-empty block fullness reveals mempool fee/policy templates:

1. **Merged-Mining & Sidechain `OP_RETURN` Stack (`coinbase_outputs`):** Decodes SegWit `witness_commitment` (`aa21a9ed`) alongside sidechain commitments (`RSKBLOCK`, `syscoin`, `EXSAT`, `COREDAO`, `omni`, or custom prefixes). Identical non-SegWit sidechain protocol sets score `82.0` (`w = 1.4`), partial overlap `48.0` (`w = 1.0`), disjoint sets `12.0` (`high`, `w = 1.4`), SegWit-witness-only `52.0` (`w = 0.2`), and disjoint payout script types (`p2pk` vs. `p2pkh`) `20.0` (`w = 1.0`).
2. **Mempool Construction Policy (`block_policy`):** Within overlapping network eras (`gap ≤ 1 year`), compares empty-block fraction (`tx_count ≤ 1`) and mean block weight utilization (`weight / 4,000,000`). Within `±0.15` on both scores `62.0` (`w = 0.5`); divergent fullness scores `28.0` (`w = 0.65`). Cross-era `> 1y` comparisons drop to low-weight `35.0` (`w = 0.2`).

---

## Layer 3 — Temporal, Clock & Circadian Forensics

### Approach #9 — Hardware Clock Skew, Era Overlap & Inter-Block Time Differences

**Analyzers:** `clock_skew_and_era` + `block_time_differences` (`analyzer.py`) | **Category:** `miner_hardware`

#### Core Concept

Block-header timestamps reflect the mining PC's local hardware clock (skewing positively or negatively relative to `mediantime`), network propagation time, and hardware longevity:

1. **`clock_skew_and_era`:**
    - **Temporal Era Guard:** Physical mining hardware (CPU/GPU/ASIC) has a finite operational lifespan. Mined blocks separated by **`> 5.0 years`** with zero temporal overlap score `8.0` (`w = 1.7`) and trigger a `scorer.py` cap (`≤ 35.0` unless overridden by strong `≥ 75.0` on-chain proof). Gaps of `1–5 years` score `25.0` (`w = 1.1`).
    - **Clock Offset Comparison (`timestamp - mediantime`):** With `≥ 4` blocks each, applies a two-sided Mann-Whitney U test (`p < 0.03` and `|Δmedian| > 600s` → `24.0`; `|Δmedian| ≤ 240s` → `64.0`). Small samples use Poisson variance bounds (`≤ 300s → 60.0`, `≤ 1500s → 54.0`, `> 1500s → 32.0`).
2. **`block_time_differences` (Lerner 2020; Neudecker & Hartenstein 2019; Li et al. 2020):**
    - **Cross-Wallet Timestamp Inversions:** Checks height-ordered cross-wallet pairs with `|h2 - h1| ≤ 10`. Observing `t2 < t1` indicates two separate unsynchronized PC clocks (`score = max(8.0, 20.0 - 4.0 × (inversions - 1))`, `w = 1.6`).
    - **Consecutive `0–60s` Burst Propagation Shortcut:** Adjacent blocks (`|h_a - h_b| == 1`, `0 ≤ Δt ≤ 60s`) occur disproportionately when the same miner starts building block `h+1` immediately before network propagation—scoring `80.0` (`w = 1.3`), **explicitly suppressed if both blocks match Patoshi LSB at `≤ #54,316`** (since Patoshi enforced `≥ 300s`).
    - **Patoshi `≥ 300s` Rule (`#500..#54,316`):** Both `≥ 85%` → `74.0`; `≥ 85%` vs. `≤ 40%` → `24.0`. Otherwise falls back to mined-block UTC cosine (`≥ 4` blocks) or `55.0`.

---

### Approach #10 — Circadian Rhythm & Circular Sleep-Window Profiling

**Analyzer:** `analyze_circadian_sleep` (`analyzer.py`, `extractor.extract_circadian_profile`) | **Category:** `onchain_graph`

#### Core Concept

Human wallet operators and intermittent hobbyist miners exhibit **24-hour circadian sleep gaps**, whereas unattended server farms hash 24/7 (`resultant R̄ ≈ 0`). Because `23:55 UTC` and `00:05 UTC` are 10 minutes apart—not 23.8 hours apart—linear statistics fail completely around UTC midnight. MinerDNA maps timestamps onto angles `θ = 2π × (ts mod 86400) / 86400` on the unit circle.

#### Three-Channel Extraction & Circular Statistics

- **Channel Priority:** (1) `outgoing_spends` (`≥ 6` confirmed outgoing spends per target—cleanest human timing signal since coinbases run asynchronously), (2) fallback to `mined_blocks` (`≥ 8` blocks per target), plus (3) auxiliary `extraNonce` reboot/restart timestamps (`extraNonce > 20 → ≤ 10`) stored in diagnostic evidence.
- **Finite-Sample Rayleigh Uniformity Test (Berens 2009 / Zar 1999):** Uses exact small-sample exponential approximation `p = exp(sqrt(1 + 4n + 4(n² - R_n²)) - (1 + 2n))` valid down to `n ≥ 2` to distinguish true rhythmic activity (`p < 0.05`) from 24/7 uniformity.
- **Sliding Circular Sleep-Window Scan & Karaivanov Benchmark:** Evaluates all 24 midnight-wrapping 6-hour and 8-hour bins to find the operator's quietest window, computes an analytical binomial tail plus a **1,000-trial circular Monte Carlo scan `p_sleep_scan_6h`** (accounting for look-elsewhere bias across 24 hours), tests alignment against Karaivanov's (2020) documented `05:00–11:00 UTC` Satoshi sleep benchmark, and measures summer (Apr–Oct) vs. winter (Nov–Mar) DST phase shifts.
- **Two-Sample Mardia–Watson–Wheeler Test:** Non-parametric rank-based circular homogeneity test (`χ²(2)` when `min(n_a, n_b) ≥ 10`; **1,000 exact random permutations** when `6 ≤ n < 10`).
- **Scores & Weak-Weight Protection:** `24/7 vs. 24/7` on blocks → `52.0` (`w = 0.20`); `24/7 vs. circadian` on blocks → `28.0` (`w = 0.65`); antipodal schedules (`MWW p < 0.02`, `Δφ ≥ 6.5h`, `sleep_jaccard ≤ 0.25`) → `26.0` (`w = 0.80`); aligned rhythmic schedules (`p_ray < 0.05` and matching peak/sleep window) → `72.0` (`w = 0.80`, noting `05:00–11:00 UTC` if shared); compatible → `60.0`; ambiguous → `45.0`. Note: circular time is intentionally excluded from `tx_behavior` sub-scores to prevent double-counting.

---

## Layer 4 — Cryptographic, On-Chain Graph & Cross-Chain Forensics

### Approach #11 — ECDSA DER Signature & Pubkey-Format Forensics

**Analyzer:** `analyze_ecdsa_signatures` (`analyzer.py`, `extractor.parse_der_signature`) | **Category:** `onchain_graph`

#### Core Concept

Every spending `scriptSig` contains an ASN.1 DER-encoded ECDSA `(r, s)` tuple whose subtle cryptographic properties fingerprint the signing library era and catch catastrophic random-number failures (Breitner & Heninger 2019; BlockSci 2020):

- **Pre-BIP62 OpenSSL High-S (`legacy_openssl_high_s`):** Signing software prior to ~2014 emitted `s` across the full curve order (`1 .. N-1`), so ~50% of signatures exhibit `s > N/2` (`SECP256K1_HALF_N`), accompanied by `65-byte` uncompressed (`0x04...`) or `p2pk_implicit` keys.
- **Modern Low-R Grinding (`modern_low_r_grinder`):** Bitcoin Core v0.17+ (2018) grinds ECDSA nonces until `r < 2^255` (`r_len == 32` without leading `0x00` pad), yielding `0%` High-R rates once `n_sigs ≥ 3`.
- **Standard Low-S Non-Grinding (`standard_low_s_non_grinding`):** Enforces Low-S (BIP62/66) while retaining ~50% `High-R` signatures (`33-byte` compressed pubkeys).
- **Nonce `r`-Value Collision:** Identical `r` values across two wallets expose nonce `k` reuse, enabling direct private-key recovery—treated as **strong cryptographic linkage (`96.0`, `high`, `w = 2.8`)**.

#### Scores

- Shared `r` collision → `96.0` (`w = 2.8`); both legacy OpenSSL High-S → `72.0` (`medium`, `w = 0.9`); incompatible signer profiles (e.g., `legacy_openssl_high_s` vs. `modern_low_r_grinder`) → `20.0` (`w = 1.15`); compatible non-unique traits → `56.0` (`w = 0.35`).

---

### Approach #12 — Wallet Construction, Guarded Change Heuristics & 2-Hop Peel Chains

**Analyzers:** `tx_behavior` + `peel_chain_2hop` (`analyzer.py`, `extractor.detect_guarded_change_output`, `fetcher.fetch_hop1_profiles`) | **Category:** `onchain_graph`

#### Core Concept (Why Split Habits from 2-Hop Traversal?)

Naïve change heuristics historically collapsed entire entity graphs (the Meiklejohn cluster-collapse failure analyzed by Moser & Narayanan 2022 and Kappos et al. 2022) because miners spent `P2PK` coinbases into `P2PKH` destinations and early Bitcoin v0.1–v0.3 clients randomized change placement (`GetRand(2)`). MinerDNA therefore enforces two complementary stages:

1. **Precision-Guarded Change Detector (`detect_guarded_change_output`):**
    - Excludes `OP_RETURN`, identifies `single_output_sweep`, and strictly skips `coinjoin` (`≥10 in & ≥3 equal out`), `multi_output_not_2`, and `equal_or_dust` (`< 546` sats).
    - Votes across 5 independent heuristics: `address_reuse_self` (immediate `high` confidence), `optimal_change` (`output < min(inputs)` for `≥ 2` inputs), `power_of_ten` (payment has `≥ 5` trailing base-10 zeros vs. `≤ 3` on messy change, `Δ ≥ 3`), `script_type_match` (normalizing `v0_`/`v1_` and **explicitly exempting raw `p2pk` coinbase inputs** so spending `P2PK` rewards to `P2PKH` never misvotes), and `fresh_address` (`known_tx_count ≤ 2` vs. `≥ 10`).
    - Requires **`≥ 2` agreeing votes with `0` opposing votes** (excluding self-reuse), abstaining cleanly whenever signals conflict or lack quorum.
2. **Wallet Software Behavior (`tx_behavior`):**
    - Compares outgoing `tx.version`, `RBF` rate (`sequence < 0xFFFFFFFE`), anti-fee-sniping `nLockTime`, `BIP69` lexicographic input/output sorting (skipping `blockchain.info` integer `tx_index` placeholders), `65B` vs. `33B` pubkeys, zero/legacy fixed fees (`0`, `50k`, `100k`, `1M` sats), and guarded change bias (`always_first ≥ 90%`, `always_last ≤ 10%`, `randomized 25–75%`, `mixed`). Deliberately weak weight (`w = 0.65`).
3. **Precision-Guarded 2-Hop Peel Chains (`peel_chain_2hop`, enabled via `--trace-hops 2` / `--deep`):**
    - Implements Kappos et al. (2022) `findNext2` purity (`FDR ≈ 0.02%`) by tracing only the top `5` non-dust (`≥ 50k` sat) single-output sweeps or consensus change outputs per wallet.
    - **Exchange-Hub Shields:** Blocks Hop-1 hubs (`tx_count > 10`) before tracing any outgoing transactions, and excludes Hop-2 destination hubs (`tx_count > 20`, capped at 5 lightweight lookups) so common exchanges never link strangers.
    - Scores: 2-hop CIOH convergence (`88.0`, `high`, `w = 2.4`), direct Hop-1 → partner transfer (`80.0`, `w = 1.9`), shared low-degree (`≤ 20 tx`) Hop-2 sink (`82.0` if peel templates match, `80.0` otherwise, `w = 2.0`), or peel template similarity (`62.0` match / `35.0` diverge at low `w = 0.45`).

---

### Approach #13 & #15 — On-Chain Transaction Graph & Tribute/Dust Hygiene Filter

**Analyzer:** `analyze_onchain_graph` + `extractor.is_dust_or_spam_tx` | **Category:** `onchain_graph`

#### Core Concept

Famous Satoshi-era addresses (`12cbQLT...`, `1A1zP1e...`, Hal Finney, etc.) regularly receive hundreds of tiny **546-satoshi tribute or dusting-attack transactions** from the exact same spammer addresses. Without hygiene filtering, two completely unrelated 2009 miners look strongly linked via `shared_funding_sources` solely because both were dusted by the same modern advertiser.

#### Technical Implementation & Scoring

- **Tribute/Dust Hygiene Filter (`is_dust_or_spam_tx`):** Automatically flags any incoming non-coinbase transaction as spam/dust if total value received by the wallet is `< 50,000` sats (`0.0005 BTC`), OR if the transaction fans out to `≥ 10` outputs while paying `< 100,000` sats (`< 0.001 BTC`). Filtered counts are reported transparently in evidence and summaries.
- **CoinJoin Guard (`_is_likely_coinjoin`):** Excludes transactions with `≥ 10` distinct input addresses and `≥ 3` equal-value outputs from CIOH, direct sweep, and funding graph edges (emitting `20.0`, `w = 0.5` if CoinJoin is the only overlap).
- **Graph Tiers:** Block-target direct coinbase payout match (`98.0`, `w = 2.5`), CIOH non-CoinJoin co-spend (`95.0`, `high`, `w = 3.0`), direct non-dust transfer + shared sweep (`88.0`, `w = 2.5`), shared sweep sinks (`82.0`, `w = 2.2`, `high` if `≥ 2` sinks), direct non-dust transfer (`76.0`, `w = 1.8`), and shared non-dust funder (`65.0`, `low`, `w = 1.2`).

---

### Approach #14 — Synchronized Dormant Awakening

**Analyzer:** `analyze_dormant_awakening` (`analyzer.py`) | **Category:** `onchain_graph`

#### Core Concept

Long-dormant Satoshi-era coinbase stashes (`≥ 1 year` between earliest coinbase or non-dust `≥ 50,000` sat receipt and first confirmed spend) sometimes sweep into completely separate SegWit or Bech32 addresses without ever co-spending in the same transaction or hitting the same 1-hop exchange. Synchronized waking within a narrow block window provides strong circumstantial coordination evidence—famously examined on February 2009 Block 3,654 movements (Le Calvez / Coin Metrics 2020).

#### Technical Implementation & Scoring

- Awakened within **`≤ 6` blocks** (~1 hour) → `90.0` (`high`, `w = 2.2`).
- Awakened within **`≤ 144` blocks** (~1 day) → `84.0` if destination script formats match (`v0_p2wpkh`, etc.) or `80.0` (`medium`, `w = 1.8`).
- Awakened within **`≤ 1,008` blocks** (~1 week) after `≥ 2.0 years` dormancy → `68.0` (`low`, `w = 1.1`).
- Awakened **`> 52,560` blocks** (>1 year apart) → `25.0` (`low`, `w = 0.7`); intermediate gaps → `45.0` (`w = 0.35`).

---

### Approach #16 — Cross-Chain Hard-Fork Key Reuse (BTC ↔ BCH / BSV)

**Module:** `miner_forensics/fork_checker.py` (`CrossChainForkFetcher`) + `analyze_crosschain_fork_reuse` | **Category:** `onchain_graph`

#### Core Concept

Operational-security asymmetry causes cautious early Bitcoin holders to keep separate wallets unmerged on BTC—while carelessly sweeping their "airdropped" fork coins together with a single wallet import after the August 2017 **Bitcoin Cash (`#478,558`)** or November 2018 **Bitcoin SV (`#556,766`)** hard forks. Because identical ECDSA public keys control all three chains for pre-fork `1...` / `3...` addresses, post-fork key reuse on BCH or BSV proves shared private-key control on BTC even when zero BTC coins ever co-spend.

#### Technical Implementation & Scoring (`--cross-chain` / `--deep`)

- **Guardrails:** Only runs on pre-fork `p2pkh_or_p2pk` (`1...`) and `p2sh` (`3...`) targets (`bc1q...`/`bc1p...` skip cleanly with zero API calls). Filters all transactions prior to `#478,558` (BCH via Haskoin) and `#556,766` (BSV via WhatsOnChain), guards against empty `txid` entries, and discards BSV multi-output dust receipts (`< 50,000` sats). Partial API outages fail gracefully while preserving healthy chain results.
- **Scores:** Shared BCH/BSV post-fork co-spend `txid` (`96.0`, `high`, `w = 3.0`), shared BCH co-input address (`92.0`, `high`, `w = 2.8`), shared post-fork sweep destination (`86.0`, `high`, `w = 2.4`), and direct post-fork BCH/BSV transfer (`78.0`, `medium`, `w = 1.8`).

---

## Layer 5 — Decomposed Scoring, Guardrails & Transitive Clustering

**Module:** `miner_forensics/scorer.py` (`score_pair`, `cluster_wallets`, `analyze_wallets`)

### Core Concept: Two Axes Plus Explicit Safety Caps

Rather than throwing 18 unrelated features into one opaque average, MinerDNA computes two domain sub-scores—`miner_score` (`miner_hardware` + `miner_software`) and `onchain_score` (`onchain_graph`)—and classifies active on-chain signals into **Strong Proof** (`onchain_graph` any, `peel_chain_2hop ≥ 80.0`, `ecdsa_signatures ≥ 90.0`, `dormant_awakening ≥ 75.0`, `crosschain_fork_reuse ≥ 75.0`) versus **Weak Habits** (`tx_behavior`, `circadian_sleep`, low-confidence `ecdsa_signatures`).

### Aggregation Formulas & Verdicts

| Evidence Regime | Overall Score Formula | Rationale & Guardrail |
| :--- | :--- | :--- |
| **Miner + Strong On-Chain** | `0.55 × miner + 0.45 × onchain` (`min 82.0` if `max_strong ≥ 90`) | Combines physical miner & key-control evidence; strong CIOH/fork/`r`-collision guarantees high attribution floor. |
| **Miner + Weak/No On-Chain** | `miner + clamp((onchain - 50) × 0.15, -5, +5)` | Weak habits give a bounded `±5` contextual nudge without ever overruling hardware forensics. |
| **Strong On-Chain Only** | `onchain_score` (`min 85.0` if `max_strong ≥ 90`) | Supports 0-block recipient/consolidation wallets linked cryptographically or via 1/2-hop sweeps. |
| **Weak On-Chain Only** | `min(55.0, onchain_score)` + caveat | Hard cap prevents timezone, fee, or High-S coincidences from ever producing a false `Probably Linked` verdict. |
| **Era Gap `> 5.0 Years`** | `min(overall, 35.0)` unless `max_strong ≥ 75.0` | Prevents false linkage across 2009 CPUs and 2025 ASICs unless bypassed by cryptographic key proof. |

**Verdicts:** `≥ 80.0` **Strongly Linked** · `65.0–79.9` **Probably Linked** · `45.0–64.9` **Weakly / Ambiguously Linked** · `25.0–44.9` **Unlikely Linked** · `< 25.0` **Independent / Unrelated** (or **Insufficient / No Link Evidence** when zero signals fire). Connected components are built via breadth-first traversal (`cluster_wallets`, default `threshold = 65.0`) so transitive chains (`A ↔ B` via CIOH, `B ↔ C` via BCH fork sweep) group cleanly into one entity cluster `[A, B, C]`.

---

## Practical Operational Guide

- **Fast Satoshi-Era & Modern Screening:** `python -m miner_forensics analyze <t1> <t2> --pdf pdfs/report.pdf` (default `--max-txs 250` captures full ~200-tx histories with oldest+newest pagination).
- **Maximum Forensic Depth:** Add `--deep` (automatically enables `--neighbor-window 50`, `--cross-chain`, and `--trace-hops 2`) plus `--html`, `--json`, and `--pdf`.
- **Single-Target Deep Inspection:** `python -m miner_forensics inspect <target> --deep --pdf pdfs/inspect.pdf`.

---

## Selected Core Research References

1. **Lerner, S. D. (2013, 2019, 2020).** *Patoshi ExtraNonce & Nonce LSB Signature; The Return of the Deniers; A New Mystery in Patoshi Timestamps; The Patoshi Mining Machine.* Bitslog.
2. **Meiklejohn, S., et al. (2013).** *A Fistful of Bitcoins: Characterizing Payments Among Men with No Names.* ACM IMC 2013 (CIOH & change clustering).
3. **OrganOfCorti & TechMiX (2014).** *Neighborhood Pool Watch: Patoshi Nonce Subranges `[0..9]`, `[19..58]` & `[10..18]` Gap.*
4. **BitMEX Research (2018).** *Satoshi's 1 Million Bitcoin.* Sensitivity calibration for blocks above `#20,000`.
5. **Breitner, J., & Heninger, N. (2019).** *Biased Nonce Sense: Lattice Attacks against Weak ECDSA Signatures.* FC 2019.
6. **Neudecker, T., & Hartenstein, H. (2019)** / **Li, S.-N., Campajola, C., & Tessone, C. J. (2020).** *Blockchain Forks & Consecutive Miner Sequence Bootstrapping.* FC 2019 / Scientific Reports.
7. **Romiti, M., et al. (2019).** *A Deep Dive into Bitcoin Mining Pools.* WEIS 2019 (`arXiv:1905.05999`).
8. **Kalodner, H., et al. (2020).** *BlockSci: Design and Applications of a Blockchain Analysis Platform.* USENIX Security 2020 (`arXiv:1709.02489`).
9. **Whale Alert (2020)** & **Le Calvez, A. / Coin Metrics (2020).** *The Satoshi Fortune; Block 3,654 February 2009 Dormancy Study.*
10. **Karaivanov, D. (2020)**, **Mardia, K. V. (1972)**, & **Berens, P. (2009).** *Satoshi Sleep Window (05:00–11:00 UTC) & CircStat / Mardia-Watson-Wheeler Circular Statistics.*
11. **Óskarsdóttir, M., & Mallett, J. (2021).** *Strangely Mined Bitcoins (Z-Anomaly & P-Anomaly).* PLOS ONE 16(9): e0258001.
12. **Moser, M., & Narayanan, A. (2022)** (`arXiv:2107.05749`) & **Kappos, G., et al. (2022).** *Resurrecting Address Clustering; How to Peel a Million (`findNext2`).* FC 2022 / USENIX Security 2022.
