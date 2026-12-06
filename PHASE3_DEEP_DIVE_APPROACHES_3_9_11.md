# MinerDNA: Deep Dive into Approaches #3, #9, and #11

**Research Technical Monograph & Phase 3 Design Specification** | Covering the 3 forensic layers (`#3`, `#9`, `#11`) integrated into **MinerDNA** (`miner_forensics`) to achieve **16 / 16** complete approaches prior to testing real ~200-transaction Satoshi-era wallets.

---

## 1. Executive Summary & Architectural Gap Matrix

Out of the 16 analytical approaches documented in `SATOSHI_ERA_FORENSICS_KNOWLEDGE_BASE.md`, **13 are fully implemented and verified** (21/21 automated tests passing), covering Patoshi nonce LSB subbands (`#1`), Z/P nibble anomalies (`#2`), `bnExtraNonce` slopes (`#4`), neighbor RANSAC tracks (`#5`), zero timestamp inversions (`#6`), the Patoshi 300-second floor (`#7`), consecutive burst timing (`#8`), ECDSA DER signature forensics (`#10`), 1-hop CIOH/sweeps (`#12`), synchronized dormant awakenings (`#13`), Whale Alert coinbase dormancy (`#14`), unsolicited dust hygiene (`#15`), and cross-chain BCH/BSV hard-fork key reuse (`#16`).

Three approaches (**#3**, **#9**, and **#11**) remain **partially implemented**. Deeper historical source-code inspection, literature review, and live Bitcoin mainnet probes across 2009–2010 blocks revealed high-leverage missing signals—along with several non-obvious Satoshi-era traps that would cause false positives if naive heuristics were applied.

| # | Approach | Currently Implemented (`miner_forensics`) | Missing Signals Uncovered | Critical False-Positive Traps | Primary Researchers & Pioneers |
| :- | :--- | :--- | :--- | :--- | :--- |
| **#3** | Early CPU vs. Mid-2010 GPU Hashrate, Endianness & Nonce Traversal | `estimated_hashrate_mhs` (`extranonce_continuity`, `neighbor_ransac_cloud`); Patoshi LSB + KS tests (`nonce_patterns`) | Host little-endian CPU scan (`MSB < 16`) vs. `ByteReverse` / `getwork` GPU transition (`LSB < 16` in late 2010), downward scan (`MSB ≥ 240`), 2-thread split-range, `extraNonce` turnover rate `r_en`, era-difficulty hardware classifier (`hardware_generation`) | Confusing late-2010 `ByteReverse` `LSB < 16` (`26–30%`) with Patoshi `[0..9] ∪ [19..58]` (`[10..18]` gap absence + `> #54,316` cutoff guard) | Nakamoto (2009–2010); Laszlo Hanyecz, ArtForz, puddinpop, m0mchil, `tcatm`, Jeff Garzik, Marek Palatinus / Slush (2010); Lerner (2013/2020); BitMEX Research (2018) |
| **#9** | Circadian Rhythm, Circular Statistics & Sleep-Window Profiling | 24-bin UTC histogram cosine similarity (`utc_hour_hist` / `utc_hour_cosine` in `tx_behavior`; `mined_utc_hour_cosine` in `block_time_differences`) | 3-channel separation (human spends, `extraNonce` restarts, mining rigs); exact finite-sample Rayleigh test; sliding `6h`/`8h` circular quiet-gap detector; Satoshi `05:00–11:00 UTC` benchmark; Mardia–Watson–Wheeler two-sample test; optional DST shift check | Midnight wraparound bias in linear cosine; treating 24/7 unattended mining rigs as human sleep cycles; tiny samples (`N < 8`); overweighting shared timezone (`w ≤ 0.85`) | Greenwood & Durand (1955); Mardia (1972); Zar (1999); Berens (2009); Stefan Thomas (2011); Androulaki et al. (FC 2013); Monaco (SPIE 2015); Karaivanov (2020) |
| **#11** | Precision-Guarded Change Heuristics, Early Wallet Fingerprints & 2-Hop Peel Chains | `tx.version`, RBF `nSequence`, anti-fee-sniping `nLockTime`, BIP 69 rate (`tx_behavior`); 1-hop CIOH/sweeps + dust filter (`onchain_graph`) | Precision-guarded 5-vote change detector (`optimal_change`, `power_of_ten`, Satoshi-safe script match, `address_reuse_self`, fresh change) with strict abstention; `65B` uncompressed vs. `33B` compressed pubkey fingerprinting; legacy fee/dust fingerprints; `findNext2`-style bounded 2-hop peel-chain & low-degree sweep tracing | Assuming `vout[1]` is always change (Satoshi `v0.1–v0.3` already used `GetRand(2)`); failing on `P2PK → P2PKH` coinbase spends; exchange-hub cluster collapse on unguarded 2-hop traces | Nakamoto (`CreateTransaction`, 2009–2010); Meiklejohn et al. (IMC 2013); Kalodner et al. (*BlockSci*, USENIX 2020); Möser & Narayanan (FC 2022); Kappos, Yousaf, Stütz, Rollet, Haslhofer & Meiklejohn (USENIX 2022); OXT / ErgoBTC |

---

## 2. Approach #3 — Early CPU vs. Mid-2010 GPU Hashrate, Endianness & Nonce Traversal

### 2.1 What Is Currently Implemented vs. What Is Missing

In the current codebase (`analyzer.py` and `context_cloud.py`), Approach `#3` is only represented indirectly via implied device hashrate `Ĥ = (ΔE / Δt) × 2³²` inside `extranonce_continuity` and `neighbor_ransac_cloud`, plus overall nonce distribution Kolmogorov–Smirnov tests inside `nonce_patterns`. While `Ĥ` measures the throughput of a continuous CPU/rig session, it fails when a wallet has isolated non-adjacent blocks, post-BIP34 pool blocks, or needs explicit separation between early 2009–mid-2010 x86 CPUs (`v0.1.x–v0.3.1`), optimized SIMD/GPU byte-reversed miners (`tcatm`, `puddinpop`, `m0mchil`), and multi-GPU farms (`ArtForz`).

Specifically, four forensic signals are currently missing: (1) byte-level endianness and partial-range CPU/GPU traversal checks (`MSB < 16`, `LSB < 16`, `MSB ≥ 240`, split-range halves), (2) coinbase `extraNonce` turnover speed (`r_en = ΔextraNonce / Δt`), (3) network era/difficulty context calibration across the 2010 CPU-to-GPU regime shift, and (4) a unified pairwise `hardware_generation` classifier.

### 2.2 Live Mainnet Empirical Calibration Across 2009–2010 Bitcoin Epochs

To avoid guessing historical thresholds, we queried live mainnet block headers and coinbases across five landmark epochs via Blockstream API batch sampling (`Jan 2009`, `May 2010`, `Jul 2010`, `Oct 2010`, and `Dec 2010`). The empirical shift in winning nonce byte distributions is dramatic:

| Epoch & Height Sample | n | Diff | Med Nonce | MSB < 16 | MSB ≥ 240 | LSB < 16 | LSB ≥ 240 | Dominant Observed Regime |
| :--- | :-: | -: | -: | -: | -: | -: | -: | :--- |
| **Jan 2009** (`#1,001..#1,030`) | `30` | `1.00` | `0.205` | `33%` | — | `23%` | — | Early Patoshi LSB band `[0..9] ∪ [19..58]` (`37% ≥ 128`) |
| **May 2010** (`#56,441..#56,490`) | `50` | `11.85` | `0.028` | **`78%`** | `0%` | `2%` | `4%` | Stock `v0.2/v0.3` host little-endian x86 CPUs resetting from `0` (`n=30` probe: `80%`) |
| **Jul 2010** (`#70,561..#70,610`) | `50` | `244.21` | `0.004` | **`88%`** | `0%` | `10%` | `4%` | Post-Slashdot surge; stock CPUs resetting before leaving low 1/16th (`n=30`: `87%`) |
| **Oct 2010** (`#85,001..#85,050`) | `50` | `1,378.03` | `0.471` | **`2%`** | `0%` | **`30%`** | `2%` | Byte-order flip: `tcatm` SSE2 / `v0.3` `ByteReverse` / `rpcminer` / `poclbm` |
| **Dec 2010** (`#97,841..#97,890`) | `50` | `12,252.00` | `0.453` | **`0%`** | `4%` | **`26%`** | `0%` | OpenCL/CUDA GPU dominance & Slush pooled mining (`getwork`) |

> [!NOTE]
> Live coinbase samples inspected alongside those headers showed pre-BIP34 <code>extraNonce</code> already reaching thousands per session by May–Jul 2010 (<code>#56,447</code>: <code>extraNonce = 3,371</code>, 2B; <code>#70,568</code>: <code>extraNonce = 5,691</code>, 2B; <code>#70,569</code>: <code>extraNonce = 3,743</code>, 2B) versus double-digit bootstrap values in Oct–Dec (<code>#85,009</code>: <code>34</code>, 1B; <code>#97,849</code>: <code>38</code>, 1B) after rapid worker/pool resets.

### 2.3 Root Cause in Bitcoin `v0.1.0–v0.3.x` & GPU Kernels

Inspecting historical `main.cpp` and `rpcmining.cpp` source code explains the stark flip from `MSB < 16 = 88%` (July 2010) to `LSB < 16 = 30%` (October 2010) with `MSB < 16 = 2%`:

1. **Stock `v0.1.0–v0.3.1` Host-Order CPU Loop (`MSB < 16` Dominance):** `BitcoinMiner()` checked `(++tmp.block.nNonce & 0xffff) == 0` every `65,536` hashes, restarting from `nNonce = 0` or `1` whenever `nTransactionsUpdated != nTransactionsUpdatedLast` or `pindexBest` changed. A 1–5 MH/s CPU took `~859–4,295 seconds` to scan `2³²` nonces, so mempool transactions or competitor blocks almost always reset it before `nNonce` crossed `0x10000000` (giving `MSB < 16` in `78–88%` of May–Jul 2010 blocks vs. `6.25%` uniform baseline, binomial `p < 10⁻⁴⁰`).
2. **Mid/Late-2010 `ByteReverse()`, `getwork`, & GPU Kernels (`LSB < 16` Shift):** First **`tcatm`** (midstate caching + 4-way SSE2 SIMD), Bitcoin `v0.3.x` RPC mining (`pblock->nNonce = ByteReverse(tmp.block.nNonce + j)`), **`puddinpop`** (`rpcminer-cuda` / `rpcminer`), **`m0mchil`** (`poclbm` OpenCL), and the JSON-RPC **`getwork`** protocol (contributed to by **Jeff Garzik** and core developers) incremented counters directly inside big-endian 32-bit SHA-256 input words and serialized the winning header in little-endian byte order. Byte-reversing a small incrementing counter maps `[0x00000000..0x0FFFFFFF]` into **`LSB < 16`** (`26–30%` observed in Oct–Dec 2010 vs. `6.25%` random chance) while scattering `MSB` uniformly across `[0x00..0xFF]` (`0–2% < 16`).

> [!WARNING]
> <strong>Critical Trap — Late-2010 <code>ByteReverse</code> vs. Patoshi LSB:</strong> Because <code>getwork</code> / <code>poclbm</code> / <code>rpcminer</code> byte-reversal concentrates late-2010 winning nonces into <code>LSB &lt; 16</code> (<code>[0..15]</code>), a naive <code>LSB &lt; 58</code> detector would falsely flag October–December 2010 GPU blocks as "Patoshi-like"! Two strict guards prevent this trap: (a) enforce the <code>#0..#54,316</code> active Patoshi ceiling, and (b) test for the signature <strong>OrganOfCorti &amp; TechMiX <code>[10..18]</code> forbidden gap</strong> (<code>[0..9] ∪ [19..58]</code>), which byte-reversed GPU miners violate constantly (<code>10..15</code> appear freely inside <code>LSB &lt; 16</code>).

### 2.4 Historical 2010 Milestones & Hardware Classification Tiers

| Date | Block Height | Difficulty | Milestone / Pioneer | Forensic Signal Transition |
| :--- | :-: | -: | :--- | :--- |
| **Dec 30, 2009** | `32,256` | `1.18` | First difficulty adjustment (`1.0 → 1.18`) | End of constant-diff `1.0` CPU-only bootstrapping |
| **May 19–22, 2010** | `~56,448` | `11.85` | **Laszlo Hanyecz** OpenCL prototype & Pizza Day (`10,000 BTC`) | Stock host-order CPUs (`78% MSB < 16`); Patoshi ceased at `#54,316` |
| **Jul 16–18, 2010** | `68,544` | `181.54` (`4×` clamp) | Slashdot surge + **ArtForz** first multi-GPU block (`"ArtFarm"`) | Max `4×` difficulty jump; early GPUs appear alongside slow CPUs (`88% MSB < 16`) |
| **Jul 27, 2010** | `70,560` | `244.21` | First post-clamp epoch; **puddinpop** CUDA/OpenCL `rpcminer` | Rapid `extraNonce` climbs (`3,700–5,700`) and full `32-bit` wraps |
| **Nov–Dec 2010** | `~95k–100k` | `12,252.00` | **m0mchil** (`poclbm`), **Marek Palatinus / Slush Pool** (`Dec 16`) | Byte-reversed `LSB < 16` (`26–30%`), `MSB < 16` collapses (`0–2%`), pools emerge |

This motivates four explicit hardware/software regimes for a new `hardware_generation` analyzer:
1. **Tier 1 — Single-Core Stock CPU (`0.2–4 MH/s`):** Pre-`getwork` host-order scan (`MSB < 16` dominant, slow `extraNonce` drift `r_en < 0.001 / s`, difficulty `< 500` or pre-Nov 2010).
2. **Tier 2 — Multi-Core CPU / Patoshi-Class (`4–25 MH/s`):** Multi-thread partitioning (Patoshi `[0..9] ∪ [19..58]` or 2-thread `MSB ∈ [0..15] ∪ [128..143]` split), `r_en ≈ 0.001–0.01 / s`.
3. **Tier 3 — Early Single GPU / `ByteReverse` Miner (`25–350 MH/s`):** `LSB < 16` concentration (without `[10..18]` gap) or flat uniform `MSB`, post-May 2010 difficulty (`≥ 11.85`), `r_en ≈ 0.006–0.08 / s`.
4. **Tier 4 — Multi-GPU Rig / Farm (`> 350 MH/s`, ArtForz-Class):** Exhausts `2³²` every `< 12.3 s` (`r_en > 0.08 / s`), uniform `32-bit` nonce span, multi-byte rapid `extraNonce` or early pool template signatures.

### 2.5 Missing Feature & Scoring Blueprint (`hardware_generation`)

1. **Exact Binomial Hardware-Scan Classifier (per wallet, when `n ≥ 4` blocks):**
   - Test `MSB < 16` vs. `p₀ = 1/16 = 6.25%` (`host_le_cpu_reset` if `rate ≥ 0.35` and binomial `p < 0.01`).
   - Test `LSB < 16` (and absence of Patoshi `[10..18]` exclusion) vs. `p₀ = 1/16` (`bytereverse_gpu_or_tcatm` if `rate ≥ 0.22`, `p < 0.01`, and height `> 54,316` or `[10..18]` hits `> 0`).
   - Test downward scan `MSB ≥ 240` (`reverse_scan` if `rate ≥ 0.25`, `p < 0.01`) and 2-thread split `MSB ∈ [0x00..0x0F] ∪ [0x80..0x8F]` (`p₀ = 2/16 = 12.5%`).
2. **Rapid `extraNonce` Turnover Detector (`r_en`):** Within monotonic pre-BIP34 runs (`ΔE ≥ 0`, `60s ≤ Δt ≤ 14d`), compute median implied device speed `Ĥ = median((ΔE / Δt) × 2³² / 10⁶)` and classify GPU-era speeds (`Ĥ ≥ 25 MH/s` impossible for 2009–2010 single CPUs) vs. CPU speeds (`Ĥ < 15 MH/s`).
3. **Pairwise `hardware_generation` Scorer:** Compare classified hardware tier and byte-order mode (`host_le_msb_low` vs. `bytereverse_lsb_low` vs. `uniform_fast_gpu`) with weight `≤ 1.35` when `n ≥ 4` blocks on both sides (down-weighted to `0.25` informational when `n < 4`, because many unrelated miners ran the same stock CPU binary in May–Jul 2010).

---

## 3. Approach #9 — Circadian Rhythm, Circular Statistics & Sleep-Window Profiling

### 3.1 Why Linear 24-Bin Cosine Similarity Is Insufficient

Currently, `miner_forensics` builds a flat 24-bin UTC hour histogram (`utc_hour_hist` in `extractor.py`) and computes cosine similarity (`utc_hour_cosine` inside `tx_behavior`, and `mined_utc_hour_cosine` inside `block_time_differences`). This misses the most informative behavioral patterns for three reasons:

1. **Midnight Wraparound Failure:** An event at `23:55 UTC` (`bin 23`) and an event at `00:05 UTC` (`bin 0`) sit just 10 minutes apart biologically, yet cosine similarity on discrete histogram bins treats them as **completely orthogonal** (`0` overlap). On small Satoshi-era spend counts (`5..25` outgoing spends), two identical night-owl schedules jittering across `23:50–00:20 UTC` can yield near-zero cosine similarity.
2. **Channel Conflation (Human Hands vs. 24/7 Rigs):** Satoshi's CPU miner (Patoshi) ran through long multi-hour autonomous stretches punctuated by reboots, whereas human-signed spend transactions (`tx.block_time` on outgoing spends) directly reflect when a person sat at the keyboard. Mixing continuous mining timestamps with sparse human spends blurs sleep windows.
3. **Missing Statistical Significance & Sleep-Gap Inference:** Raw cosine similarity cannot tell whether an apparent UTC lull (e.g., zero spends between `05:00` and `11:00 UTC`) reflects a statistically significant sleep gap (`p < 0.05`) or uniform random noise across `N = 6` events.

### 3.2 Separating Activity into Three Distinct Circadian Channels

Every wallet correlation run should extract circular timestamps `(t_i mod 86,400)` separately across three behavioral channels (Androulaki et al. 2013; Monaco 2015; Karaivanov 2020):

- **Channel A — Outgoing Human Spends (Dust-Filtered):** Confirm-block timestamps of transactions where the target wallet appears in `vin` (excluding unsolicited tribute dust). Highest fidelity for human keyboard wake/sleep hours, subject to mempool confirmation lag (`~10 min` mean jitter, negligible on 6–8h sleep windows).
- **Channel B — Pre-BIP34 `extraNonce` Reset / Restart Timestamps:** When a pre-BIP34 solo miner reboots `bitcoind` or restarts a mining run (`extraNonce` drops from `E_{k} > 20` back to `E_{k+1} ≤ 10`), the restart timestamp `t_{k+1}` captures when the human operator was physically awake at the machine.
- **Channel C — Mined Block Timestamps (Bot/Rig vs. Part-Time Miner Classifier):** Applying the Rayleigh uniformity test to mined block timestamps separates **always-on 24/7 rigs** (Rayleigh `p ≥ 0.05`, flat circular density) from **part-time workstation miners** who turned mining off before bed or during work hours (Rayleigh `p < 0.05` + crisp sleep gap).

### 3.3 Exact Circular Mathematical Tests to Implement

Let `N` events occur at Unix timestamps `t_1, ..., t_N`. Map each time-of-day into circular phase radians `θ_i ∈ [0, 2π)`:

```text
θ_i = 2π · (t_i mod 86,400) / 86,400        (each UTC hour h corresponds to 15° = π/12 rad)

C = Σ cos(θ_i)       S = Σ sin(θ_i)       R_n = √(C² + S²)       R̄ = R_n / N ∈ [0, 1]

Circular Mean Phase (in UTC hours 0..24):
  μ_UTC = ( atan2(S, C) mod 2π ) · (24 / 2π)
```

#### Test 1 — Finite-Sample Rayleigh Test of Non-Uniformity (`Greenwood & Durand 1955`; `Zar 1999 Eq. 27.4`; `Berens 2009`)
Tests `H₀`: events are uniformly distributed around the 24-hour clock (e.g., an unattended 24/7 mining rig) vs. `H₁`: unimodal circadian preference (`R̄` large). Rather than the inaccurate large-`N` asymptotic `exp(-N · R̄²)`, use Zar's closed-form small-sample approximation (accurate to 3+ decimal places down to `N = 10`, strictly guarded for `N ≥ 8`):

```text
p_Rayleigh = exp( √( 1 + 4N + 4(N² − R_n²) ) − (1 + 2N) )
```

- If `N ≥ 10` spends and `p_Rayleigh < 0.05`: strong circadian periodicity detected, permitting sleep-gap attribution.
- If `N ≥ 15` mined blocks and `p_Rayleigh ≥ 0.15` while Channel A spends show `p_Rayleigh < 0.05`: fingerprints an **always-on 24/7 rig controlled by a circadian human spender**.

#### Test 2 — Circular Sliding Sleep-Window Detector & Satoshi `05:00–11:00 UTC` Benchmark (`Karaivanov 2020`, `Stefan Thomas`)
For window width `W ∈ {6, 8}` hours, scan all `24` circular starting hours `h_0 ∈ {0, ..., 23}` wrapping past `24:00`:

```text
count(h_0, W) = #{ i : fractional_hour(t_i) ∈ [h_0, h_0 + W) mod 24 }
k_min = min_{h_0} count(h_0, W)         q_W = W / 24   (expected uniform share: 25% for 6h, 33.3% for 8h)
```

Statistical significance is computed via both the single-window binomial tail `Binomial_SF` and a **circular scan / bootstrap permutation p-value** (`p_sleep_scan`: fraction of `B = 2,000` uniform replicates on `[0, 24)` having `min_h count_perm(h, W) ≤ k_min`), avoiding the multiple-testing bias of picking the quietest of 24 hours!

- **Satoshi `05:00–11:00 UTC` Benchmark (`Karaivanov 2020`):** Karaivanov documented across `742` Satoshi communications (`2008–2010`) that Satoshi's activity dropped sharply during `05:00–11:00 UTC` (consistent with UK/GMT late-sleeper hours or Americas late-evening offset depending on chronotype). We measure exact `satoshi_gap_frac = count(5, 6h) / N` (expected `0.25` under uniform timing) and compute exact binomial deviation vs. `q = 0.25` — **strictly capped as weak corroboration (`w ≤ 0.5`)** so UK/US-based non-Satoshi users are never misclassified as Satoshi without block-header evidence.

#### Test 3 — Two-Sample Circular Comparison: Mardia–Watson–Wheeler Test (`Mardia 1972`; `Batschelet 1981`)
Compares whether Wallet A (`n_A` timestamps) and Wallet B (`n_B` timestamps) share the same 24-hour distribution **smoothly across midnight**:

```text
1. Pool N = n_A + n_B time-of-day phases and sort ascending; assign pooled ranks r_i ∈ 1..N (mid-ranks for ties).
2. Convert ranks to circular uniform scores:   γ_i = 2π · r_i / N
3. Compute group resultant lengths:
     C_A = Σ_{i∈A} cos(γ_i),   S_A = Σ_{i∈A} sin(γ_i)
     C_B = Σ_{j∈B} cos(γ_j),   S_B = Σ_{j∈B} sin(γ_j)
4. Exact Mardia-Watson-Wheeler W statistic (g = 2 samples):
     W = 2 · [ (C_A² + S_A²) / n_A  +  (C_B² + S_B²) / n_B ]     ~  χ²_2  (when n_A ≥ 10, n_B ≥ 10)
```

For medium samples (`6 ≤ min(n_A, n_B) < 10`), evaluate `p_MWW` by permuting group labels `B = 2,000` times instead of relying on asymptotic `χ²_2`. Complement `W` with:
- **Circular Quiet-Window Jaccard Overlap:** Overlap of `[h_min, h_min + 6h) mod 24` sleep troughs between A and B (`overlap ∈ [0, 1]`).
- **Circular Mean Phase Distance:** `Δφ = min(|μ_A − μ_B|, 24 − |μ_A − μ_B|)` hours (`≤ 2.5h` matches; `≥ 7.5h` antipodal timezones diverge).
- **Multi-Season Daylight Saving Time (DST) Probe (when spans cover summer & winter):** Compare `μ_UTC` in DST months (April–October) vs. standard months (November–March) to test for the `-1.0h` UTC shift characteristic of human schedules in DST-observing regions (UK/US/EU) vs. UTC-fixed regions/bots.

### 3.4 False-Positive & Sample-Size Guards

- **Minimum Event Floor:** Never compute Rayleigh or Mardia–Watson–Wheeler scores on `< 6` events per channel (sleep-gap detection requires `N ≥ 8` events).
- **Strict Weight Cap (`weight ≤ 0.85`):** Millions of completely unrelated Bitcoin users live in London or US Eastern/Pacific timezones. Circadian overlap (`p_MWW > 0.20`, shared quiet window) can corroborate (`score 64–74`) or gently disfavor antipodal schedules (`p_MWW < 0.01` and `Δφ ≥ 7h`, `score 28`), **never dominate hardware or cryptographic proof**.

---

## 4. Approach #11 — Precision-Guarded Change Heuristics, Early Wallet Fingerprints & 2-Hop Peel-Chain Tracing

### 4.1 What Is Currently Implemented vs. What Historical Code Reveals

`tx_behavior` currently scores only global header-level flags (`tx.version`, RBF `sequence`, anti-fee-sniping `nLockTime`, and BIP 69 lexicographic sorting), while `onchain_graph` stops after **1-hop** CIOH, direct transfers, and shared sweep sinks. Two empirical realities of 2009–2012 Bitcoin spending—uncovered directly in Satoshi's original `CreateTransaction()` C++ source code—break naive multi-hop and change heuristics unless explicitly handled:

```cpp
// Bitcoin v0.1.x - v0.3.x CWallet::CreateTransaction() historical pattern:
bool fChangeFirst = GetRand(2);
if (!fChangeFirst)
    wtxNew.vout.push_back(CTxOut(nValueOut, scriptPubKey));       // Payee

int64 nChange = nValueIn - nValue - nFeeRet;
if (nChange >= CENT) // Early clients avoided sub-0.01 BTC change dust thresholds
{
    CScript scriptChange;
    if (scriptPubKey.GetBitcoinAddressHash160() != 0)
        scriptChange.SetBitcoinAddress(vchPubKey);                 // P2PKH change if payee is P2PKH!
    else
        scriptChange << vchPubKey << OP_CHECKSIG;                  // P2PK change only for IP-to-IP P2PK!
    wtxNew.vout.push_back(CTxOut(nChange, scriptChange));
}

if (fChangeFirst)
    wtxNew.vout.push_back(CTxOut(nValueOut, scriptPubKey));       // Payee pushed second
```

Four crucial forensic consequences follow directly from `CreateTransaction()` and early OpenSSL serialization:

1. **Satoshi Already Randomized Change Position (`GetRand(2)`):** A widespread myth in naive clustering scripts assumes early Bitcoin Core always placed change at `vout[1]` (or `vout[0]`). In fact, early Bitcoin Core already flipped a coin via `GetRand(2)` to place change first or second! Conversely, observing **`100%` fixed positional index** (all `vout[0]` or all `vout[last]`) across `n ≥ 6` spends indicates a **custom script, peel-chain daemon, or non-Core wallet** (`Kappos et al. 2022`).
2. **The `P2PK → P2PKH` Change Script-Type Trap:** When a 2009–2010 miner spent a **P2PK** (`<pubkey> OP_CHECKSIG`) coinbase output to a standard `1...` **P2PKH** address, `scriptChange` intentionally copied the **payee's P2PKH script type**—not the coinbase input's P2PK type! Applying a naive `same_script_type_as_input` rule fails on virtually every early coinbase spend unless `P2PK_input → P2PKH_outputs` transitions are treated neutrally.
3. **Uncompressed (`65-Byte`, `04...`) vs. Compressed (`33-Byte`, `02...`/`03...`) ECDSA Pubkeys (`OXT / ErgoBTC`):** In Bitcoin `v0.1.0–v0.5.x` (prior to compressed keys in `v0.6.0`, March 2012), every P2PKH `scriptSig` pushed a **65-byte uncompressed public key** (`0x41 04<32B x><32B y>`), whereas P2PK `scriptSig` contained only `<sig>`. Measuring the `uncompressed_65B_rate` inside `parse_der_signature` separates genuinely old `v0.1–v0.5` signing software from modern wallets sweeping legacy keys!
4. **`nChange >= CENT` (`0.01 BTC = 1,000,000` sats) & Legacy Fixed-Fee Tiers:** Early clients suppressed sub-`0.01 BTC` change into miner fees (zero-change 1-output or exact-pay patterns) and paid exact zero fees (`0`) or legacy fixed fee quanta (`0.01 BTC` / `1,000,000` sats, later `0.0005 BTC` / `50,000` sats), fingerprinting wallet software vintage without touching keys.

### 4.2 Precision-Guarded Change-Output Detector (`Möser & Narayanan FC 2022`; `BlockSci 2020`)

Malte Möser & Arvind Narayanan (*Resurrecting Address Clustering in Bitcoin*, FC 2022, `arXiv:2107.05749`) proved empirically against ground-truth clusters that chaining false-positive change guesses triggers catastrophic **cluster collapse**. Following Möser & Narayanan's constrained design (alongside Kalodner et al.'s composable *BlockSci* framework, USENIX Security 2020), our Phase 3 change detector must prioritize **near-zero false positives via strict abstention**:

1. **Mandatory Disqualifiers (Immediate Abstain):** Skip any transaction if `tx.is_coinbase`, `len(spendable_outputs) ≠ 2` (1-output sweeps handled separately as guaranteed self-sweeps!), `_is_likely_coinjoin(tx)`, duplicate output values (`v_0 == v_1`), `OP_RETURN` carrier, or sub-dust output (`< 546` sats).
2. **Five Independent Sub-Heuristics (on clean 2-output candidate `{out_0, out_1}`):**
   - **H1 — Self-Address Reuse (`address_reuse_self`):** Exactly one output matches an address in `tx.inputs` (strong deterministic self-change when no external taint).
   - **H2 — Optimal Change (`optimal_change`, `Meiklejohn 2013` / `Möser 2022`):** When `len(inputs) ≥ 2`, if **strictly one** output value `v_c` satisfies `v_c < min(input_values)` while the other output satisfies `v_p ≥ min(input_values)` (confirming no unnecessary extra input was added unless change needed splitting), vote `out_c` as change.
   - **H3 — Power-of-Ten Rounding Asymmetry (`power_of_ten`, `Möser 2022`):** Compute decimal trailing-zero precision in satoshis: `tz(v) = max k : v mod 10^k == 0`. If `out_p` is cleanly round (`tz_p ≥ 5`, i.e., `≥ 0.001 BTC` round unit) AND the difference `tz_p − tz_c ≥ 3` while `tz_c ≤ 3`, vote `out_p` as human payment and `out_c` as algorithmic change. *(Cleanly abstains on early 2009–2010 whole-coin splits like `50 → 10 + 40 BTC` where both have `tz = 9`!)*
   - **H4 — Satoshi-Safe Script-Type Match (`address_type`, `Kalodner 2020` / `Möser 2022`):** If `out_0` and `out_1` have **different** script types (e.g., `p2pkh` vs. `p2sh` or `p2wpkh`) and **exactly one** matches the input script type—with explicit exemption when inputs are raw `p2pk` spending to `p2pkh`—vote the matching-type output as change.
   - **H5 — Fresh Change Address (`fresh_address`, `Androulaki 2013`):** Requires API address lookup (`tx_count == 2`, i.e., created in this tx and spent once downstream, whereas merchant/exchange payout addresses accumulate many incoming txs). Used only during active `--trace-hops 2` / `--deep` mode.
3. **Consensus & Abstention Rule (Zero Cluster Collapse):** Declare `change_out = out_c` **only if** `H1` (`address_reuse_self`) fires OR **at least 2 sub-heuristics agree on `out_c` with zero conflicting votes on the opposite output**. Otherwise **abstain (`change_out = None`)**. Under Möser & Narayanan's ground-truth benchmarks, unanimous multi-signal gating cuts false positives below ~1–2% at the intentional cost of lower recall—ideal for forensic attribution.

### 4.3 Precision-Guarded 2-Hop Peel-Chain & Sweep Tracing (`Kappos, Meiklejohn et al., USENIX Security 2022`)

In *"How to Peel a Million: Validating and Expanding Bitcoin Clusters"* (George Kappos, Haaroon Yousaf, Rainer Stütz, Sofia Rollet, Bernhard Haslhofer, and Sarah Meiklejohn, USENIX Security 2022), the authors showed that following naive multi-input peel chains (`findNext`) yields an unacceptable **False Discovery Rate (`FDR ≈ 0.62`)** in problematic clusters because jumping through an exchange or shared-service deposit merges unrelated users.

Their refined **`findNext2`** heuristic collapsed false discoveries to **`FDR = 0.02%` (near zero)** using two structural principles we adapt into a bounded, API-safe 2-hop tracer:

1. **Cluster-Purity & Hub Guard:** Follow a Hop-1 candidate address `A_hop1` (either a **1-output deterministic sweep** or a **consensus change output** from `§4.2`) **only if** `A_hop1` is low-degree (`tx_count(A_hop1) ≤ 10`), non-CoinJoin, and when `A_hop1` spends forward (`Hop-1 → Hop-2`), every co-input belongs either to `{wallet_A, A_hop1}` or has already passed `is_dust_or_spam_tx` filtering (high-degree deposit hubs with `tx_count > 10` immediately terminate traversal as suspected exchanges/mixers!).
2. **Template & Positional Consistency (`Kappos et al. 2022` Feature Vector):** Along candidate chains of length `≥ 3` (`len(inputs) == 1..2`, `len(outputs) == 2`), extract Kappos et al.'s deterministic binary template vector across hops:
   - `version`, `RBF signaling`, `non-zero locktime`, `script-type transition`, and **positional change index** (`always_first`, `always_last`, or `randomized` like Core `GetRand(2)`).
3. **Bounded API & Cache Budget (`--trace-hops 2` / `--deep`):** For `~200-tx` Satoshi wallets, cap Hop-1 expansion to at most **the top 5 lowest-degree sweep/consensus-change addresses per target** (`max 5` lightweight `/rawaddr` or Esplora queries per wallet, cached permanently/TTL in `cache.py`), enabling fast 2-hop correlation:
   - **2-Hop CIOH / Sweep Convergence (`score 82–88, weight 2.1`):** Wallet A's verified Hop-1 change/sweep address co-spends with Wallet B (or with Wallet B's Hop-1 address), OR both Hop-1 addresses sweep into a **low-degree (`tx_count ≤ 20`) Hop-2 sink** outside known dust/CoinJoin patterns.
   - **Expanded Wallet Construction Fingerprints (`tx_behavior` enhancement):** Add `uncompressed_pubkey_rate` (`65B` vs `33B` ECDSA pubkey in `scriptSig`), `zero_fee_rate`, `legacy_fee_tier` (`0.01` / `0.0005 BTC`), `change_index_bias` (`always_first` / `always_last` / `randomized`), and `round_payment_rate` (`power_of_ten`) into `tx_behavior`.

---

## 5. Phase 3 Implementation Roadmap (`13/16 → 16/16`) & Verification Plan

Once approved for implementation, upgrading all three remaining approaches to **16 / 16 complete** maps cleanly across existing modules without altering public API compatibility:

1. **`miner_forensics/citations.py`:** Add **Kappos et al. (USENIX Security 2022)** (`kappos_2022`), **Monaco (2015)** (`monaco_2015`), and **Zar (1999) / Berens (2009)** circular test references (`moser_2022` URL `arXiv:2107.05749` is already corrected).
2. **`miner_forensics/extractor.py`:**
   - Extend `parse_der_signature()` + `extract_ecdsa_fingerprint()` to record `pubkey_len` (`65B` uncompressed vs. `33B` compressed) and `uncompressed_pubkey_rate`.
   - Extend `extract_tx_fingerprint()` with outgoing dust-filtered spend timestamps, `fee_per_tx_quantiles`, `zero_fee_rate`, `detect_guarded_change_output()` (`H1..H4` + consensus abstention), and `change_index_bias`.
   - Add `extract_circadian_profile()` (exact finite-sample Rayleigh `p_Rayleigh`, circular mean `μ_UTC`, sliding `6h`/`8h` sleep-gap scan with permutation `p`, and Satoshi `05:00–11:00 UTC` ratio across outgoing spends, restarts, and mined blocks).
   - Add `extract_nonce_scan_profile()` (`MSB < 16`, `LSB < 16`, `MSB ≥ 240`, 2-thread split `0x00..0x0F ∪ 0x80..0x8F`, `extraNonce` turnover speed `r_en`, and hardware-tier label).
3. **`miner_forensics/analyzer.py` & `scorer.py`:**
   - Add `analyze_hardware_generation` (`#3`), `analyze_circadian_sleep` (`#9`), and `analyze_peel_chain_2hop` (`#11`, activated with `--trace-hops 2` / `--deep`), plus upgrade `analyze_tx_behavior` with guarded change bias, pubkey-format era, and legacy fee tiers.
   - Register the new analyzers cleanly in `ALL_ANALYZERS` with appropriate category weighting (`miner_hardware`, `onchain_graph`) and add plain-English explanations to `SIGNAL_EXPLANATIONS` in `report.py` so `--pdf` continues explaining every test automatically.
4. **`miner_forensics/fetcher.py`, `models.py` & `cli.py`:** Add bounded `--trace-hops {1,2}` (enabled automatically by `--deep`) caching up to 5 low-degree Hop-1 addresses per target in `hop1_profiles` inside `WalletProfile`.
5. **Verification Suite (`tests/test_phase3.py` + Live Calibration):**
   - Synthetic unit tests covering: `v0.3.x` `MSB < 16` CPU vs. `ByteReverse` `LSB < 16` GPU vs. uniform farm; Rayleigh 24/7 bot vs. human `05:00–11:00 UTC` sleeper across midnight (`23:30–00:30` wrap); `P2PK → P2PKH` guarded change abstention on round `50 → 10 + 40 BTC` splits; `findNext2` hub guard (`tx_count > 10` blocked) + 2-hop low-degree sink linkage.
   - Live mainnet calibration against control blocks `#9/#10`, `#78`, May 2010 (`#56,448`), July 2010 (`#70,568`), October 2010 (`#85,008`), and December 2010 (`#97,849`).

---

## 6. Complete Bibliography & Researcher Credits

1. **Androulaki, E., Karame, G. O., Roeschlin, M., Scherer, T., & Čapkun, S. (2013).** *Evaluating User Privacy in Bitcoin.* Financial Cryptography and Data Security (FC 2013). https://eprint.iacr.org/2012/596
2. **ArtForz, Laszlo Hanyecz, puddinpop, m0mchil, tcatm, Garzik, J., & Palatinus, M. / Slush (2010).** *Early OpenCL/CUDA GPU Mining Kernels, `rpcminer`, `poclbm`, SSE2 Midstate Caching, `getwork`, and Pooled Mining.* Bitcoin Historical Source Archives & Bitcointalk (2010).
3. **Berens, P. (2009).** *CircStat: A MATLAB Toolbox for Circular Statistics.* Journal of Statistical Software, 31(10), 1–21 (implementing Greenwood & Durand 1955 / Zar 1999 Rayleigh finite-sample `p`-value).
4. **BitMEX Research (2018).** *Satoshi's 1 Million Bitcoin.* BitMEX Research Blog. https://blog.bitmex.com/satoshis-1-million-bitcoin/
5. **ErgoBTC & OXT Research (2019–2021).** *Transaction Fingerprint Analysis: `Low-R` Grinding, Uncompressed vs. Compressed Pubkeys, and Wallet Heuristic Signatures.* OXT Research.
6. **Greenwood, J. A., & Durand, D. (1955).** *The Distribution of Length and Components of the Sum of n Random Unit Vectors.* Annals of Mathematical Statistics, 26(2), 233–246.
7. **Kalodner, H., Möser, M., Lee, K., Goldfeder, S., Plattner, M., Chator, A., & Narayanan, A. (2020).** *BlockSci: Design and applications of a blockchain analysis platform.* USENIX Security Symposium 2020. https://arxiv.org/abs/1709.02489
8. **Kappos, G., Yousaf, H., Stütz, R., Rollet, S., Haslhofer, B., & Meiklejohn, S. (2022).** *How to Peel a Million: Validating and Expanding Bitcoin Clusters.* 31st USENIX Security Symposium (USENIX Security 2022).
9. **Karaivanov, D. (2020)** *(building on Stefan Thomas, 2011)*. *Where Was Satoshi Nakamoto?* The Chain Bulletin. https://chainbulletin.com/
10. **Lerner, S. D. (2013; 2019; 2020).** *The Well Deserved Fortune of Satoshi Nakamoto*; *The Return of the Deniers and the Revenge of Patoshi*; *A New Mystery in Patoshi Timestamps*; *The Patoshi Mining Machine.* Bitslog. https://bitslog.com/
11. **Mardia, K. V. (1972) & Batschelet, E. (1981).** *Statistics of Directional Data* (Academic Press) & *Circular Statistics in Biology* — Mardia–Watson–Wheeler Uniform Scores two-sample test.
12. **Meiklejohn, S., Pomarole, M., Jordan, G., Levchenko, K., McCoy, D., Voelker, G. M., & Savage, S. (2013).** *A Fistful of Bitcoins: Characterizing Payments Among Men with No Names.* ACM IMC 2013. https://cseweb.ucsd.edu/~smeiklejohn/files/imc13.pdf
13. **Monaco, J. V. (2015).** *Identifying Bitcoin Users by Transaction Behavior.* Proceedings of SPIE 9497, Mobile Multimedia/Image Processing, Security, and Applications.
14. **Möser, M., & Narayanan, A. (2022).** *Resurrecting Address Clustering in Bitcoin.* Financial Cryptography and Data Security (FC 2022). https://arxiv.org/abs/2107.05749
15. **Nakamoto, S. (2009–2010).** *Bitcoin `v0.1.0–v0.3.x` Reference Client Source Code (`src/main.cpp`: `BitcoinMiner()`, `CreateTransaction()`, `SelectCoins()`).* Historical Bitcoin Source Archives.
16. **OrganOfCorti & TechMiX (2014).** *Satoshi's Hashrate / Patoshi Nonce Subrange Analyses.* Neighborhood Pool Watch. https://organofcorti.blogspot.com/
17. **Watson, G. S. (1961, 1962).** *Goodness-of-fit tests on a circle.* Biometrika, 48–49 — Watson's `U²` empirical distribution test on circular data.
18. **Zar, J. H. (1999).** *Biostatistical Analysis* (4th Edition, Chapter 27, Equation 27.4). Prentice Hall.
