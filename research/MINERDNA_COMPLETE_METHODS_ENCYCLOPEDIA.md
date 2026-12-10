# The MinerDNA Complete Forensic Methods Encyclopedia

**Every Algorithm, Formula, Byte Layout, Guardrail, and Worked Example — Explained Twice: First for Researchers & Engineers, Then in Plain English for an 18-Year-Old**

**Version:** 2.0 Comprehensive Edition · **Codebase Coverage:** Layer 0 (7 Patoshi Checks) + All 18 Pairwise Analyzers + Composite Scorer + 5 Guardrails + Infrastructure & 77 Automated Tests · **Grounded In:** 30 Published Research Studies

---

## How to Use This Encyclopedia

Bitcoin blockchains do not print a miner's name, IP address, motherboard serial number, or home address inside a block. Every Bitcoin address is just a cryptographic hash derived from a random-looking 256-bit number. Yet when real humans run real computers, write real mining code, leave PCs running for days without rebooting, forget to sync their system clocks, claim hard-forked airdrops, or sweep 17-year-old coins at the exact same minute, they leave subtle, mathematically measurable fingerprints across five independent layers of data.

**MinerDNA** is engineered to extract every one of those fingerprints—and just as importantly, to know when evidence is *too weak* to trust so innocent or coincidental addresses are never falsely merged. Because this system draws from cryptography, directional statistics, hardware architecture, network timing, and graph theory, **every single method in this book is explained completely in two parallel tracks**:

1. **Track A — Technical Deep Dive (For Researchers, Analysts & Engineers):** Covers the exact data sources, byte layouts, mathematical formulas, statistical tests, scoring tables (`score`, `weight`, `confidence`), edge cases, failure modes, and worked numerical calculations straight from MinerDNA's verified source code (`patoshi.py`, `analyzer.py`, `extractor.py`, `context_cloud.py`, `fork_checker.py`, `scorer.py`).
2. **Track B — Plain-English Breakdown (Explained Like You're 18):** Explains the exact same method from scratch using real-life analogies—gaming PCs, wristwatches, school lockers, arcade tickets, cash registers, spam DMs, and spare house keys—with step-by-step stories showing how the method catches a match, how it proves two wallets are *different* people, and when it can be tricked.

> [!NOTE]
> <strong>Core Design Rule Across Every Chapter:</strong> MinerDNA separates two completely different questions that public commentators constantly mix up. <strong>Question 1 (Layer 0):</strong> <em>"Does this wallet look like Satoshi Nakamoto's Patoshi miner?"</em> <strong>Question 2 (Layers 1–4):</strong> <em>"Do Wallet A and Wallet B belong to the same physical machine or human entity—whether or not they are Satoshi?"</em> Answering these separately prevents both false Satoshi hysteria and missed linkages between non-Satoshi early miners.

### Master System Architecture Diagram

```
Targets (Bitcoin Addresses or block:<height> Tokens)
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

### Complete Table of Methods Covered in This Book

| Layer | Method / Engine | Category | Core Question Answered | Max Weight |
| :--- | :--- | :--- | :--- | :--- |
| **Layer 0** | `assess_satoshi_attribution` (7 checks) | Per-Wallet Patoshi | Does this single wallet match Satoshi's Patoshi rig? | Standalone (0–100) |
| **Layer 1 · #1** | `nonce_patterns` | `miner_hardware` | Do both share Patoshi LSBs, Bayesian LR, KS bias, or fixed nonce bits? | 2.40 |
| **Layer 1 · #2** | `nonce_nibbles` | `miner_hardware` | Do hex nibbles show Oskarsdottir–Mallett Z or P hardware anomalies? | 1.40 |
| **Layer 1 · #3** | `hardware_generation` | `miner_hardware` | Host-LE 2009 CPU vs. ByteReverse 2010 GPU vs. reverse/split scan? | 1.35 |
| **Layer 1 · #4** | `extranonce_continuity` | `miner_hardware` | Did both come from one uninterrupted RAM extraNonce slope or Stratum slot? | 2.60 |
| **Layer 1 · #5** | `neighbor_ransac_cloud` | `miner_hardware` | Same RANSAC track, rebooted Track-Level Cohort, or RTC crystal drift? | 2.40 |
| **Layer 2 · #6** | `version_rolling` | `miner_software` | Legacy nVersion, non-BIP320 firmware bits, or disjoint BIP320 masks? | 1.80 |
| **Layer 2 · #7** | `coinbase_structure` | `miner_software` | 33 pools, solo ASCII tags, BIP141 witness, AuxPoW geometry, OP_PUSHDATA? | 2.10 |
| **Layer 2 · #8** | `coinbase_outputs` | `miner_software` | Unspent P2PK exact pubkey reuse, 65B/33B format, OP_RETURN, slot order? | 3.00 |
| **Layer 3 · #9** | `clock_skew_and_era` | `miner_hardware` | 5-year era gap, two-sided neighbor-bracket PC clock spikes & ±360 s dead-zone? | 1.70 |
| **Layer 3 · #10** | `block_time_differences` | `miner_hardware` | Timestamp inversions, 0–60 s zero-latency bursts, ≥ 300 s Patoshi floor? | 1.60 |
| **Layer 2 · #11** | `block_policy` | `miner_software` | Intra-block tx fee-rate sorting, soft-cap tiers, zero-fee & fee forfeiture? | 1.50 |
| **Layer 4 · #12** | `onchain_graph` | `onchain_graph` | Dust-filtered & CoinJoin-guarded CIOH, sweeps, funders, 5-vote change? | 3.00 |
| **Layer 4 · #13** | `peel_chain_2hop` | `onchain_graph` | Kappos findNext2 peel chains, 1–4 hop bidirectional BFS & dust-aware hub shield? | 2.40 |
| **Layer 4 · #14** | `ecdsa_signatures` | `onchain_graph` | Exact DER nonce r-collisions (cryptographic proof) & High-S vs. Low-R profile? | 2.80 |
| **Layer 4 · #15** | `dormant_awakening` | `onchain_graph` | Did ≥ 1-year cold vaults wake up together within ≤ 6 or ≤ 144 blocks? | 2.20 |
| **Layer 4 · #16** | `crosschain_fork_reuse` | `onchain_graph` | Were untouched BTC keys swept together on BCH, BSV, XEC, CLAM, or BTG? | 3.00 |
| **Layer 3 · #17** | `circadian_sleep` | `onchain_graph` | Rayleigh circular periodicity, 6h/8h sleep scans, MWW phase test? | 0.80 |
| **Layer 4 · #18** | `tx_behavior` | `onchain_graph` | Supporting wallet habits: version, RBF, locktime, BIP69, change bias, fees? | 0.65 |
| **Scorer** | `score_pair` + 5 Guardrails | Aggregation | 55/45 decomposition, Habit/Era/Dust/Hub/Single-Block Ceiling (≤ 62.0), clustering | Final (0–100) |

---

# PART I — LAYER 0: THE SATOSHI / PATOSHI ATTRIBUTION ENGINE

## Layer 0 Overview (`miner_forensics/patoshi.py`)

Before MinerDNA ever compares Wallet A against Wallet B, it evaluates **every individual target on its own** against the empirically documented **Patoshi** signature—the distinctive custom miner that mined roughly 22,000 blocks (~1.1 million BTC) between January 2009 and May 2010, widely attributed to Satoshi Nakamoto [Lerner 2013/2019/2020; OrganOfCorti & TechMiX 2014; BitMEX Research 2018; Whale Alert 2020].

### Track A — Technical Deep Dive (All 7 Structured Criteria)

`assess_satoshi_attribution(profile)` inspects all mined blocks on `profile` and computes a weighted mean across up to seven structured checks (`SatoshiCheck`), then applies an additive **spend modifier** and **two hard LSB disqualification caps**.

#### Criterion 1: `mined_blocks_present`
If `len(profile.mined_blocks) == 0`, Patoshi header forensics do not apply. The engine returns `satoshi_score = None`, `classification = "No Direct Mined Blocks"`, `confidence = "low"`, and notes whether the wallet's earliest non-coinbase transaction occurred at height `≤ 100,000` (a Satoshi-era recipient or downstream spend wallet rather than a direct coinbase).

#### Criterion 2: `patoshi_height_window`
Patoshi ceased mining permanently at block **`#54,316`** (May 2010) [Lerner 2019; Whale Alert 2020]. Every mined block is checked against four literature-calibrated height windows:

| Height Condition | Result | Score | Weight | Notes / Caveats |
| :--- | :--- | :--- | :--- | :--- |
| All blocks `> #54,316` | Immediate exit (`FAIL`) | **0.0** | Hard exit | `Post-Satoshi Era (Not Patoshi)`, `high` confidence |
| Mix of `≤ #54,316` and `> #54,316` | `FAIL` | 15.0 | 1.5 | Inconsistent with Patoshi May 2010 cessation |
| Max height `≤ #20,000` | `PASS` | 92.0 | 1.3 | BitMEX Research (2018) strictest high-confidence early core |
| Max height `#20,001..#36,288` | `PASS` | 84.0 | 1.2 | Lerner (2013) core window + explicit BitMEX `#20,000` caveat |
| Max height `#36,289..#54,316` | `PASS` | 72.0 | 1.1 | Extended Patoshi tail + strong BitMEX late-window noise warning |

#### Criterion 3: `patoshi_nonce_lsb` (OrganOfCorti & TechMiX Sub-Bands + Exact Binomial Test)
Every Bitcoin block header includes a 32-bit unsigned integer `nonce` (`0` to `4,294,967,295`). Normal Bitcoin v0.1.x miners iterate through all 256 possible values of the least-significant byte `LSB = nonce & 0xFF` uniformly (`0..255`). Patoshi's custom multi-threaded miner instead partitioned the last byte into five 10-value bands while leaving a forbidden 9-value gap (`10..18`) and everything above `58` virtually empty:

- **`B0 (0..9)`** — Valid Patoshi band (10 values)
- **`GAP (10..18)`** — Forbidden gap (9 values; essentially never produced by Patoshi)
- **`B1 (19..28)`**, **`B2 (29..38)`**, **`B3 (39..48)`**, **`B4 (49..58)`** — Valid Patoshi bands (40 values)
- **`OUT (59..255)`** — Outside Patoshi range (197 values)

Total valid Patoshi byte values = `50 / 256 = 0.1953125` (`19.53%`). For `n` early blocks with `k` Patoshi LSB hits (`lsb_rate = k / n`), MinerDNA calculates the exact upper-tail binomial probability of seeing at least `k` hits purely by chance: `p = P(X ≥ k | n, 50/256) = binom.sf(k − 1, n, 50/256)`.

- If `lsb_rate == 1.0`: score `94.0` (if `n ≥ 3`) or `86.0` (if `n < 3`), weight `2.8` (`PASS`).
- If `0.80 ≤ lsb_rate < 1.0`: score `76.0`, weight `2.5` (`PASS`, plus explicit warning if any hit lands in `GAP [10..18]`).
- If `lsb_rate < 0.80`: score `5.0` (if `lsb_rate == 0.0`) or `25.0 × lsb_rate`, weight `3.0` (`FAIL`).

#### Criterion 4: `zero_timestamp_inversions`
Lerner (2020) discovered that Patoshi blocks never exhibit negative timestamp inversions (`t[h] < t[h−1]` or internal height-ordered inversions `t[j] < t[i]` for `h[j] > h[i]`), reflecting a single coherent local PC clock. MinerDNA sums parent inversions (`prev_inversions`) plus internal inversions (`internal_inversions`): `0` inversions → `84.0` (weight `1.4`, `PASS`); `≥ 1` inversion → `10.0` (weight `1.8`, `FAIL`).

#### Criterion 5: `patoshi_300s_gap_rule`
After the initial bootstrap period (`height ≥ 500`), Patoshi's mining loop maintained a minimum inter-block timestamp spacing of `Δt = t[h] − t[h−1] ≥ 300 seconds` (5 minutes). Bootstrap blocks (`< #500`) are explicitly exempt (`passed = None`). For post-bootstrap early blocks: `100%` obeying `≥ 300 s` → `88.0` (weight `1.4`); `≥ 75%` → `65.0` (weight `1.1`); `< 75%` → `18.0` (weight `1.5`, `FAIL`).

#### Criterion 6: `coinbase_spend_status` (Whale Alert 2020 Modifiers)
Whale Alert audited all 22,503 Patoshi coinbases and confirmed that the core reserve has never moved—except for documented January 2009 test transactions (such as Block `#9` sent at height `#170` to Hal Finney). MinerDNA inspects the maximum block height of any outgoing non-coinbase spend:

- `unspent`: score `88.0`, weight `1.2`, modifier **`0.0`** (`PASS`)
- `early_2009_test_spend` (all outgoing spends at height `≤ 1,000`): score `80.0`, weight `1.1`, modifier **`0.0`** (`PASS`)
- `spent_2009_2010` (spent between `#1,001` and `#54,316`): score `35.0`, weight `1.3`, additive penalty **`−10.0`** (`FAIL`)
- `spent_post_satoshi` (spent after `#54,316` or unconfirmed): score `10.0`, weight `1.8`, additive penalty **`−25.0`** (`FAIL`)

#### Criterion 7: `legacy_coinbase_template`
Verifies that every early block uses block header `version == 1`, legacy `p2pk` payout output, and zero known pool tags: all true → `82.0` (weight `0.8`, `PASS`); otherwise `25.0` (weight `1.0`, `FAIL`).

#### Hard Disqualification Caps & Final Classification
After computing `raw_score = clamp((Σ sᵢ·wᵢ / Σ wᵢ) + spend_modifier, 0, 100)`, Layer 0 enforces two **hard non-overridable ceilings**:
- If `lsb_rate == 0.0` → `raw_score = min(raw_score, 28.0)` (`confidence = "high"`)
- If `lsb_rate < 0.50` → `raw_score = min(raw_score, 48.0)`

Final verdict bands: **`≥ 72.0`** = *Likely Patoshi (Satoshi)*; **`52.0–71.9`** = *Possible Patoshi (Inconclusive / Noisy Window)*; **`< 52.0`** = *Satoshi-Era Non-Patoshi Miner*.

#### Three Worked Real-World Layer 0 Calculations

| Target | Height | LSB & Sub-Band | Δt vs. Prev | Spend Status | Weighted Math + Modifiers / Caps | Final Layer 0 Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Satoshi Block #9** (`12cbQLT...`) | `#9` (`≤ 20k`: `92.0 × 1.3`) | `27` (`B1`, `100%`: `86.0 × 2.8`) | Exempt (`< #500`), `0` inv (`84.0 × 1.4`) | `early_2009_test_spend` (`#170`: `80.0 × 1.1`, mod `0`) | Legacy template (`82.0 × 0.8`) → Weighted mean `631.6 / 7.4 = 85.35` → **`85.4`** | **Likely Patoshi** (`medium`) |
| **Hal Finney Block #78** (`1AiBYt8...`) | `#78` (`≤ 20k`: `92.0 × 1.3`) | `82` (`OUT`, `0%`: `5.0 × 3.0`) | Exempt, `0` inv (`84.0 × 1.4`) | `spent_post_satoshi` (`10.0 × 1.8`, mod `−25.0`) | Mean `335.8 / 8.3 = 40.46`; minus `25.0` = **`15.5`** (also capped `≤ 28.0`) | **Non-Patoshi** (`high`) |
| **Dec 2009 Block #30,178** (`16pLdM4...`) | `#30,178` (`≤ 36.2k`: `84.0 × 1.2`) | `53` (`B4`, `100%`: `86.0 × 2.8`) | `121 s` (`FAIL`: `18.0 × 1.5`), `0` inv (`84.0 × 1.4`) | `spent_post_satoshi` (`#978,871`: `10.0 × 1.8`, mod `−25.0`) | Mean `569.8 / 9.5 = 59.98`; minus `25.0` = **`35.0`** | **Non-Patoshi** (`low`) |

---

### Track B — Plain-English Breakdown (Explained Like You're 18)

Imagine a legendary graffiti artist named "Patoshi" painted 22,000 murals around a city between January 2009 and May 2010, then vanished forever and never touched a single painting again. Years later, someone finds an old 2009 mural and shouts on social media: *"OMG! Patoshi is back!"* How do you check if it's *actually* Patoshi or just some random kid from 2009?

You run a **7-point checklist** on that mural:
1. **Did they even paint a mural?** If the wallet never mined a block (it only received Bitcoin from someone else), this test doesn't even apply.
2. **Was it painted before May 2010?** Patoshi stopped painting at block `#54,316`. If the block is from 2012 or 2020, instant `0/100`—not Patoshi. Even in late 2009 (after block `#20,000`), tons of other kids bought spray paint, so we add a warning label.
3. **Did they use Patoshi's weird favorite lottery numbers?** Every miner rolls a giant 32-bit dice (`nonce`) to win a block. Normal computers roll numbers ending in anything from `0` to `255` equally. Patoshi's custom code had a quirk: the last byte of its winning number *only* ever landed in `0–9` or `19–58`—skipping `10–18` completely and never touching `59–255`. That's only 50 numbers out of 256 (~1 in 5). If a block ends in `82` (like Hal Finney's Block `#78`), Patoshi's custom rig basically *couldn't* have produced it—hard cap `≤ 28/100`!
4. **Did the artist's watch ever jump backward?** Because Patoshi ran on one main computer, its timestamps never went backwards compared to the previous block. If a wallet's clock jumps backward, that's a red flag against Patoshi.
5. **Did they wait at least 5 minutes between blocks?** After the first 500 blocks, Patoshi's blocks always sat at least `300 seconds` (5 minutes) after the previous block. That single rule busted the viral December 2009 Block `#30,178` rumor: its last byte was `53` (lucky 1-in-5 coincidence!), *but* it was mined only `121 seconds` after the previous block!
6. **Did they cash out years later?** Patoshi's ~1.1 million BTC stash has famously sat untouched (except tiny January 2009 test sends like sending 10 BTC to Hal Finney). If a 2009 coinbase suddenly wakes up and moves 17 years later, MinerDNA slaps a `−25` point penalty on it.
7. **Does it look like 2009 stock software?** Plain Version 1 header, old-school `P2PK` lock, no mining pool name stamped inside.

**When can this get tricked?** If a random 2009 hobbyist mined just **1 block**, never spent it, happened to wait `≥ 5` minutes, and got lucky on the 1-in-5 (`19.53%`) lottery roll for the last byte, Layer 0 will warn you explicitly: *"Single-block Patoshi check: 19.5% random chance!"*

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Layer 0 is a 7-item "Is this really Satoshi?" bouncer. It checks the date, the weird 50-out-of-256 winning number quirk, the 5-minute spacing rule, backward clocks, and whether the coins ever moved—so a lucky 1-in-5 coincidence never fools you.

---

# PART II — LAYER 1: HARDWARE PHYSICS, NONCES & EXTRANONCE FORENSICS

Layer 1 examines permanent physical footprints baked into Bitcoin block headers and early coinbase counters by the miner's CPU, GPU, or ASIC chip at the exact moment a block was mined. Because these artifacts live inside the mined block itself, **Layer 1 works even if a wallet has NEVER sent a single outgoing transaction in 17 years**.

---

## Method #1: Nonce Patterns, Bayesian Patoshi LRs & Invariant Bitmasks (`nonce_patterns`)

**Category:** `miner_hardware` · **Max Weight:** `2.40` · **Citations:** Lerner 2013/2019; OrganOfCorti & TechMiX 2014

### Track A — Technical Deep Dive

Every Bitcoin block header contains a 32-bit `nonce` (`0x00000000`..`0xFFFFFFFF`). Under an unbiased cryptographic search, the winning `nonce` is uniformly distributed across `[0, 2³² − 1]`, meaning its least-significant byte `LSB = nonce & 0xFF` and most-significant byte `MSB = (nonce >> 24) & 0xFF` are both uniform over `0..255`. `analyze_nonce_patterns` executes **three distinct statistical mechanisms**:

1. **Early-Era Patoshi LSB Binomial Comparison (`max_height < 50,000`):** Computes each wallet's Patoshi LSB hit rate `pat_a`, `pat_b` across `[0..9] ∪ [19..58]` (`p₀ = 50/256 ≈ 0.1953125`):
   - **Both Patoshi (`pat_a ≥ 0.85` and `pat_b ≥ 0.85`):** Pools `k = hits_A + hits_B` out of `n = len(A) + len(B)` and computes the exact binomial coincidence tail `p = binom.sf(k − 1, n, 50/256)`. Scoring tiers: `p < 0.001` → **`94.0`** (`weight 2.4`, `high`); `p < 0.01` → **`88.0`** (`weight 2.0`, `high`); else → **`82.0`** (`weight 1.7`, `medium`).
   - **Patoshi vs. Non-Patoshi Mismatch (`one ≥ 0.85`, `other ≤ 0.25`):** Returns **`14.0`** (`weight 1.7`, `medium`), actively separating Patoshi blocks from concurrent non-Patoshi miners.
2. **Era-Calibrated Bayesian Patoshi Likelihood Ratio (`max_height < 55,000`):** Rather than treating every block binarily, MinerDNA computes a multiplicative per-block likelihood ratio `LR = Π P(LSBᵢ | Patoshi) / P(LSBᵢ | Uniform)` stored in `evidence`:
   - `LSB ∈ [0..9] ∪ [19..58]`: `LR_block = 0.995 / (50/256) ≈ 5.094×`
   - `LSB ∈ [10..18]` (forbidden OrganOfCorti/TechMiX gap): `LR_block = 0.0005 / (9/256) ≈ 0.0142×`
   - `LSB ∈ [59..255]` (outside): `LR_block = 0.0045 / (197/256) ≈ 0.00585×`
   - *Worked Numerical Example:* One in-band block yields `LR = 5.09×` (modest evidence—a 1-in-5 hit). Three consecutive in-band blocks yield `5.094³ = 132.2×`. One single out-of-band block (`LSB = 82`) yields `0.00585×` (171:1 *against* Patoshi!). Even if paired with one in-band block, `5.094 × 0.00585 = 0.0298×` (33:1 against).
3. **Invariant 32-Bit Nonce Bitmasks (`len ≥ 4` each) & Kolmogorov–Smirnov Distribution Tests (`len ≥ 5` each):**
   - **Fixed Bitmasks:** Computes `fixed_zero = (~OR(nonces)) & 0xFFFFFFFF` and `fixed_one = AND(nonces)` to expose hardware/FPGA firmware that permanently pins certain bit lanes to `0` or `1`.
   - **2-Sample KS Tests:** Normalizes nonces to `[0, 1)` (`nonce / 2³²`) and runs `kstest(norm, "uniform")` per wallet plus `ks_2samp` on full nonces, LSBs, and MSBs. If `min(p_2samp, p_lsb, p_msb) < 0.02` → **`18.0`** (`weight 1.4`, statistically distinct hardware bias). If both reject uniformity (`p_uni < 0.03`) *and* match each other (`p_2samp > 0.10`) → **`78.0`** (`weight 1.5`, shared non-uniform hardware bias). If both look uniform → **`50.0`** (`weight 0.25`, neutral non-discriminating).

### Track B — Plain-English Breakdown (Explained Like You're 18)

Think of mining Bitcoin like trying to unlock a digital padlock by guessing random 10-digit PINs super fast until one pops the lock open. A normal computer guesses every possible number fairly, so the winning PIN could end in literally *any* digits.

Now imagine one secret hacker modified their auto-guesser so it **only tries PINs ending in `0–9` or `19–58`**, never `10–18` and never `59–255`.
- If Wallet A mined 2 blocks ending in `27` and `41`, and Wallet B mined 2 blocks ending in `5` and `52`, the chance of 4 random blocks *all* landing inside that tiny 50-number club is `(50/256)⁴ = 0.14%` (less than 1 in 680!). That's strong evidence they ran the exact same custom code (`88.0–94.0`).
- Even better, the **Bayesian Likelihood Ratio** works like a betting multiplier: each in-band block multiplies your odds by **`5.09×`**, while a single block ending in `82` multiplies your odds by **`0.00585×`**—instantly nuking the Patoshi theory!
- And for newer miners with 4+ blocks, MinerDNA checks **locked binary bits** (did the mining chip literally glue certain 0s and 1s in place?) and runs a **shape comparison test (KS test)** to see if both rigs have the exact same weird bias—while giving a boring neutral `50.0` (tiny weight) if both are just normal random hardware, so normal miners don't get falsely linked!

**When can this get tricked?** Two completely unrelated 2009 wallets that each mined just 1 block both have a `19.53%` chance of landing in `[0..9] ∪ [19..58]`, giving a `3.8%` chance both land there by pure luck—which is why Layer 0 and `scorer.py` cross-check `extraNonce`, timing, and spend status too.

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Normal mining hardware spits out totally random winning numbers; buggy or custom early hardware had weird favorites and skipped zones—and this check measures whether two wallets share the exact same "loaded dice."

---

## Method #2: Nonce Hex Nibble Anomalies — Z-Anomaly & P-Anomaly (`nonce_nibbles`)

**Category:** `miner_hardware` · **Max Weight:** `1.40` · **Citations:** Oskarsdottir & Mallett 2021 (*PLOS ONE*); Lerner 2013

### Track A — Technical Deep Dive

In 2021, Oskarsdottir and Mallett published a full-chain empirical audit in *PLOS ONE* examining the **8 individual 4-bit hexadecimal nibbles** of Bitcoin block nonces serialized in little-endian wire order (`nonce.to_bytes(4, "little").hex()`). Each nibble has 16 uniform values (`0..f`, expected frequency `6.25%` per digit). They discovered two statistically dramatic non-random early-era anomalies (`extract_nonce_nibbles` in `extractor.py`):

1. **Z-Anomaly (Penultimate-Zero Nibble):** Position index `6` in the 8-character little-endian hex string (`nibbles_le[6]`, i.e., the high nibble of the most-significant byte) equals `0` far more frequently than the `1/16 = 6.25%` uniform baseline—caused by early 2009–2011 CPUs/miners starting nonce loops at `0` and finding blocks before scanning past `0x0FFFFFFF`.
2. **P-Anomaly (Extended Patoshi First-Nibble Bias):** Position index `0` (`nibbles_le[0]`, the high nibble of the least-significant byte) concentrates inside `{0, 1, 2, 3}` (`0x00..0x3F`, baseline `4/16 = 25%`), extending slightly beyond strict `[0..58]` Patoshi bounds.

`analyze_nonce_nibbles` requires **`≥ 4` blocks per wallet** (below 4 blocks it returns neutral `50.0`, `weight 0.15`, avoiding small-sample noise) and runs exact one-sided binomial tail tests (`p_val_z` at `p₀ = 1/16`; `p_val_p` at `p₀ = 4/16`):

- **Shared Z-Anomaly** (`z_rate ≥ 0.30` and `p_val_z < 0.02` on both): **`82.0`** (`weight 1.4`, `medium`).
- **Divergent Z-Anomaly** (one exhibits strong Z-Anomaly, the other does not): **`20.0`** (`weight 1.2`, `medium`).
- **Shared P-Anomaly** (`p_rate ≥ 0.65` and `p_val_p < 0.03` on both): **`78.0`** (`weight 0.85`, `medium` — lower weight to avoid double-counting `nonce_patterns`).
- **Divergent P-Anomaly** (one exhibits P-Anomaly, the other does not): **`22.0`** (`weight 0.85`, `medium`).
- **No anomaly on either:** **`50.0`** (`weight 0.20`, `low`).

*Worked Example:* Suppose Wallet A mined 10 blocks in 2010 and 6 of them have `nibbles_le[6] == 0` (`z_rate = 60%`). Under uniform hardware (`6.25%`), `P(X ≥ 6 | 10, 0.0625) = 0.000017` (`p < 0.02`!). If Wallet B mined 10 blocks with `5/10` Z-zeros (`p = 0.00024`), both fire `z_high = True` → **`82.0`** (`weight 1.4`). If Wallet C has `0/10` Z-zeros → **`20.0`** (separates them cleanly!).

### Track B — Plain-English Breakdown (Explained Like You're 18)

Imagine every winning lottery number is written as an 8-digit hex code like `1b 4f a2 07`. Each digit (`0` through `f`) is called a **nibble** (half a byte). Normally, the 7th digit should be a `0` only `1 out of 16` times (`6.25%`).

Why would the 7th digit suddenly be `0` **half the time**? Because early 2009–2010 computers always started counting from `0` and were so slow—or difficulty was so low—that they kept winning the block *early* before the counter ever climbed very high! That's the **Z-Anomaly** (second-to-last digit is `0`). Similarly, the **P-Anomaly** checks whether the *very first* hex digit is stuck inside `0, 1, 2, or 3` way more than the normal `25%`.

MinerDNA refuses to guess on tiny samples (needs at least 4 blocks per wallet). When both wallets show a crazy-improbable spike of zeros (`≥ 30%`, `p < 0.02`), it's a solid clue they used the same slow early-era hardware loop (`82.0`). If one shows it and the other doesn't, they probably ran on totally different gear (`20.0`).

**When can this get tricked?** Two unrelated 2009 CPU miners using the exact same default Bitcoin software at difficulty `1` can both exhibit the Z-Anomaly—so it's weighted moderately (`1.4`), never enough by itself to merge two strangers without extra proof.

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Slow 2009 CPUs started counting from zero and usually won before reaching high numbers—leaving telltale zeros in the 7th hex digit of their nonces (<code>Z-Anomaly</code>) that modern GPUs and ASICs never leave.

---

## Method #3: Hardware Generation — CPU vs. ByteReverse GPU & Scan Modes (`hardware_generation`)

**Category:** `miner_hardware` · **Max Weight:** `1.35` · **Citations:** 2010 GPU Pioneers; Lerner 2020 (Machine); BitMEX Research 2018

### Track A — Technical Deep Dive

During mid-2010, Bitcoin mining underwent a historic architectural shift from stock x86 CPUs to early OpenCL/CUDA GPU kernels (written by Laszlo Hanyecz, ArtForz, puddinpop, m0mchil, and tcatm) [2010 GPU Pioneers]. Because SHA-256 processes big-endian 32-bit words while x86 CPUs store integers in little-endian host order, stock CPU miners incremented `nonce` from `0` upward in host little-endian order—producing winning nonces concentrated in low **`MSB < 16`** (`(nonce >> 24) < 16`, i.e., `nonce < 2²⁸`). Early `ByteReverse` / `getwork` GPU kernels byte-swapped the counter before hashing—flipping that exact same low-counter bias into low **`LSB < 16`** (`(nonce & 0xFF) < 16`)!

`extract_nonce_scan_profile` (`extractor.py`) classifies every wallet's mined blocks into **9 mutually exclusive hardware tiers** using binomial tests (`p < 0.01`) and intra-wallet pre-BIP34 `extraNonce` turnover speed (`implied_mhs = median(ΔextraNonce / Δt) × 2³² / 10⁶`):

| Hardware Tier | Detection Rule (extract_nonce_scan_profile) | Physical Meaning |
| :--- | :--- | :--- |
| `modern_asic_or_pool` | `min_height ≥ 227,836` OR `median_difficulty ≥ 100,000` OR any known pool tag | Modern Stratum pool / ASIC farm |
| `patoshi_custom_cpu` | `max_height ≤ 54,316` AND `pat_rate ≥ 0.80` AND `gap_hits == 0` | Satoshi's custom multi-threaded CPU rig |
| `early_gpu_bytereverse` | `n ≥ 4`, `lsb_lt16_rate ≥ 0.22`, `p < 0.01`, (`max_h > 54,316` or `gap_hits > 0`) | 2010 `ByteReverse`/`getwork` OpenCL/CUDA GPU |
| `reverse_scan_miner` | `n ≥ 4`, `msb_ge240_rate ≥ 0.25`, `p < 0.01` | Custom miner scanning *downward* from `0xFFFFFFFF` |
| `multithread_split_range` | `n ≥ 4`, `split_half_rate ≥ 0.45` (`MSB < 16` + `MSB ∈ [128..143]`), `p < 0.01`, `split_upper ≥ 2` | 2-thread miner starting at `0x00000000` and `0x80000000` |
| `stock_cpu_host_le` | `n ≥ 4`, `msb_lt16_rate ≥ 0.35`, `p < 0.01` (or `implied_mhs < 15` & `max_h < 75,000`) | Standard 2009–2010 x86 CPU client |
| `multi_gpu_farm` | `implied_mhs ≥ 350.0` with `0` extraNonce resets (`≥ 2` intervals) | Early multi-GPU farm (e.g., ArtForz-class) |
| `early_gpu_fast` | `implied_mhs ≥ 25.0` with `0` extraNonce resets | Single/dual 2010 GPU rig (25–350 MH/s) |
| `uniform_or_small_sample` | Fallback when `< 4` blocks or uniform high-difficulty full-range scan | Unbiased / insufficient sample |

**Pairwise Scoring (`analyze_hardware_generation`):**
- Even with `< 4` blocks, contrasting a pre-GPU CPU tier vs. `modern_asic_or_pool` scores **`16.0`** (`weight 1.0`), and a sharp `extraNonce` turnover gap (`≥ 30 MH/s` vs. `< 12 MH/s`) scores **`18.0`** (`weight 1.2`).
- With `≥ 4` blocks each: incompatible tiers (e.g., `stock_cpu_host_le` vs. `early_gpu_bytereverse`, or `stock_cpu_host_le` vs. `patoshi_custom_cpu`, or one `reverse_scan_miner` vs. forward miner) score **`18.0`** (`weight 1.35`, `high`).
- Matching rare scan modes (`reverse_scan_miner`, `multithread_split_range`, `multi_gpu_farm`) score **`82.0`** (`weight 1.15`). Matching `stock_cpu_host_le` / `early_gpu_bytereverse` / `early_gpu_fast` scores **`76.0`** (`weight 1.15`). Matching `patoshi_custom_cpu` scores **`78.0`** at a reduced **`weight 0.60`** specifically to prevent double-counting `nonce_patterns`.

### Track B — Plain-English Breakdown (Explained Like You're 18)

Imagine two people searching a 4-billion-page dictionary for a hidden word:
- **Person A (2009 Laptop CPU)** starts at Page 1 and reads slowly forward—so they almost always find the word near the front (`MSB < 16`, low top byte).
- **Person B (2010 Gaming GPU)** runs a graphics-card script that accidentally reads the page numbers backwards (byte-reversed)—so all their winning page numbers bunch up with tiny *last* digits (`LSB < 16`).
- **Person C (Weird Custom Coder)** starts at the *very back* of the dictionary (`0xFFFFFFFF`) and reads backwards (`reverse_scan_miner`), or splits the dictionary in half with two friends starting at Page 1 and Page 2,000,000,000 (`multithread_split_range`)!
- **Person D (2010 Multi-GPU Farm)** flips through the entire 4-billion-page dictionary 100 times per minute (`≥ 350 MH/s`), while a laptop takes 15 minutes just to flip through it once (`< 15 MH/s`)!

This check looks at *how* and *how fast* each wallet searched for its blocks. If Wallet A looks like a slow 2009 laptop and Wallet B looks like a byte-reversed 2010 gaming GPU or a modern ASIC warehouse, MinerDNA immediately separates them (`16.0–18.0`). If both show the exact same rare quirk (like counting *downwards* from the top), that's a strong hardware match (`82.0`)!

**When can this get tricked?** If a wallet only mined 1–3 blocks (like most 2009 solo wallets), you can't tell byte-order statistics from 1 number alone—so MinerDNA sensibly skips (`None`) unless there's an obvious era/speed cliff (`2009 CPU` vs. `2013 ASIC`).

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> CPUs, early GPUs, custom backward-scanners, and modern ASICs all flip through nonce numbers in different directions and at wildly different speeds—letting MinerDNA tell a 2009 laptop apart from a 2010 GPU rig automatically.

---

## Method #4: ExtraNonce Continuity & Stratum Slot Structure (`extranonce_continuity`)

**Category:** `miner_hardware` · **Max Weight:** `2.60` · **Citations:** Lerner 2013/2020 (Machine); BitMEX Research 2018

### Track A — Technical Deep Dive

A Bitcoin block header's 32-bit `nonce` holds only `2³² = 4,294,967,296` hashes. Whenever a miner exhausts all `2³²` nonces without finding a valid block (or every second when updating `nTime`), the client increments a second counter inside the coinbase transaction's `scriptSig`—called **`extraNonce`**—which changes the coinbase transaction ID and therefore changes the block's Merkle root, giving a fresh `2³²` nonce space!

Prior to BIP34 (`height < 227,836`, March 2013), early Bitcoin clients kept `extraNonce` as a **simple integer variable in RAM** that started at `1` when `bitcoind` launched and incremented monotonically (`1, 2, 3, ..., 52, 53, 54, ...`) continuously across blocks until the user closed or rebooted the computer! Because each `+1` increment corresponds to roughly `2³²` hashes (or one template refresh), plotting `extraNonce` against `timestamp` for a single uninterrupted machine produces a **razor-straight upward line** whose slope directly measures the computer's physical hash rate:

`Ĥ (MH/s) = (ΔextraNonce / Δt_seconds) × (2³² / 10⁶)`

**Pre-BIP34 Analysis (`max_height < 227,836`):**
1. **14-Day Gap Guard:** If the mined blocks of A and B are more than `14 days` apart, no continuous RAM session can be verified → **`18.0`** (`weight 1.3`, `medium`).
2. **Multi-Block Interleaved Regression (`len(combined) ≥ 3`):** Sorts all blocks from A and B by `(timestamp, height)`, measures **cross-wallet monotonicity** `mono_rate` (fraction of A→B or B→A transitions where `extraNonce` never drops), and fits OLS linear regression (`scipy.stats.linregress`) to compute `R²`, `slope`, and implied `Ĥ`:
   - **Continuous Same-Machine Slope** (`slope ≥ 0`, `mono_rate ≥ 0.80`, `R² ≥ 0.85`): **`score = min(96.0, 82.0 + 14.0 × R²)`**, **`weight = 2.6`**, **`confidence = "high"`**! (One of the strongest non-cryptographic proofs in Bitcoin forensics.)
   - **Disjoint / Resetting Trajectories** (`mono_rate < 0.50` OR `R² < 0.35` OR `slope < 0`): **`16.0`** (`weight 2.1`, `medium`) — proves two separate computers were running independent RAM counters simultaneously!
   - **Partially Aligned Trend:** **`56.0`** (`weight 1.0`, `low`).
3. **Two-Block Sequential Pair (`len(combined) == 2`, e.g., Satoshi Block #9 & Block #10):** Computes `Δt = t₂ − t₁`, `Δen = en₂ − en₁`, and `Ĥ = (max(0.5, Δen) / Δt) × 2³² / 10⁶`. If `0 ≤ Δen ≤ 50`, `Δt ≤ 86,400 s` (1 day), and `0.05 ≤ Ĥ ≤ 500.0 MH/s` → **`86.0`** (`weight 1.9`, `medium`). Otherwise → **`18.0`** (`weight 1.7`).
   - *Real Mainnet Example (Satoshi Blocks #9 and #10):* Block `#9` (`extraNonce = 52`) → Block `#10` (`extraNonce = 54`), `Δt = 673 s` (`11.2 min`). `Δen = 2`, implied speed = `(2 / 673) × 4294.97 = 12.76 MH/s` → **`86.0`**!

**Post-BIP34 Analysis (`height ≥ 227,836`):** After BIP34 forced block height into `scriptSig[0]` and Stratum pools replaced RAM counters with worker-partitioned binary slots (`extraNonce1 + extraNonce2`), slopes disappear—so MinerDNA compares the modal **Stratum binary slot byte-length**: different lengths (e.g., `6B` vs. `9B`) → **`22.0`** (`weight 1.1`); both generic `8B` → **`52.0`** (`weight 0.25`, non-unique); matching unusual byte length (e.g., both `6B` or `12B`) → **`68.0`** (`weight 0.70`).

### Track B — Plain-English Breakdown (Explained Like You're 18)

Imagine a bakery that hands out paper "Now Serving" ticket numbers (`#1, #2, #3...`) and only resets the dispenser back to `#1` when the shop closes at night.
- At `10:00 AM`, Wallet A mines a block and prints **Ticket `#52`**.
- Eleven minutes later at `10:11 AM`, Wallet B mines a block and prints **Ticket `#54`**.
- Meanwhile, some other guy (Hal Finney) is running a completely separate bakery across town: at `10:05 AM`, his machine prints **Ticket `#4`**!

Even though Wallet A and Wallet B used two totally different Bitcoin addresses and never sent money to each other, **Ticket `#52` → `#54` eleven minutes apart** tells you both tickets rolled off the *exact same machine* running continuously without rebooting! And because every ticket represents ~4.29 billion guesses, the ticket speed even tells you how fast their PC was (`~12.8 MH/s`). Meanwhile, Ticket `#4` in the middle immediately proves Hal Finney was on a *different* machine!

After 2013 (post-BIP34), modern mining pools stopped using simple counting tickets and switched to random binary worker IDs—so for modern blocks, MinerDNA checks how many bytes wide the pool's ID slot is (`6 bytes` vs. `9 bytes`).

**When can this get tricked?** If the same guy rebooted his PC between mining Wallet A and Wallet B (resetting the ticket roll back to `#1`), or mined them 3 weeks apart, a direct 2-block ticket check can't connect them—which is *exactly* why we invented **Method #5** next!

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Early Bitcoin software kept a live counter in RAM that climbed steadily like a car odometer until reboot—if two wallets' blocks sit on the exact same smooth climbing odometer line, they came from the exact same running computer.

---

## Method #5: Neighbor RANSAC Cloud, Track-Level Cohort Expansion & Unsynced RTC Crystal-Clock Drift (`neighbor_ransac_cloud`)

**Category:** `miner_hardware` · **Max Weight:** `2.40` · **Citations:** Lerner 2013/2020; OrganOfCorti & TechMiX 2014; BitMEX Research 2018

### Track A — Technical Deep Dive

This is MinerDNA's **single most powerful breakthrough for `N = 1`, zero-transaction early wallets**, executing a three-stage geometric and statistical pipeline (`context_cloud.py` + `analyzer.py`):

#### Stage 1: Neighbor Cloud Ingestion & Piecewise Linear RANSAC (`fit_ransac_extranonce_tracks`)
Instead of looking at only Wallet A's 1 block and Wallet B's 1 block in isolation, MinerDNA fetches `±N` surrounding pre-BIP34 blocks (default `±20` live, up to `±1,000` instantaneously offline via `era_index.sqlite`), creating a dense point cloud of `(timestamp, extraNonce)` pairs across the entire Bitcoin network during that window.

It then runs iterative **Piecewise Linear RANSAC** (up to `10` distinct tracks):
1. Tests anchor pairs `(bᵢ, bⱼ)` with `0 < Δt ≤ 14 days`, `Δen ≥ 0`, and physically plausible implied speed `Ĥ ∈ [0.05, 2000.0] MH/s`.
2. Projects line `pred(t) = enᵢ + (Δen / Δt)·(t − tᵢ)` with adaptive tolerance `tol = max(5.0, min(35.0, 0.04 · Δen))`.
3. Walks forward and backward from the anchor enforcing strict monotonic continuity (splitting immediately on a reboot reset `cur_en < prev_en − 5` or `> 3 d` gap).
4. Accepts the largest contiguous inlier set with **`inliers ≥ 4`** and OLS **`R² ≥ 0.85`**, removes its heights from the pool, and repeats to peel off every concurrent miner's track!

**Stage 1 Pairwise Outcomes:**
- **Same RANSAC Track:** Both A and B lie inside the exact same recovered track → **`92.0`** (if `inliers ≥ 6` and `R² ≥ 0.95`) or **`88.0`** otherwise, **`weight = 2.4`**, **`high`** confidence! *(Real Example: Satoshi Block `#9` and `#10` land together on the `#2..#13` Patoshi track with `11` inliers, `R² = 0.971` → `92.0`!)*
- **Concurrent Disjoint Tracks:** A lies on Track `T_A` and B lies on Track `T_B` whose block-height ranges overlap in time (`T_A` and `T_B` ran simultaneously) → **`14.0`** (`weight 2.0`, `high` — proves two separate machines ran in parallel, e.g., Dec 2009 `#30,178` vs. `#30,808`!).

#### Stage 2: Track-Level Cohort Expansion (`N = 1 → N = 20+`) Across Reboots (`compare_track_cohorts`)
What if the *same* miner rebooted their PC on Monday and mined Wallet B on Thursday? Now A sits on Track `T_A` (say 12 sibling blocks) and B sits on a non-overlapping Track `T_B` (say 14 sibling blocks). Instead of giving up on `N = 1 vs. N = 1`, MinerDNA **lifts each 1-block wallet to its entire sibling cohort (`|T_A|` vs. `|T_B|`)** and compares five multi-block physical axes:

1. **Hard Hardware Contradictions:** Patoshi cohort (`≥ 75%`) vs. non-Patoshi cohort (`≤ 35%`) → immediate **`12.0`** (`weight 2.1`, `high`). `host_le_cpu` vs. `bytereverse_gpu` → **`16.0`** (`weight 1.9`, `high`). Gap `> 365 days` → **`32.0`** (`weight 0.75`, `low`).
2. **Physical Hashrate Ratio (`hr_ratio = max(Ĥ_A, Ĥ_B) / min(Ĥ_A, Ĥ_B)`):** Starts at baseline `pts = 50.0`: `≤ 1.35×` adds **`+16.0`**; `≤ 1.85×` adds **`+6.0`**; `≥ 3.2×` subtracts **`−24.0`**; intermediate subtracts `−8.0`.
3. **Cohort Hardware Regime & 2-Sample KS Nonces:** Matching biased regime (`patoshi_lsb` `+14.0`; `host_le_cpu`/`bytereverse_gpu` `+10.0`); divergent KS (`min(p_lsb, p_msb) < 0.02`) subtracts **`−18.0`**; consistent KS (`≥ 0.20`) adds `+4.0`.
4. **Cohort Clock Skew (Mann–Whitney U):** Divergent (`p < 0.02` & `|Δmed| > 500 s`) subtracts **`−14.0`**; tightly aligned (`≤ 180 s`, `n ≥ 4`) adds **`+8.0`**.
5. **Cohort Circadian Phase (`n ≥ 6`, `R ≥ 0.35`):** Within `≤ 3.0 h` adds **`+6.0`**; opposite (`≥ 7.5 h`) subtracts **`−10.0`**.

#### Stage 3: Unsynced PC Quartz Crystal (RTC) Drift Extrapolation (`fit_clock_drift_ppm`)
Every PC motherboard contains a `32.768 kHz` quartz crystal Real-Time Clock (RTC) with slight physical manufacturing tolerances (`±10` to `±100+ ppm`, drifting `~1–10 s/day`). On an unsynced 2009–2011 machine, `extraNonce` resets on reboot—**but the motherboard's battery-backed CMOS quartz crystal keeps drifting along the exact same linear line across reboots!**

For every RANSAC track, `fit_clock_drift_ppm` computes two-sided external neighbor-bracket clock residuals `r(h) = t(h) − t̂_ext(h)` (strictly excluding the track's own blocks from the external baseline!). When `n_bracketed ≥ 6` spanning `≥ 2.0 days`, it fits a robust **Theil-Sen linear regression** (`α = 0.90` confidence interval):
- `drift_ppm = slope × 10⁶` (capped at `|ppm| ≤ 2000`).
- Marked `significant_clock_signal = True` **only** if `|drift_ppm| ≥ 20 ppm` with a strictly non-zero 90% CI and `MAD ≤ 240 s`, **or** persistent unsynced offset `|median(r)| ≥ 300 s` with `MAD ≤ max(240 s, 0.45·|median|)`. (Normal NTP-synced PCs stay completely silent!)
- Across two non-overlapping tracks within `≤ 90 days`, MinerDNA extrapolates the earlier track's RTC line forward to the later track's midpoint:

`pred_later = intercept_earlier + (drift_ppm_earlier × 10⁻⁶) × (t_mid_later − t0_earlier)`

- If `pred_later` and `obs_later` share the same outlier sign (`|obs_later| ≥ 280 s`) within `tol = max(180 s, 0.30 · max(|pred|, |obs|))` → adds **`+12.0`** to the cohort score!
- If the extrapolated clock contradicts the later track by `≥ 540 s` on an extreme outlier (`≥ 600 s`) → subtracts **`−16.0`**!

Final cohort score is clamped to `[12.0, 84.0]` (`weight = 1.85` / `medium` if `score ≥ 74.0`, `min_n ≥ 6`, `hr_ratio ≤ 1.45`; `weight = 1.65` if `score ≤ 28.0`; else `weight = 1.05`, `low`).

*Worked Numerical Example (Rebooted PC with Unsynced Crystal):* Track A (`10` sibling blocks, Days 1–5) has a fast motherboard clock starting at `+700 s` and drifting at `+120 ppm` (`+10.4 s/day`), running at `8.1 MH/s`. The user reboots on Day 6 (resetting `extraNonce` to `1`). Track B (`10` sibling blocks, midpoint Day 21, `18` days after `t0`) runs at `8.3 MH/s` (`hr_ratio = 1.02`) and has observed two-sided clock offset `+890 s`. Extrapolation predicts `+700 + (120 × 10⁻⁶) × (18 × 86,400) = +886.6 s`—matching `+890 s` within `3.4 s`! Cohort score jumps `50 + 16 (hashrate) + 10 (CPU regime) + 8 (skew) + 12 (RTC drift) → 84.0` (`medium`), linking two 1-block wallets across a reboot!

### Track B — Plain-English Breakdown (Explained Like You're 18)

Suppose you only have **one** single photo of Wallet A (`Block #9`) and **one** photo of Wallet B (`Block #10`). Looking at just two dots on a graph isn't always enough. So what does MinerDNA do? It zooms out and grabs the **40 neighboring blocks mined right around them** (`±20` blocks—or up to `±1,000` instantly from our offline `EraIndex` database!).

Suddenly, instead of 2 lonely dots, you see **crisp diagonal laser lines** cutting through the dot cloud—each laser line is one specific computer's `extraNonce` odometer climbing smoothly hour after hour!
1. **Same Laser Line (Stage 1):** If Wallet A and Wallet B both sit right on the *same* laser line of 11 blocks, boom—`92.0/100`! Same exact computer, same exact uninterrupted mining session! On the flip side, if Wallet A is on Laser Line #1 and Wallet B is on Laser Line #2 running at the *same* time, they're two different computers (`14.0/100`).
2. **What if the guy restarted his PC? (Stage 2 — Track-Level Cohort Expansion):** Restarting Windows resets the odometer to `1`, creating Laser Line #1 (Monday) and Laser Line #2 (Thursday). Instead of comparing 1 lonely block vs. 1 lonely block, MinerDNA says: *"Hey! Wallet A belongs to this whole gang of 12 blocks from Monday, and Wallet B belongs to this whole gang of 14 blocks from Thursday!"* Now we can compare the **whole Monday gang vs. the whole Thursday gang**—same `8.2 MH/s` GPU/CPU speed? Same nonce quirks? Same sleep hours?
3. **The Motherboard Quartz Watch Trick (Stage 3 — RTC Drift):** Even when you reboot a PC and wipe RAM, the tiny coin-battery quartz clock on the motherboard **never resets**—and cheap PC crystals slowly run fast or slow by a few seconds every day (`ppm`). If Monday's gang shows the PC clock was `+11 minutes` fast and gaining `+10 seconds/day`, MinerDNA mathematically predicts where that broken clock will be 18 days later (`+14 minutes 46 seconds` fast). If Thursday's gang lands right on `+14 minutes 50 seconds`, that's a killer physical match (`+12` points)! Meanwhile, if both PCs just used normal internet time (`NTP`), this check stays completely quiet so normal people never get falsely linked!

**When can this get tricked?** Only works on pre-BIP34 blocks (`2009–early 2013`, below `#227,836`). Also, if a miner shut down after every single block (`< 4` blocks per run), no laser line can form.

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Even if two wallets only mined 1 block each and never sent a transaction, grabbing surrounding blocks turns 2 lonely dots into full multi-block "laser tracks"—linking same-session blocks directly, and linking across PC reboots by matching rig speed, hardware habits, and the motherboard's drifting quartz clock.

---

# PART III — LAYER 2: MINING SOFTWARE, BYTE-LEVEL COINBASE & BLOCK TEMPLATE POLICY

Layer 2 inspects **software and template construction choices**—how the mining client builds the block header's version field, encodes bytes inside the coinbase transaction, formats reward outputs, and selects/sorts normal user transactions inside the block. Just like Layer 1, **every single Layer 2 check works with zero outgoing wallet transactions**.

---

## Method #6: Block Header Version Rolling & Disjoint BIP320 Mask Exclusion (`version_rolling`)

**Category:** `miner_software` · **Max Weight:** `1.80` · **Citations:** BIP9 / BIP320 AsicBoost Specifications

### Track A — Technical Deep Dive

The 32-bit block header `nVersion` field evolved across Bitcoin's history:
- **Legacy Pre-BIP9 (`version < 0x20000000`):** Sequential integers `1` (2009–2012), `2` (BIP34, 2012–2015), `3` (BIP66, 2015), `4` (BIP65, 2015–2016).
- **BIP9+ (`version ≥ 0x20000000`):** Top 3 bits fixed to `001` (`0x20000000`). Starting in 2018 (**BIP320**), overt **AsicBoost** mining firmware repurposes the 16 middle bits (`0x1FFFE000`, bits 13–28) as extra nonce space, rolling subsets of those bits while keeping consensus signaling bits intact.

`extract_version_rolling(version)` decomposes every block into `base`, `rolled_bits = version & ~0x20000000`, `bip320_bits = version & 0x1FFFE000`, and `non_bip320_bits = rolled_bits & ~0x1FFFE000`. `analyze_version_rolling` ORs each wallet's masks across all sampled blocks (`mask_a`, `mask_b`, `non_std_a`, `non_std_b`) and evaluates six crisp decision branches:

| Condition | Score | Weight | Confidence | Forensic Interpretation |
| :--- | :--- | :--- | :--- | :--- |
| Pre-BIP9 vs. BIP9+ (`bip9_a ≠ bip9_b`) | **12.0** | `1.50` | `high` | Completely incompatible historical software eras |
| Both legacy & identical versions (`{1}` vs `{1}`) | **56.0** | `0.35` | `low` | Compatible era default (tiny weight—everyone used `v1` in 2009!) |
| Both legacy & different versions (`{1}` vs `{2}`) | **20.0** | `1.20` | `medium` | Different client version eras |
| Identical non-BIP320 custom bits (`non_std_a == non_std_b ≠ 0`) | **85.0** | `1.80` | `medium` | Rare custom/buggy firmware rolling non-standard bits! |
| Mismatched non-BIP320 bits (`non_std_a ≠ non_std_b`) | **18.0** | `1.50` | `medium` | Distinct custom firmware builds |
| One rolls BIP320, other keeps version static (`0`) | **22.0** | `1.30` | `medium` | AsicBoost hardware vs. non-AsicBoost software/rig |
| Both BIP9+ with zero rolling (`mask == 0`) | **62.0** | `0.60` | `medium` | Both explicitly omit AsicBoost rolling (notable post-2019) |
| **Disjoint BIP320 Bitmasks (`len ≥ 4` each, `bip320_a & bip320_b == 0`)** | **26.0** | `1.10` | `medium` | **Affirmative exclusion:** two ASIC/pool configs rolling non-overlapping subsets of BIP320 bits! |
| Overlapping standard BIP320 rolling | **55.0** | `0.30` | `low` | Common modern ASIC behavior (intentionally low weight) |

*Worked Example (Disjoint BIP320 Exclusion):* Pool/Rig A (6 blocks) rolls only bits 13–18 (`bip320_a = 0x0007E000`), while Pool/Rig B (6 blocks) rolls only bits 21–26 (`bip320_b = 0x07E00000`). Bitwise AND `0x0007E000 & 0x07E00000 == 0x0` → scores **`26.0`** (`weight 1.1`), proving distinct Stratum version-mask configurations even if both are modern SegWit miners!

### Track B — Plain-English Breakdown (Explained Like You're 18)

Every Bitcoin block carries a 32-bit "version badge" at the top. Back in 2009 it just said `Version 1`. Today, modern ASIC mining chips use a speed trick called **AsicBoost (BIP320)**: they borrow 16 spare switches in the middle of the version badge (`bits 13–28`) and flip them rapidly like bonus lottery numbers to mine faster!

Here's what MinerDNA catches:
- If Wallet A uses `Version 1` and Wallet B uses modern AsicBoost, obviously totally different eras (`12.0`).
- If both flip **weird illegal switches** *outside* the standard 16 AsicBoost switches (`non_bip320_bits`) in the exact same way, that's a super rare custom firmware fingerprint (`85.0`)!
- If Rig A *only* ever flips switches 13–18 across 5 blocks, and Rig B *only* ever flips switches 21–26 across 5 blocks (zero overlap!), they are configured with **different ASIC firmware/pool masks** (`26.0` — rules them out!).
- If both are just boring 2009 `Version 1` blocks or standard full-range AsicBoost, MinerDNA gives a super tiny weight (`0.30–0.35`) so common defaults never inflate a score.

**When can this get tricked?** In 2009–2011, 99.9% of miners used `Version 1`, so matching `Version 1` doesn't link anyone—it only separates a `Version 1` miner from a `Version 2+` miner.

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Miners flip specific binary switches inside the block's version number to boost speed—so matching rare weird switches links custom firmware (<strong>85.0</strong>), while flipping completely non-overlapping switch groups proves different setups (<strong>26.0</strong>).

---

## Method #7: Coinbase Structure, Pool Tags, AuxPoW Geometry, Non-Minimal Push & Witness Bytes (`coinbase_structure`)

**Category:** `miner_software` · **Max Weight:** `2.10` · **Citations:** Romiti et al. 2019 (WEIS 2019)

### Track A — Technical Deep Dive

Every block's first transaction—the **coinbase transaction**—has a free-form `scriptSig` (up to 100 bytes) and (post-SegWit) a 32-byte witness reserved field. Because mining software constructs this transaction locally without consensus restrictions on its ASCII or binary layout (beyond BIP34 height after `#227,836`), it serves as a rich software fingerprint. `parse_scriptsig` (`extractor.py`) and `analyze_coinbase_structure` (`analyzer.py`) inspect **six distinct byte-level layers** in priority order:

1. **BIP141 Non-Zero Coinbase Witness Reserved Value (`witness_reserved_nonzero`):** Standard Bitcoin Core and virtually all pools set the SegWit coinbase witness reserved value to 32 zero bytes (`0000...0000`). If both targets embed the **exact same custom non-zero 32-byte hex** → **`84.0`** (`weight 1.9`, `high`). Distinct non-zero values → **`16.0`** (`weight 1.7`, `high`). One non-zero vs. one all-zeros → **`20.0`** (`weight 1.4`, `medium`).
2. **33 Historical & Modern Mining Pool Signatures (`_POOL_PATTERNS`):** Matches coinbase ASCII runs against `33` curated regex patterns spanning 2011–2026 (`Braiins Pool / Slush`, `BTC Guild`, `50BTC`, `EclipseMC`, `Eligius`, `BitMinter`, `Deepbit`, `GHash.IO`, `DiscusFish/F2Pool`, `Foundry USA`, `AntPool`, `ViaBTC`, `MARA Pool`, `SpiderPool`, `Luxor`, `OCEAN`, `SBI Crypto`, etc.):
   - **Conflicting Pools** (e.g., `Braiins Pool` vs. `BTC Guild`): **`8.0`** (`weight 2.1`, `high`) — hard separation!
   - **Tagged Pool vs. Untagged Solo:** **`14.0`** (`weight 1.7`, `high`).
   - **Same Public Pool (Deliberate Anti-Conflation Guard):** Computes Jaccard similarity across full ASCII sub-tags (`tag_jaccard`). If `tag_jaccard ≥ 0.75` and `aux_a == aux_b` → capped at **`66.0`** (`weight 1.2`) with an automatic public-pool caveat! If distinct sub-tags/workers inside the same pool → **`52.0`** (`weight 1.0`), preventing two different customers on Slush Pool from falsely merging!
3. **Custom Non-Pool Solo ASCII Tags:** If neither hits a known public pool but both embed custom ASCII strings (e.g., `/MyCustomRig2011/`): `tag_jaccard ≥ 0.60` → **`88.0`** (`weight 2.0`, `high`!). Distinct custom tags → **`15.0`** (`weight 1.8`, `high`). Tagged vs. untagged → **`20.0`** (`weight 1.5`).
4. **AuxPoW Merged-Mining Tree Geometry (`0xfabe6d6d`):** When early/modern miners merge-mine Namecoin, Elastos, or RSK via AuxPoW, `scriptSig` contains the 4-byte magic `0xfabe6d6d`, followed by a 32-byte AuxPoW Merkle root, a 4-byte little-endian **`auxpow_merkle_size`** (number of sidechain slots, e.g., `1`, `4`, `8`, `16`), and a 4-byte **`auxpow_merkle_nonce`** (custom seed chosen by the miner/pool).
   - Mismatched `(merkle_size, merkle_nonce)` geometry → **`16.0`** (`weight 1.6`, `high`).
   - Matching custom non-default geometry (`merkle_size > 1` or `merkle_nonce ≠ 0`) → **`82.0`** (`weight 1.7`, `medium` — breaks through the single-block ceiling!).
5. **Non-Minimal `OP_PUSHDATA` Encoder Quirks (`non_minimal_push`):** Standard Bitcoin script pushes 1–75 bytes using direct opcodes `0x01..0x4b`. Custom coinbase builders occasionally emit **non-minimal** `OP_PUSHDATA1` (`0x4c`) or `OP_PUSHDATA2` (`0x4d`) prefixes for short payloads. When two untagged targets share template `(tx_version, tx_locktime, sequence)` and token count, a mismatch in `non_minimal_push` drops the score to **`34.0`** (`weight 0.9`, `medium`).
6. **Clean Untagged Legacy Compatibility:** Identical `(version, locktime, sequence)`, push-token count, AuxPoW flag, and canonical encoding → **`64.0`** (`weight 0.75`, `medium` — intentionally below the `80.0` single-block breakthrough threshold!). Different template/token structure → **`24.0`** (`weight 1.2`).

### Track B — Plain-English Breakdown (Explained Like You're 18)

When a miner wins a Bitcoin block, Bitcoin gives them a tiny 100-byte "signature line" inside the reward transaction where they can scribble almost anything they want. Think of it like the graffiti tag and secret stamp a sneaker maker hides inside the tongue of a shoe:
- **Public Pool Tags:** Big mining pools stamp their brand name right in the coinbase (`/Foundry USA/`, `/slush/`, `/BTC Guild/`). If Wallet A says `Slush Pool` and Wallet B says `BitMinter`, easy—different pools (`8.0`)! What if *both* say `Slush Pool`? Careful! Thousands of strangers mine on Slush Pool, so MinerDNA caps that at `52.0–66.0` and prints a warning instead of claiming they're the same person!
- **Custom Solo Tags:** If two solo wallets both wrote a weird private nickname like `DavePC-2011` inside the coinbase, that's huge (`88.0`)!
- **Secret Byte-Level Quirks (For Silent 1-Block Wallets!):** Even when a miner leaves NO English text at all, MinerDNA zooms in with a microscope on raw hex bytes:
  1. **Witness Reserved Value:** Almost every Bitcoin node fills a hidden 32-byte SegWit slot with all zeros (`0000...`). If two wallets put the exact same custom secret bytes there → `84.0`!
  2. **AuxPoW Tree Geometry:** If a miner simultaneously merge-mines sidechains like Namecoin, they stamp a `4-byte tree size` and `4-byte magic seed` right after `fabe6d6d`. Matching an unusual combo like `(size=8, nonce=0x1337beef)` links custom setups (`82.0`), while different combos rule them out (`16.0`)!
  3. **Sloppy Byte Packing (`OP_PUSHDATA`):** Some custom scripts wrap short text in an extra unnecessary length wrapper (`0x4c`), whereas stock Bitcoin Core doesn't—immediately flagging different code (`34.0`)!

**When can this get tricked?** Two completely unrelated 2009 solo miners running stock `bitcoind` both leave zero tags, zero AuxPoW, and identical version `1` templates (`64.0`)—which is why the Single-Block Ceiling (`≤ 62.0`) refuses to cluster them on generic template similarity alone!

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Every block's coinbase transaction is like a miner's custom receipt—checking pool logos, secret nicknames, hidden AuxPoW sidechain seeds, SegWit reserved bytes, and even sloppy hex-packing bugs tells you what exact software built the block.

---

## Method #8: Coinbase Outputs, Unspent P2PK Micro-Forensics & Merged-Mining OP_RETURN (`coinbase_outputs`)

**Category:** `miner_software` · **Max Weight:** `3.00` · **Citations:** Romiti et al. 2019 (WEIS 2019)

### Track A — Technical Deep Dive

While Method #7 inspects the coinbase *input* (`scriptSig`), Method #8 (`analyze_coinbase_outputs`) inspects the coinbase *outputs* (`vout[]`), including **zero-spend raw public-key extraction** (`_extract_unspent_p2pk_pubkey` and `_build_output_order_signature` in `extractor.py`):

1. **Zero-Spend Unspent P2PK Exact Public-Key Reuse (`score = 98.0`, `weight = 3.0`, `high`):** Legacy 2009–2012 `P2PK` coinbases embed the miner's full raw ECDSA public key directly inside `vout[0].scriptPubKey`—either `41 04 <64B XY> ac` (65-byte uncompressed, 134 hex chars) or `21 [02|03] <32B X> ac` (33-byte compressed, 70 hex chars)—**readable even if the coinbase has NEVER been spent!** If two distinct targets (`wa.target_id ≠ wb.target_id`, e.g., `block:100` vs. `block:145` or two block tokens) pay to the exact same raw public key, that constitutes direct zero-spend cryptographic proof (**`98.0`**, `weight 3.0`, `high`)!
2. **Zero-Spend P2PK Key-Format Divergence (`65B` vs. `33B`):** Bitcoin Core v0.6.0 (March 2012) switched default key generation from 65-byte uncompressed keys (`0x04...`) to 33-byte compressed keys (`0x02.../0x03...`). If Wallet A's unspent `P2PK` coinbase exposes `p2pk_uncompressed_65b` while Wallet B's exposes `p2pk_compressed_33b` → **`22.0`** (`weight 1.4`, `high`), separating pre-v0.6.0 from post-v0.6.0 clients without needing a single spend!
3. **Merged-Mining & Sidechain `OP_RETURN` Protocols (`decode_op_returns`):** Strips `0x6a` + push length and classifies sidechain commitments excluding universal SegWit `witness_commitment` (`aa21a9ed`): **`RSKBLOCK`** (Rootstock), **`syscoin`**, **`EXSAT`**, **`COREDAO`**, **`omni`**, or custom `op_return:<8-hex-prefix>`.
   - Identical non-SegWit protocol set (`Jaccard == 1.0`) → **`82.0`** (`weight 1.4`, `medium`).
   - Partial overlap (`0 < Jaccard < 1`) → **`48.0`** (`weight 1.0`).
   - Completely disjoint merged-mining commitments → **`12.0`** (`weight 1.4`, `high`).
4. **Coinbase Output Slot Ordering (`output_order_signature`):** Records the exact ordered sequence of `vout` slots (e.g., `v0_p2wpkh>op_return:witness_commitment` vs. `op_return:witness_commitment>v0_p2wpkh` vs. multi-payout splits). Divergent multi-slot orderings across targets score **`24.0`** (`weight 1.1`, `medium`).
5. **Payout Script-Type Comparison:** Standard SegWit-only `witness_commitment` on both → **`52.0`** (`weight 0.20`, low). Disjoint payout types (`p2pk` vs. `v0_p2wpkh` or `v1_p2tr`) → **`20.0`** (`weight 1.0`). Compatible single payout type (`p2pk` vs. `p2pk`) → **`60.0`** (`weight 0.45`, low).

### Track B — Plain-English Breakdown (Explained Like You're 18)

When a miner wins a block, the outputs (`vout`) are the "check stubs" saying who gets paid and what bonus sidechains got stamped alongside Bitcoin:
- **Zero-Spend Public Key Match (`98.0`):** In 2009–2011, Bitcoin didn't hide your public key behind a hash—it printed the entire raw 65-byte public key right on the coinbase reward! Even if neither coinbase has *ever* been spent, if two block targets carry the exact same raw public key, that's a cryptographic bullseye (`98.0`)!
- **Old-Style Long Key vs. New-Style Short Key (`22.0`):** Before March 2012 (Bitcoin v0.6.0), keys were 65 bytes long (`04...`). After v0.6.0, keys shrunk to 33 bytes (`02...`/`03...`). If one unspent coinbase uses a 65-byte key and the other uses a 33-byte key, different wallet software (`22.0`)—again without needing a single spend!
- **Bonus Sidechain Stickers (`OP_RETURN`):** Modern miners often earn extra money merge-mining sidechains like Rootstock (`RSKBLOCK`), CoreDAO (`COREDAO`), or Syscoin (`syscoin`), which leave special `OP_RETURN` tags in the outputs. Identical sidechain combos give `82.0`; conflicting combos give `12.0`!
- **Slot Order (`24.0`):** Some mining software puts `[Payout first, SegWit commitment second]`, while custom software puts `[SegWit commitment first, Payout second]`. Different slot orderings immediately flag different block builders (`24.0`).

**When can this get tricked?** In 2009, practically every miner generated a single `65-byte P2PK` output with no `OP_RETURN`, so matching `p2pk` alone gives only a mild `60.0` at low weight (`0.45`).

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Coinbase outputs reveal raw unspent public keys, 65-byte vs. 33-byte key eras, sidechain merge-mining tags, and the exact order slots were arranged—giving strong software and even cryptographic signals without a single outgoing spend.

---

## Method #11: Intra-Block Transaction Selection, Ordering & Fee-Forfeiture Policy (`block_policy`)

**Category:** `miner_software` · **Max Weight:** `1.50` · **Citations:** Romiti et al. 2019 (WEIS 2019)

### Track A — Technical Deep Dive

Even when a miner's own wallet has **zero outgoing transactions**, every non-empty block they mine contains dozens to thousands of *other people's* transactions that the miner's node chose from its local mempool, ordered according to its exact template-building algorithm, truncated at its configured soft block-size cap, and summed into its coinbase fee claim!

`extract_block_template_fingerprint` (`extractor.py`) samples up to `25` non-coinbase transactions per block (`fetch_block_txs_sample`) and extracts **four structural template features** evaluated by `analyze_block_policy`:

1. **Coinbase Fee-Claim & Subsidy Discipline (`fee_claim_status`):** Computes protocol subsidy `5_000_000_000 >> (height // 210_000)` satoshis and compares it against `coinbase_payout_sats` and the sum of sampled transaction fees:
   - `underpaid_below_subsidy` (`coinbase_payout < subsidy`) or `forfeited_tx_fees` (`coinbase_payout < subsidy + sampled_fee_sum`): Custom solo miner bug (leaving money on the table!). If **both** exhibit fee/subsidy forfeiture → **`82.0`** (`weight 1.5`, `medium` — breaks the Single-Block Ceiling!). If **only one** forfeits → **`22.0`** (`weight 1.3`, `medium`).
2. **Transaction Fee-Rate Ordering Policy (`ordering_mode` via Spearman Rank Correlation ρ):** Computes `feerateᵢ = feeᵢ / vsizeᵢ` (`sat/vB`) for each non-coinbase transaction in block position order `i = 0..m−1` (`m ≥ 4`) and calculates exact tie-adjusted Spearman correlation `ρ(position, feerate)`:
   - **`feerate_desc`** (`ρ ≤ −0.72`): Modern greedy ancestor-feerate sorting (highest `sat/vB` first).
   - **`priority_mixed`** (zero/low-fee transactions `≤ 0.05 sat/vB` placed at the front, followed by a fee-sorted tail): Classic **Bitcoin Core 0.3.20–0.12 priority-area (`coin-days destroyed`)** template policy!
   - **`non_feerate_or_permuted`** (`ρ > −0.35`): FIFO arrival order, custom/private transaction accelerator, or permuted pool template.
   - **`feerate_noisy`** (`−0.72 < ρ ≤ −0.35`) or **`uniform_feerate`**.
   - *Scoring adjustment (from baseline `52.0`):* Matching a rare ordering mode (`priority_mixed` or `non_feerate_or_permuted`) adds **`+24.0`** (`52 + 24 = 76.0` — crosses the `74.0` single-block breakthrough threshold!); matching standard `feerate_desc` adds `+10.0`; completely divergent ordering modes subtract **`−24.0`**!
3. **Historical Client Soft-Cap Policy Tiers (`classify_block_soft_cap`):** Classifies block sizes into exact historical Bitcoin client default limits: `empty_1tx`, `tiny_<10kb`, **`cap_50kb`** (`45–55 kB`, Bitcoin 0.3–0.7 default!), **`cap_250kb`** (`235–260 kB`, Bitcoin 0.8.1 default!), **`cap_500kb`** (`480–515 kB`), **`cap_750kb`** (`720–760 kB`, Bitcoin Core 0.8.2–0.11 default!), `cap_1mb`, `segwit_full` (`≥ 3.85 MWU`). Matching a specific historical soft cap (`50kB/250kB/500kB/750kB`) adds **`+12.0`**; conflicting specific soft caps subtract **`−16.0`**.
4. **Zero-Fee Inclusion & Block Fullness:** Both including zero-fee transactions adds `+6.0`; mismatch subtracts `−8.0`. Matching empty-block rate and weight utilization (`≤ 15%` delta) adds `+4.0`; mismatch subtracts `−8.0`. Final composite template score is clamped to `[16.0, 84.0]` (`weight 1.35`, `medium` if `≥ 74.0` or `≤ 28.0`; else `weight 0.85`, `low`). Note: if `gap > 1 year`, scores `35.0` at tiny weight `0.20` because network mempool congestion changes across eras.

### Track B — Plain-English Breakdown (Explained Like You're 18)

Imagine two nightclub bouncers letting people inside a club (a Bitcoin block). Even if neither bouncer ever buys a drink themselves (`0` outgoing transactions!), you can still tell whether they're following the same boss's rulebook just by watching *how they line people up at the door*:
- **Fee-Forfeiture Quirk (`82.0`):** Suppose a bouncer collects $20 cover charges from 10 guests at the door (`+0.02 BTC` in fees) and then forgets to put the cash in the register (only claiming the base `50 BTC` reward, literally burning the tips!). Almost nobody writes software buggy enough to burn free money—so if two solo blocks both burn fees, that's a loud software match (`82.0`)!
- **Sorting Order (`+24` / `−24`):** Modern bouncers strictly put the biggest tippers at the front of the line (`feerate_desc`). Older 2011–2015 Bitcoin Core bouncers had a special "VIP loyalty lane" at the very front for old coins paying **zero** tips (`priority_mixed`), while custom solo miners sometimes just let people in randomly (`non_feerate_or_permuted`). Measuring the rank correlation (`Spearman ρ`) catches which bouncer rulebook built the block!
- **Door Capacity (`Soft Caps`):** Even though Bitcoin allowed `1 MB` blocks, different old Bitcoin versions voluntarily stopped letting people in at **`50 KB`**, **`250 KB`**, **`500 KB`**, or **`750 KB`**. Matching the exact same voluntary cap in the same era gives `+12` points; clashing caps subtract `−16` points!

**When can this get tricked?** In 2009 (when almost nobody was sending Bitcoin transactions yet), 95%+ of blocks were **empty** (`tx_count == 1`, coinbase only). You can't measure how a bouncer sorts guests when zero guests showed up—so for empty 2009 blocks, `block_policy` stays gentle (`62.0`, `weight 0.50`, `low`).

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Even if a miner never spends their own coins, the way their computer picks, caps, sorts, and collects fees from <em>other people's</em> transactions inside their mined block acts like a fingerprint of their exact node software.

---

# PART IV — LAYER 3: PC CLOCKS, INTER-BLOCK TIMING & CIRCADIAN BIOMETRICS

Layer 3 measures **time** at three completely different scales: (1) local motherboard clock offsets and era gaps (`clock_skew_and_era`), (2) second-by-second spacing and backward inversions between consecutive blocks (`block_time_differences`), and (3) 24-hour human sleep-wake cycles across weeks and months (`circadian_sleep`).

---

## Method #9: Two-Sided PC Clock Residuals, ±360 s NTP Dead-Zone & Mining Era Guard (`clock_skew_and_era`)

**Category:** `miner_hardware` · **Max Weight:** `1.70` · **Citations:** Lerner 2020 (Timestamps); arXiv:2501.11091 (2025)

### Track A — Technical Deep Dive

Every Bitcoin block header carries a Unix `timestamp` (`nTime`) stamped by the miner's own local system clock. Consensus only requires `timestamp > MedianTimePast(last 11 blocks)` and `timestamp < network_time + 2 hours`—leaving a huge **~2.5-hour legal window** where an unsynchronized PC clock leaves a measurable physical offset!

**Why Naive One-Sided `timestamp − mediantime` Fails:** Because `mediantime` is the median of the *prior* 11 blocks (`h−11..h−1`), `timestamp − mediantime` has a built-in **one-sided lag of ~55 minutes (~3,300 s)** plus huge Poisson arrival variance (`±1,200 s`). Worse, if two unrelated miners both run normal NTP internet clock sync (`true offset ≈ 0 s`), comparing raw offsets makes two strangers look "identical"!

`analyze_clock_skew_and_era` + `compute_two_sided_clock_residual` (`extractor.py`) solve both problems through a strict four-stage hierarchy:

1. **Hard Multi-Year Era Separation:** Computes `gap_years = _era_gap_seconds(blocks_a, blocks_b) / 365 d`:
   - `gap_years > 5.0` → **`8.0`** (`weight 1.7`, `high`) — same physical mining hardware operating >5 years apart is physically implausible (and also triggers Guardrail **G2** in `scorer.py`!).
   - `1.0 < gap_years ≤ 5.0` → **`25.0`** (`weight 1.1`, `medium`).
2. **Two-Sided Neighbor-Bracket Estimator (`compute_two_sided_clock_residual`):** Strictly excluding the wallet's own blocks from the surrounding baseline, estimates true network wall-clock time `t̂(h)` at height `h`:
   - **Wide Bracket (`wide_k`, preferred):** If `≥ 2` external blocks exist in `h−5..h−1` AND `≥ 2` in `h+1..h+5`, fits a robust **Theil-Sen linear line** over `(nh − h, t[nh])` and evaluates its intercept `t̂(h)` at `x = 0`.
   - **Immediate Bracket (`immediate_pair`):** Otherwise, if `prev_block_timestamp` (`h−1`) and `next_block_timestamp` (`h+1`) exist, sets `t̂(h) = 0.5 · (t[h−1] + t[h+1])`.
   - **Signed Local PC Clock Residual:** `r(h) = t(h) − t̂(h)`. This symmetrically cancels the ~55-minute MTP lag to zero!
3. **Outlier-Only Classification & `±360 s` NTP Dead-Zone:**
   - **Confirmed Fast-Clock Spike (`fast_outlier_spike`):** `r(h) ≥ +600 s` (+10 min) **AND** the immediately following block reverses backward (`next_rev = t[h] − t[h+1] > 0`)!
   - **Confirmed Slow-Clock Dip (`slow_outlier_dip`):** `r(h) ≤ −600 s` (−10 min) **AND** this block reverses backward behind its parent (`prev_rev = t[h−1] − t[h] > 0`)!
   - **NTP Dead-Zone (`normal_synced`):** `|r(h)| < 360 s` (±6 min) — treated strictly as ordinary synced clocks; **never** triggers outlier linkage!
   - **Pairwise Two-Sided Outlier Scoring:** Target qualifies as an outlier if `|median(r)| ≥ 600 s` and (`confirmed_spikes ≥ 1` or `n ≥ 3`):
     - **Matching-Sign Outliers within `tol = max(180 s, 0.25·max(|r_A|, |r_B|))`:** **`78.0`** (`weight 1.45`, `medium`) if both carry confirmed directional reversals (`breaks through Single-Block Ceiling ≥ 76.0`!), or **`72.0`** (`weight 1.15`) if multi-block residual-only.
     - **Outlier vs. Divergent / Synced Clock (`|r_A − r_B| ≥ 540 s` within `≤ 90 days`):** **`16.0`** (`weight 1.6`, `high`) — affirmative exclusion!
4. **Fallback MTP Skew Comparison (When Both Are Synced or Unbracketed):**
   - If `n ≥ 4` each: runs two-sided Mann–Whitney U on `timestamp − mediantime`; if `p < 0.03` and `|Δmed| > 600 s` → **`24.0`** (`weight 1.0`); if `|Δmed| ≤ 240 s` → **`64.0`** (`weight 0.55`).
   - Small samples (`n < 4`): `|Δmed| ≤ 300 s` → **`60.0`** (`weight 0.35`, `low`); `≤ 1,500 s` → **`54.0`** (`weight 0.20`, `low`); `> 1,500 s` → **`32.0`** (`weight 0.50`, `low`).

*Worked Numerical Example:* Block `#15,000` (Wallet A) is surrounded by `#14,999` (`t = 100,000`) and `#15,001` (`t = 101,200`), so true network midpoint is `t̂ = 100,600`. Yet Wallet A stamped `t = 102,400`! That yields `r_A = +1,800 s` (+30 min fast!) **AND** `t[15000] > t[15001]` (`next_rev = +1,200 s` backward spike → `fast_outlier_spike = True`!). Three days later, Wallet B's Block `#15,430` also has `r_B = +1,720 s` with a backward next-block reversal! Tolerance `max(180, 0.25 × 1800) = 450 s`; error `|1800 − 1720| = 80 s ≤ 450 s` → **`78.0`** (`weight 1.45`)! Meanwhile, Wallet C's synced PC (`r_C = +40 s`) vs. Wallet A (`+1,800 s`, difference `1,760 s ≥ 540 s`) scores **`16.0`** (`high` exclusion)!

### Track B — Plain-English Breakdown (Explained Like You're 18)

Think of a school hallway where every time a student turns in a homework sheet, they write the time from their own wristwatch at the top of the page.
- **Problem #1 (Why normal watches don't prove anything):** 95% of students have an iPhone synced to internet time (`NTP`), so everyone writes the exact same correct time. Just because Student A and Student B both wrote `2:15 PM` doesn't mean they're the same person! That's why MinerDNA builds a **`±6 minute` (`±360 s`) NTP Dead-Zone**—normal accurate clocks never give a high match score.
- **Problem #2 (How broken watches DO expose people!):** Suppose Student A's cheap broken watch is **30 minutes fast** (`+1,800 s`). Look what happens on the teacher's pile of papers:
  - Previous student (`#14,999`): `2:00 PM`
  - **Student A (`#15,000`):** `2:40 PM` *(Whoa! Suddenly jumps way ahead!)*
  - Next student (`#15,001`): `2:20 PM` *(Wait—time jumped BACKWARDS by 20 minutes after Student A!)*
- By looking at **both sides** (the blocks right *before* AND right *after*—a **two-sided neighbor bracket**), Student A's `+30 minute` fast-clock spike sticks out like a neon sign! If three days later Student B *also* leaves a `+29 minute` fast-clock spike where the next block jumps backward, that's a strong sign both came from the same misconfigured PC (`78.0`)! And if Student C had a normal watch (`+0 min`) on the exact same day, MinerDNA instantly rules them out (`16.0`)!
- Also, if Wallet A mined in 2009 and Wallet B mined in 2016 (`> 5 years` apart), no physical computer mines Bitcoin continuously for 7 years across CPU→GPU→FPGA→ASIC eras (`8.0`).

**When can this get tricked?** Modern ASIC pools intentionally "roll" timestamps by a few seconds (`nTime` rolling) for extra hash work, and a human could manually fix their PC clock between blocks—which is why this requires an extreme `≥ 10-minute` (`±600 s`) outlier and directional reversal before awarding `78.0`.

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Normal internet-synced clocks stay completely ignored (±360 s dead-zone), but if a miner's broken PC clock runs 10+ minutes fast or slow—making neighboring blocks visibly jump backward—a two-sided bracket catches that broken watch cleanly.

---

## Method #10: Inter-Block Time Differences, Inversions & Zero-Latency Bursts (`block_time_differences`)

**Category:** `miner_hardware` · **Max Weight:** `1.60` · **Citations:** Lerner 2020 (Timestamps); Neudecker & Hartenstein 2019 (FC 2019); Li et al. 2020; arXiv:2501.11091 (2025)

### Track A — Technical Deep Dive

While Method #9 compares each block against external *network* time, Method #10 (`analyze_block_time_differences`) compares **direct timestamp intervals between Wallet A's blocks and Wallet B's blocks** (`skipped` if `gap_years > 5.0`). It evaluates four physics-grounded timing tests in strict priority order:

1. **Cross-Wallet Height-Ordered Timestamp Inversions (Lerner 2020; arXiv:2501.11091):** Pools A and B sorted by block height and checks every nearby cross-wallet pair (`h₂ − h₁ ≤ 10`, `owner₁ ≠ owner₂`) for a backward clock jump (`t₂ < t₁`). Because a single physical PC's monotonic clock cannot step backward on its own consecutive blocks, **any** cross-wallet inversion is strong exclusion evidence:
   - `cross_inversions > 0`: **`score = max(8.0, 20.0 − 4.0 × (cross_inversions − 1))`**, **`weight = 1.6`**, **`medium`** (e.g., 1 inversion = `20.0`; 2 = `16.0`; 4+ = `8.0`).
2. **Ultra-Short Strictly Consecutive Block Bursts (`0 ≤ Δt ≤ 60 s`, Neudecker & Hartenstein 2019; Li et al. 2020):** When Miner X finds block `h`, other miners across the globe must wait for peer-to-peer block propagation and validation before starting work on `h+1`—whereas Miner X starts hashing `h+1` at `0 ms` delay! Thus strictly consecutive blocks (`|h_A − h_B| == 1`) arriving `0..60 s` apart occur disproportionately from the **same miner** (explicitly guarded against double-counting Patoshi pairs where both have Patoshi LSBs at `≤ #54,316`):
   - Any non-Patoshi `0..60 s` consecutive burst → **`80.0`** (`weight 1.3`, `medium`).
3. **Patoshi `≥ 300 s` Minimum Inter-Block Floor Consistency (Heights `#500..#54,316`):** Computes each wallet's compliance rate `frac_300` with `t[h] − t[h−1] ≥ 300 s`:
   - Both `≥ 85%` compliant (with `0` cross-wallet inversions) → **`74.0`** (`weight 1.1`, `medium`).
   - Sharp mismatch (one `≥ 85%`, other `≤ 40%`) → **`24.0`** (`weight 1.1`, `medium`). *(Real Example: Feb 2009 Block `#3,654` vs. Dec 2009 Block `#30,178` (`121 s`) scored `24.0` here!)*
4. **Mined-Block UTC Schedule Cosine Similarity (`len ≥ 4` each):** Builds 24-bin UTC hour histograms for mined blocks and computes `cos(h_A, h_B)`: **`score = 30.0 + 45.0 × max(0, cos)`**, `weight = 0.50`, `low`. If `< 4` blocks with `0` inversions → neutral **`55.0`** (`weight 0.20`, `low`).

### Track B — Plain-English Breakdown (Explained Like You're 18)

Imagine watching the timestamps on two wallets' mined blocks side-by-side:
1. **Backward Time Jumps = Two Different PCs (`8.0–20.0`):** Suppose Wallet A mines Block `#100` at `3:10:00 PM` and Wallet B mines Block `#101` at `3:08:30 PM` (90 seconds *earlier*!). One single computer's clock doesn't run backward like a broken time machine—so a backward jump across nearby blocks immediately tells you two separate computers with different clocks mined them!
2. **Instant Back-to-Back Double Kills (`80.0`):** When you find Block `#500`, it takes a few seconds for the news to travel across the internet to everyone else—but *your own rig* already knows you won and starts mining Block `#501` instantly! So when Wallet A mines `#500` and Wallet B mines `#501` only `12 seconds` later (`0–60 s` burst), that zero-lag head start is a classic sign the same miner found both back-to-back!
3. **The 5-Minute Cooldown Rule (`74.0` vs. `24.0`):** Between block `#500` and `#54,316`, Patoshi's miner obeyed a strict `≥ 300 second` (5-minute) spacing floor, whereas normal 2009 hobbyists constantly mined blocks 40 or 120 seconds after the previous block. Matching or clashing on that 5-minute floor helps separate Patoshi from everyone else!

**When can this get tricked?** Pure Poisson luck can occasionally produce two unrelated miners finding consecutive blocks `35 seconds` apart—so bursts score `80.0` with moderate weight (`1.3`), relying on hardware/coinbase/graph evidence to confirm.

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Backward timestamps between nearby blocks prove two different PC clocks (<strong>≤ 20.0</strong>), while back-to-back blocks mined 0–60 seconds apart suggest one miner got a zero-lag head start (<strong>80.0</strong>).

---

## Method #17: Circadian Rhythm, Rayleigh Uniformity & MWW Sleep-Window Biometrics (`circadian_sleep`)

**Category:** `onchain_graph` (Supporting Habit Only) · **Max Weight:** `0.80` · **Citations:** Mardia & Batschelet 1972; Berens 2009 / Zar 1999; Androulaki et al. 2013; Monaco 2015; Karaivanov 2020

### Track A — Technical Deep Dive

Human operators live in specific time zones and sleep for roughly `6–8` contiguous hours per 24-hour day, whereas unattended 24/7 mining rigs produce uniform Poisson arrival times around the clock. Because 24-hour clock times wrap seamlessly across midnight (`23:55` is `10 minutes` from `00:05`, not `23.8 hours`!), standard linear statistics fail completely. MinerDNA uses **circular (directional) statistics** (`extract_circadian_profile` in `extractor.py` + `analyze_circadian_sleep` in `analyzer.py`):

1. **Channel Selection Hierarchy:** Prefers **`outgoing_spends`** (`≥ 6` confirmed outgoing spends each, because humans manually trigger spends while awake!), falling back to **`mined_blocks`** (`≥ 8` mined blocks each). Also computes supplementary profiles on `extraNonce` client restart timestamps (`≥ 4` reboots) for report transparency. If neither threshold is met, returns `None` (`skipped`).
2. **Circular Mean, Resultant Length & Finite-Sample Rayleigh Test (Berens 2009 / Zar 1999 Eq. 27.4):** Maps every timestamp `tᵢ` to angle `θᵢ = 2π · ((tᵢ mod 86,400) / 86,400)` and computes:
   - `C = Σ cos(θᵢ)`, `S = Σ sin(θᵢ)`, `Rₙ = √(C² + S²)`, `R̄ = Rₙ / n` (0 = uniform 24/7; 1 = all events at one instant)
   - Circular mean UTC hour: `μ = (atan2(S, C) mod 2π) · (24 / 2π)`
   - Exact finite-sample Rayleigh uniformity p-value: `p_rayleigh = exp(√(1 + 4n + 4(n² − Rₙ²)) − (1 + 2n))`
3. **Midnight-Wrapping 6h & 8h Sleep-Gap Scan + 1,000-Permutation Test:** Slides a 6-hour and 8-hour window across all 24 wrapping UTC start hours to find the quietest sleep trough `k_min`, computes binomial `p = binom.cdf(k_min, n, 0.25)` plus a **`1,000`-permutation** multiple-testing scan p-value (`p_sleep_scan_6h`, fixing the look-elsewhere effect across 24 candidate hours!). Also evaluates Karaivanov's `05:00–11:00 UTC` Satoshi sleep-window benchmark and April–October vs. Winter Daylight Saving Time (`dst_shift_hours`) phase shift.
4. **Two-Sample Mardia–Watson–Wheeler (MWW) Uniform Scores Test (`_mardia_watson_wheeler`):** Pools `θ_A` and `θ_B`, ranks them on the circle `γⱼ = 2π·rankⱼ / (n_A + n_B)`, and computes `W = 2 · [(C_A² + S_A²)/n_A + (C_B² + S_B²)/n_B]`, evaluated via `χ²(df=2)` when `min(n_A, n_B) ≥ 10` or `1,000` random permutations for smaller samples!

**Decision Branches (`analyze_circadian_sleep`):**
- On `mined_blocks`: Both uniform 24/7 (`p_ray ≥ 0.10` each) → neutral **`52.0`** (`weight 0.20`). One 24/7 unattended rig (`p_ray ≥ 0.15`) vs. one strongly periodic human-scheduled miner (`p_ray < 0.01`) → **`28.0`** (`weight 0.65`).
- **Antipodal Schedules** (`p_mww < 0.02`, circular phase distance `Δφ ≥ 6.5 h`, `sleep_jaccard ≤ 0.25`) → **`26.0`** (`weight 0.80`, `medium` — opposite sides of the planet!).
- **Aligned Periodic Schedules** (`(p_mww ≥ 0.20, sleep_jaccard ≥ 0.50, Δφ ≤ 3.0 h)` OR `(sleep_jaccard ≥ 0.65, Δφ ≤ 1.5 h)`, with at least one strongly periodic `p_ray < 0.05`) → **`72.0`** (`weight 0.80`, `medium`, plus Karaivanov `05:00–11:00 UTC` note if both pass).
- Compatible window (`p_mww ≥ 0.10`, `Δφ ≤ 4.5 h`) → **`60.0`** (`weight 0.45`, `low`). Ambiguous → **`45.0`** (`weight 0.30`, `low`).
- **Crucial Guardrail:** `circadian_sleep` is strictly a **Supporting Habit**—it can NEVER cluster two wallets by itself (capped `≤ 55.0` alone / `±5.0` pt nudge in `scorer.py`), because 100 million people live in the same time zone!

### Track B — Plain-English Breakdown (Explained Like You're 18)

Imagine checking when two anonymous Discord accounts send messages over a few months:
- Account A is active all day from `12:00 UTC` to `04:00 UTC` and goes completely dead silent from **`05:00–11:00 UTC`** (classic American East-Coast sleep schedule—just like Satoshi's historical forum/block pattern!).
- Account B is active from `01:00 UTC` to `15:00 UTC` and sleeps from **`17:00–23:00 UTC`** (someone in Asia/Australia!).

MinerDNA puts all timestamps on a **24-hour round clock** (so `11:55 PM` and `12:05 AM` stay right next to each other!) and runs three smart math checks:
1. **Rayleigh Test:** Is this a real human with a bedtime, or an automated mining bot running 24/7 with zero sleep? (If both are 24/7 bots, MinerDNA shrugs with a neutral `52.0`—doesn't link them!)
2. **Sleep-Gap Scanner:** Slides a 6-hour "bedtime bracket" all around the clock and checks `1,000` fake random schedules to prove the quiet zone isn't just random luck.
3. **MWW Clock Test:** Mathematically compares Account A's clock circle against Account B's clock circle. Opposite sides of the globe? **`26.0`** (helps rule them out!). Exact same sleep schedule? **`72.0`**, *but* strictly capped as a supporting hint (`±5` points max) because sharing New York's time zone doesn't prove two people are the same person!

**When can this get tricked?** Automated scripts, bots, VPN-delay schedulers, night-shift workers, or two totally unrelated people who happen to live in London. That's why MinerDNA caps circadian evidence strictly as a supporting tie-breaker!

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Plotting transaction hours on a 24-hour circle catches when someone sleeps—ruling out people living on opposite sides of the planet (<strong>26.0</strong>), while staying capped as a light hint when two people share a time zone.

---

# PART V — LAYER 4: ON-CHAIN GRAPH, PEEL CHAINS, CRYPTOGRAPHY, DORMANCY & 5-CHAIN FORKS

Layer 4 inspects what happens **after** coins move—on Bitcoin mainnet AND across five forked UTXO blockchains—combining classic blockchain clustering with industrial-strength shields against spam dust, CoinJoin mixers, and exchange hot wallets.

---

## Method #12: Dust-Immune On-Chain Graph, CoinJoin-Guarded CIOH & 5-Vote Guarded Change (`onchain_graph`)

**Category:** `onchain_graph` (**Strong On-Chain**) · **Max Weight:** `3.00` · **Citations:** Meiklejohn et al. 2013 (ACM IMC); Nick 2015; Harrigan & Fretter 2016; Romiti et al. 2019

### Track A — Technical Deep Dive

Method #12 (`analyze_onchain_graph`) evaluates direct and 1-hop Bitcoin transaction graph relationships, fortified by **three explicit precision defenses**:

1. **Tribute-Dust & Spray Hygiene Shield (`is_dust_or_spam_tx` in `extractor.py`):** Famous 2009 addresses like Satoshi Block `#9` (`12cbQLT...`) have received **`118+` unsolicited spam/tribute micro-donations** from modern wallets that simultaneously dusted dozens of other early addresses. Before computing shared funding sources or direct transfers, `is_dust_or_spam_tx` strips any non-coinbase incoming transaction where `target_addr` is not an input AND either:
   - `received_sats < 50,000` (`< 0.0005 BTC`), **OR**
   - `len(tx.outputs) >= 10` AND `received_sats < 100,000` (multi-recipient dusting spray).
2. **CoinJoin Multi-Party Guard (`_is_likely_coinjoin`):** Any transaction containing **`≥ 10` distinct input addresses** AND **`≥ 3` equal-value positive outputs** is flagged as a CoinJoin / collaborative mix and strictly **excluded** from Common-Input-Ownership (CIOH) co-spend linking!
3. **5-Vote Guarded Change-Output Classifier (`detect_guarded_change_output`, used across `tx_behavior` and `peel_chain_2hop`):** For 2-spendable-output transactions (ignoring `OP_RETURN`, equal outputs, dust `< 546 sat`, and CoinJoins), collects votes across five independent heuristics and **abstains** unless self-reuse fires (`high`) or `≥ 2` heuristics agree unanimously (`0` conflicting votes, `medium`):
   - **H1 (`address_reuse_self`):** Exactly one output returns to an input address (decisive alone).
   - **H2 (`optimal_change`):** In multi-input txs (`≥ 2` inputs), an output smaller than `min(input_values)` implies unnecessary input inclusion unless it is change.
   - **H3 (`power_of_ten`):** Rounding asymmetry where one output has `≥ 5` trailing decimal zeros (round payment, e.g., `1.00000000 BTC`) and the other has `≤ 3` trailing zeros with `Δzeros ≥ 3`.
   - **H4 (`script_type_match` — Satoshi-Safe P2PK Trap Exemption!):** Preserves input script type (`p2pkh → p2pkh`, `p2wpkh → p2wpkh`), **explicitly exempting raw `p2pk` inputs** so early Satoshi coinbase spends (`P2PK → P2PKH recipient + P2PKH change` or vice versa) never trigger false change votes!
   - **H5 (`fresh_address`):** One output has `≤ 2` lifetime txs (fresh change) while the other has `≥ 10` (active merchant/exchange).

**Pairwise Scoring Hierarchy (`analyze_onchain_graph`):**

| Graph Relationship Detected | Score | Weight | Confidence | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Direct `block:<height>` coinbase payout address match | **98.0** | `2.50` | `high` | Exact coinbase output match |
| **CIOH Co-Spend** (both A & B spent as inputs in same non-CoinJoin tx) | **95.0** | `3.00` | `high` | Strongest Bitcoin graph proof (floors composite `≥ 82/85`) |
| Direct non-dust transfer **AND** shared sweep destination | **88.0** | `2.50` | `high` | Tight direct + consolidation loop |
| Shared sweep / consolidation destination (`sweep_dest_a ∩ sweep_dest_b`) | **82.0** | `2.20` | `high` (`≥2`) / `med` | Both sent outgoing funds to same non-dust sink |
| Direct non-dust transfer (`A → B` or `B → A`) | **76.0** | `1.80` | `medium` | Direct payment link |
| Shared non-dust funding source (`fund_src_a ∩ fund_src_b`) | **65.0** | `1.20` | `low` | Cautious weight—could be shared exchange/pool payout |
| Shared CoinJoin input only | **20.0** | `0.50` | `low` | Explicitly excluded from CIOH |
| Zero direct/1-hop links (with dust count logged) | `None` | `0.00` | `low` | Skipped (zero penalty) |

### Track B — Plain-English Breakdown (Explained Like You're 18)

If you want to know whether two wallets belong to the same person, the most obvious clue is watching how their money actually moves—**as long as you don't fall for spam traps!**
- **Co-Spending (CIOH, `95.0`):** Suppose Wallet A has $30 and Wallet B has $20, and they **combine inside one single transaction** to buy a $50 jacket. To sign both inputs together, one person had to hold *both* private keys at the same time! Boom—`95.0/100`!
- **Shared Sweep (`82.0`):** Both Wallet A and Wallet B empty their balances into the exact same third vault address (`Wallet C`). Strong evidence one person is sweeping their own stash (`82.0`).
- **The CoinJoin Guard (`20.0`):** Privacy mixers (CoinJoin) let 15 total strangers combine inputs in one giant transaction with identical output sizes (`0.1 BTC, 0.1 BTC, 0.1 BTC...`) specifically to confuse trackers. MinerDNA spots `≥ 10` inputs + `≥ 3` equal outputs and refuses to merge strangers!
- **The Tribute-Dust Spam Shield:** Trolls love sending `0.00000546 BTC` (pennies!) from one spam wallet to Satoshi Block `#9`, Hal Finney Block `#78`, AND 100 random wallets at once. A dumb tracker sees *"Whoa, same sender funded Satoshi and Hal Finney!"* and merges them! MinerDNA throws every unsolicited micro-receipt under `50,000 sat` (or `≥ 10`-recipient spam blasts) straight in the trash before drawing a single edge—cleaning **`370+` dust attacks** in our live benchmark!
- **The 5-Vote Change Detector:** When you buy a `$10` coffee with a `$50` bill, `$40` comes back to your own pocket as **change**. MinerDNA holds a 5-judge panel (self-reuse, unnecessary input math, round-number check, script-type match—with a special exception for 2009 `P2PK` blocks!—and fresh-address check) and demands a unanimous `2+` vote before trusting which output is change!

**When can this get tricked?** Shared funding sources (`65.0`) could be two customers withdrawing from Coinbase or receiving payouts from Slush Pool; and two strangers could pay the same merchant (`shared_sweeps`), which is why **Method #13** adds an automatic exchange-hub shield!

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Combining coins in one spend (<strong>95.0</strong>) or sweeping into the same vault (<strong>82.0</strong>) links wallets powerfully—once MinerDNA strips out troll dust spam and CoinJoin mixers so strangers never get framed together.

---

## Method #13: Multi-Hop Peel Chains (`findNext2`), 1–4 Hop Bidirectional BFS & Dust-Aware Hub Shield (`peel_chain_2hop`)

**Category:** `onchain_graph` (**Strong On-Chain** when `score ≥ 75.0`) · **Max Weight:** `2.40` · **Citations:** Kappos et al. 2022 (*USENIX Security 2022*); Moser & Narayanan 2022 (FC 2022); Meiklejohn et al. 2013

### Track A — Technical Deep Dive

Sophisticated owners rarely sweep two old coinbases straight into the same Hop-1 address; instead they move coins through **2 to 4 intermediate "peel" hops** (`A → H1 → H2 → Vault ← H3 ← B`). Naive multi-hop graph traversal explodes into millions of unrelated addresses the moment it touches a single Binance or Kraken deposit wallet!

`analyze_peel_chain_2hop` + `BitcoinFetcher` implement **three publication-grade graph algorithms**:

1. **Kappos et al. (2022) `findNext2` Guarded Peel Tracing (`FDR = 0.02%`):** Follows only single-output sweeps or consensus-verified guarded change outputs (`detect_guarded_change_output`) across Hop-1 addresses, tracking transaction template tuples `(version, rbf, locktime_nonzero)` and checking whether Hop-1 outputs later co-spend via CIOH (`cioh_matches`) or converge on **low-degree sinks (`tx_count ≤ 20`)** while explicitly discarding high-degree sink hubs (`> 20` txs, logged in `hub_sinks_excluded`).
2. **Dust-Aware Exchange-Hub Shield (`hub_blocked` vs. `dust_rescued`):** Rather than blindly blocking any intermediate address with high raw `tx_count` (which would falsely block a heavily dusted early whale!), `_assess_hop_address` inspects **clean (non-dust) transaction degree**:
   - If raw `tx_count` looks huge *only* because of unsolicited `< 50,000 sat` dust spam, it marks **`dust_rescued = True`** and safely continues tracing!
   - If clean non-dust activity reflects a genuine exchange deposit hub / service wallet, it marks **`hub_blocked = True`** and halts traversal immediately (preventing exchange hot-wallet cluster collapse—verified live on the 2011 80,000 BTC Kraken sweep!).
3. **Bidirectional Meet-in-the-Middle K-Hop BFS (`trace_hops ∈ {1, 2, 3, 4}`):** Builds clean non-hub `forward` (outgoing spend) and `backward` (incoming funding) BFS frontiers around A and B up to `⌈K/2⌉` hops each, finding shortest non-hub directed paths (`A → ... → mid → ... → B` where `depth_fwd + depth_bwd ≤ max_budget`), shared forward consolidation sinks (`fwd_a ∩ fwd_b`), and shared backward ancestors (`bwd_a ∩ bwd_b`).

**Pairwise Scoring Hierarchy (`analyze_peel_chain_2hop`):**

| Multi-Hop Pattern Found | Score | Weight | Confidence | Strong On-Chain? |
| :--- | :--- | :--- | :--- | :--- |
| **2-Hop `findNext2` CIOH Convergence** (non-hub Hop-1 addresses co-spend together) | **88.0** | `2.40` | `high` | **Yes** |
| **Shared Low-Degree (`≤ 20` tx) Hop-2 Sink** (+ matching peel template) | **82.0** (`80.0` no tpl) | `2.00` | `medium` | **Yes** |
| **Bidirectional 2–3 Hop Meet-in-the-Middle Path** (non-hub) | **82.0** (`78.0` for 4-hop) | `2.10` (`1.80`) | `medium` | **Yes** |
| Direct Hop-1 guarded change/sweep links to partner / partner's Hop-1 | **80.0** | `1.90` | `medium` | **Yes** |
| Multi-hop forward convergence into shared low-degree sink | **80.0** | `1.90` | `medium` | **Yes** |
| Multi-hop backward shared funding ancestor (could be shared pool/exchange) | **68.0** | `1.30` | `low` | No (`< 75.0`) |
| Matching / divergent peel template without convergence | **62.0** / **35.0** | `0.45` | `low` | No |

### Track B — Plain-English Breakdown (Explained Like You're 18)

Suppose someone splits stolen or hidden cash across two backpacks (Wallet A and Wallet B), hands Backpack A to Friend 1 → Friend 2 → Secret Safe, and hands Backpack B to Friend 3 → Secret Safe. They never touched directly (`Hop 1` shows nothing!), so MinerDNA traces **2 to 4 handoffs deep**—searching *forward* from where the money went AND *backward* from where it came so the two searches **meet in the middle**!

Wait—what happens if Friend 1 walks straight into **Chase Bank (an exchange like Coinbase or Kraken)**? Millions of innocent people use Chase Bank! If you trace through Chase Bank's vault, you'll falsely connect *everybody on Earth*! That's why MinerDNA uses the **Dust-Aware Exchange-Hub Shield**:
- If an intermediate address is a real busy bank/exchange hub (`> 20` real transactions), MinerDNA slams a **`HUB BLOCKED`** sign on the door and stops tracing right there!
- *Smart twist:* What if an intermediate address looks busy (`100` transactions) *only* because trolls spammed it with 98 tiny dust pennies? MinerDNA filters the dust first, realizes it only has `2` real transactions, marks it **`DUST RESCUED`**, and keeps tracing cleanly!

When both backpacks meet at the same private low-traffic safe (`≤ 20` txs) or combine at Hop 2 via CIOH (`88.0`), that's rock-solid Strong On-Chain proof (`80.0–88.0`)!

**When can this get tricked?** If a brand-new OTC broker deposit address has `≤ 20` transactions and happens to receive funds from two different whales—still rare, which is why multi-hop convergence is scored `80.0–82.0` (`medium`) while direct CIOH scores `88.0–95.0` (`high`).

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Follows the money 2–4 hops forward and backward to catch hidden handoffs meeting in the middle—while automatically slamming the brakes at big exchange hubs so innocent users never get tangled together.

---

## Method #14: ECDSA DER Signature Forensics & Nonce `r`-Collisions (`ecdsa_signatures`)

**Category:** `onchain_graph` (**Strong On-Chain ONLY when `score ≥ 90.0`**) · **Max Weight:** `2.80` · **Citations:** Breitner & Heninger 2019 (FC 2019); Kalodner et al. 2020 (*BlockSci*, USENIX Security 2020)

### Track A — Technical Deep Dive

Every time a Bitcoin wallet spends a legacy/SegWit UTXO, it publishes an **ASN.1 DER-encoded ECDSA signature** `(r, s)` plus a `sighash` byte inside `scriptSig` (or witness). Two wallets using different signing libraries—or a broken/custom random-number generator `k`—leave unmistakable mathematical footprints in the raw bytes of `(r, s)` (`parse_der_signature` and `extract_ecdsa_fingerprint` in `extractor.py`):

1. **ASN.1 DER Byte-Level Parsing:** Parses `0x30 <seq_len> 0x02 <r_len> <r_bytes> 0x02 <s_len> <s_bytes> <sighash>`, normalizing `r_hex` and `s_hex` to 64 hex chars, checking `non_strict_der` (pre-BIP66 padding quirks), and computing:
   - **`is_high_s`:** `s_val > SECP256K1_HALF_N` (`n/2`, where `n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141`). Early OpenSSL Bitcoin clients (2009–2014, before BIP62/Low-S standardization) emitted High-S values ~50% of the time; all modern wallets enforce Low-S (`0%` High-S)!
   - **`is_high_r`:** `r_len ≥ 33` or `r_val ≥ 2²⁵⁵` (highest bit `1`, requiring an extra `0x00` ASN.1 sign byte so `r_len == 33`, occurring `50%` of the time normally). Since Bitcoin Core 0.17 (2018), modern wallets perform **Low-R grinding**—re-signing until `r < 2²⁵⁵` (`0%` High-R!) to save 1 byte of transaction fee!
   - Also extracts `pubkey_type` (`uncompressed_65b`, `compressed_33b`, or `p2pk_implicit`).
2. **Four Classified Signer Profiles:**
   - `legacy_openssl_high_s`: `high_s > 0` (2009–2014 OpenSSL / early client era)
   - `modern_low_r_grinder`: `n_sigs ≥ 3` and `high_s == 0` and `high_r == 0` (Bitcoin Core 0.17+ / modern hardware & custodial wallets)
   - `standard_low_s_non_grinding`: `high_s == 0` and `high_r > 0` (2015–2018 BIP62 Low-S wallets or non-grinding libraries)
   - `small_sample_low_s`: `< 3` sigs, all Low-S & Low-R

**Pairwise Scoring (`analyze_ecdsa_signatures`):**
- **Exact ECDSA Nonce `r`-Value Collision (`unique_r_A ∩ unique_r_B ≠ ∅`):** Because `r = (k·G).x mod n` is a 256-bit pseudorandom point (`2²⁵⁶` space!), two wallets sharing an exact `r`-value across spends is **cryptographic proof** they used the exact same broken/reused signing nonce `k` (Breitner & Heninger 2019) → **`96.0`** (`weight 2.8`, `high` — **Strong On-Chain**, floors overall `≥ 82/85`!).
- **Both `legacy_openssl_high_s`:** **`72.0`** (`weight 0.90`, `medium` — strictly a **Supporting Habit**, NEVER Strong On-Chain!).
- **Incompatible Signer Profiles** (`legacy_openssl_high_s` vs. `modern_low_r_grinder`, OR `modern_low_r_grinder` vs. `standard_low_s_non_grinding`): **`20.0`** (`weight 1.15`, `medium`) — cleanly separates 2009–2014 OpenSSL spenders from modern post-2018 custody wallets! *(Real Example: 2011 Whale #1 sweeping in 2025 with Low-R grinding vs. Satoshi Block #9's Jan 2009 High-S spend → `20.0`!)*
- Compatible non-unique Low-S profiles: **`56.0`** (`weight 0.35`, `low`).

### Track B — Plain-English Breakdown (Explained Like You're 18)

Every time you spend Bitcoin, your wallet signs the transaction with a digital math signature made of two huge 256-bit numbers called **`r`** and **`s`**:
1. **The Jackpot — Duplicate `r` Number (`96.0`):** Every signature is supposed to roll a brand-new random 256-bit secret number `k` to create `r`. The chance of two different people rolling the exact same `r` by accident is literally **1 in 115,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000,000**! If Wallet A and Wallet B ever emit the exact same `r`, they ran the exact same buggy custom signing code (and in fact someone could even recover their private key!). Instant **`96.0`** cryptographic proof!
2. **Old Ink vs. Modern Ink (`20.0` / `72.0`):** Even without a duplicate `r`, Bitcoin's signing software changed twice in history:
   - **2009–2014 OpenSSL (`High-S`):** Half the time `s` was a giant number in the upper half.
   - **2015–2018 (`Low-S`, no grinding):** `s` was forced low, `r` was still big half the time.
   - **2018–Present (`Low-R Grinding`):** Modern Bitcoin Core keeps re-rolling until `r` is *also* short (to save 1 byte of fee!).
   So if Wallet A spent coins with ancient 2009 `High-S` signatures and Wallet B spent coins with modern `Low-R grinding` software, MinerDNA cleanly separates them (`20.0`)! And if *both* used ancient 2009 OpenSSL (`72.0`), MinerDNA treats it only as a soft supporting hint (`±5` points max), because *everyone* in 2009 used OpenSSL!

**When can this get tricked?** Never on an exact `r`-collision! On library profiles (`High-S` vs. `Low-R`), remember that an old 2009 wallet swept *today* using a modern Ledger or Bitcoin Core will show modern `Low-R` signatures (because the signature reflects the software used at **spend time**, not mining time!).

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Inspecting the raw math inside spend signatures catches impossible duplicate-random-number bugs (<strong>96.0</strong> proof) and tells whether a wallet was spent by ancient 2009 OpenSSL software or modern fee-saving wallet code (<strong>20.0</strong>).

---

## Method #15: Synchronized Dormant Awakening (`dormant_awakening`)

**Category:** `onchain_graph` (**Strong On-Chain** when `score ≥ 75.0`) · **Max Weight:** `2.20` · **Citations:** Le Calvez / Coin Metrics 2020; Whale Alert 2020

### Track A — Technical Deep Dive

When an early miner migrates dozens of separate 1-block `P2PK` coinbases after 10–17 years of silence, modern opsec-aware custodians frequently avoid CIOH co-spending altogether—sweeping each 50 BTC coinbase in its **own standalone transaction** into its **own fresh `P2WSH`/`P2WPKH` address**! Classic CIOH sees **zero** shared inputs and **zero** shared outputs (`onchain_graph = None`).

Yet the probability of two independent, uncoordinated human beings who both held untouched 2009 coinbases for 15+ years spontaneously deciding to sweep their vaults in the **exact same 10-minute Bitcoin block** (out of ~800,000 blocks!) is vanishingly small (~`10⁻⁶`).

`_dormancy_profile` (`analyzer.py`) computes each wallet's earliest non-dust (`≥ 50,000 sat` or coinbase) confirmed funding timestamp `earliest_in_t` and earliest confirmed outgoing spend `first_spend` (`wake_height`, `wake_time`, `dest_script_types`), requiring **`dormancy_sec ≥ 365 days`** on *both* wallets (`None` otherwise). `analyze_dormant_awakening` evaluates `wake_dh = |wake_height_A − wake_height_B|`:

| Awakening Delta (wake_dh) | Score | Weight | Confidence | Strong On-Chain? |
| :--- | :--- | :--- | :--- | :--- |
| **`wake_dh ≤ 6` blocks (~1 hour)** | **90.0** | `2.20` | `high` | **Yes** (floors overall `≥ 82/85`!) |
| **`wake_dh ≤ 144` blocks (~24 hours)** + matching dest script type | **84.0** | `1.80` | `medium` | **Yes** |
| **`wake_dh ≤ 144` blocks (~24 hours)** (different dest script type) | **80.0** | `1.80` | `medium` | **Yes** |
| `wake_dh ≤ 1,008` blocks (~1 week) AND `min_dormancy ≥ 2.0 years` | **68.0** | `1.10` | `low` | No (`< 75.0`) |
| `wake_dh > 52,560` blocks (`> 1 year` apart) | **25.0** | `0.70` | `low` | Exclusionary |
| Intermediate (`1,009..52,560` blocks apart) | **45.0** | `0.35` | `low` | Non-synchronized |

*Real Live Mainnet Proof (Dec 2009 Awakening Cluster):* Block `#30,178` (`16pLdM4...`) and Block `#30,808` (`1NWSAnv...`) sat on separate concurrent Dec 2009 CPU runs (`neighbor_ransac_cloud = 14.0`, `miner_score = 28.4`) and never co-spent on-chain. After ~17 years dormant, **both awakened in the exact same block `#978,871` (`wake_dh = 0`)** into fresh `P2WSH` addresses → `dormant_awakening = 90.0` (`high`), overriding the low hardware score to **`82.0/100` (`Strongly Linked`)**! Likewise, the Arkham 2011 80,000 BTC Whale's two wallets woke **`5` blocks apart** after `14.3+` years → **`90.0`** → **`85.0/100` (`Strongly Linked`)**!

### Track B — Plain-English Breakdown (Explained Like You're 18)

Imagine two rusted buried treasure chests from 2009 that nobody has touched for **17 straight years**. Even if the owner tries to be super sneaky—digging up Chest A and putting it in a brand-new Bank Vault #1, and digging up Chest B and putting it in a brand-new Bank Vault #2 so the transactions never touch—they still make one huge mistake: **they dug up both 17-year-old chests during the exact same 10-minute window (`≤ 6` blocks)!**

Think about the odds: out of ~900,000 ten-minute blocks over 17 years, what are the chances two totally unrelated strangers who haven't touched their Bitcoin since Barack Obama's first year in office randomly decide to move their coins in the *exact same 10-minute block* into the exact same modern wallet type (`P2WSH`)? Virtually zero!
- Wake up within **1 hour (`≤ 6` blocks)** after `≥ 1` year asleep → **`90.0`** (Strong On-Chain link!).
- Wake up on the **same day (`≤ 144` blocks)** → **`80.0–84.0`**!
- Wake up **years apart (`> 52,560` blocks)** → **`25.0`** (no synchronization).

**When can this get tricked?** During extreme market panics (like a sudden Bitcoin all-time high or major quantum-computing news), two unrelated dormant holders could hypothetically sell on the *same day* (`≤ 144` blocks), though waking in the exact same `≤ 6` blocks with identical destination script types remains extraordinarily selective.

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Even if a whale never mixes two ancient wallets in the same transaction, waking up two 15-year-old sleeping coinbases inside the exact same hour (≤ 6 blocks) is an unmistakable "same person moving their vaults" giveaway (<strong>90.0</strong>).

---

## Method #16: 5-Chain Cross-Chain Hard-Fork & Airdrop Key Reuse (`crosschain_fork_reuse`)

**Category:** `onchain_graph` (**Strong On-Chain** when `score ≥ 75.0`) · **Max Weight:** `3.00` · **Citations:** Cross-Chain Fork Reuse Studies 2021; Kalodner et al. 2020 (*BlockSci*)

### Track A — Technical Deep Dive

This is one of the most devastating side-channel attribution techniques for **completely unspent, zero-transaction Bitcoin wallets**: every Bitcoin UTXO created before a hard fork or UTXO airdrop snapshot automatically received cloned coins controllable by the **exact same ECDSA private key** on the forked ledgers! Many early holders carefully kept their BTC cold vaults untouched—or kept them strictly separated on BTC—while carelessly sweeping all their "free" forked coins together in a single transaction on **BCH, BSV, eCash, CLAM, or Bitcoin Gold**, cryptographically proving shared private-key control!

`CrossChainForkFetcher` (`fork_checker.py`) supports **five independent forked/airdrop UTXO ledgers** with persistent SQLite caching and partial-outage tolerance:

| Chain | Fork / Snapshot Height | Snapshot Date | Address Derivation (fork_checker.py) | Live / Configured Backend |
| :--- | :--- | :--- | :--- | :--- |
| **Bitcoin Cash (`BCH`)** | `#478,558` | Aug 1, 2017 | Same `hash160` (legacy `1...`/`3...` ↔ CashAddr) | **Live Public:** Haskoin (`api.blockchain.info/haskoin-store/bch`) |
| **Bitcoin SV (`BSV`)** | `#556,766` | Nov 15, 2018 | Same Base58Check `1...`/`3...` | **Live Public:** WhatsOnChain (`api.whatsonchain.com/v1/bsv/main`) |
| **eCash (`XEC`)** | `#661,648` | Nov 15, 2020 | Same `hash160` (`p2pkh`/`p2sh` script query) | **Live Public:** `chronik.e.cash` via **zero-dependency stdlib Protobuf decoder** (`decode_chronik_xec_history`) |
| **CLAM Airdrop (`CLAM`)** | `#300,377` | May 12, 2014 | Deterministic Base58Check **`0x89`** (`x...`) via `btc_to_clam_address` | Configurable (`MINERDNA_CLAM_API_URL` / API key) |
| **Bitcoin Gold (`BTG`)** | `#491,407` | Oct 24, 2017 | Deterministic Base58Check **`0x26` (`G...`) / `0x17` (`A...`)** via `btc_to_btg_address` | Configurable (`MINERDNA_BTG_API_URL`) |

Notice how **`decode_chronik_xec_history`** works with zero external protobuf libraries: it queries `GET https://chronik.e.cash/script/{p2pkh|p2sh}/{hash160}/history`, parses wire varints and length-delimited `TxHistoryPage` fields directly in pure Python (`_pb_read_varint`, `_pb_parse_fields`), decodes raw `P2PKH`, `P2SH`, and legacy 65B/33B `P2PK` scripts back into canonical BTC Base58Check addresses (`_script_to_btc_legacy_addr`), filters strictly to `height ≥ 661,648`, and strips dust sweeps `< 50,000` satoshis!

**Pairwise Scoring (`analyze_crosschain_fork_reuse`, evaluated across all 5 chains simultaneously):**
- **Shared Post-Fork Co-Spend TxID** (`BCH`/`BSV`/`XEC`/`CLAM`/`BTG`): **`96.0`** (`weight 3.0`, `high` — **Strong On-Chain**, cryptographic proof of shared BTC private-key control even when BTC UTXOs are 100% untouched!).
- **Shared Post-Fork Co-Input Address** (`BCH`/`XEC`/`CLAM`/`BTG`): **`92.0`** (`weight 2.8`, `high` — **Strong On-Chain**).
- **Shared Post-Fork Consolidation / Sweep Sink (`≥ 50k sat`)** across any of the 5 chains: **`86.0`** (`weight 2.4`, `high` — **Strong On-Chain**).
- **Direct Post-Fork Transfer** between targets on any chain: **`78.0`** (`weight 1.8`, `medium` — **Strong On-Chain**).
- No shared fork consolidation found: `None` (`weight 0.0`, zero penalty).

### Track B — Plain-English Breakdown (Explained Like You're 18)

Imagine you own two secret bank lockers (`Wallet A` and `Wallet B`) at Bitcoin Bank and you **never open either locker** so nobody knows you own both.
Now suppose 5 copycat banks open up (**Bitcoin Cash, Bitcoin SV, eCash, CLAM, and Bitcoin Gold**). Each copycat bank clones every 2009 Bitcoin locker—and your **exact same house keys unlock the cloned lockers too!**

You think: *"Ooh, free bonus money on eCash and Bitcoin Cash! Nobody checks eCash!"* So you unlock both cloned lockers on eCash, dump all the free bonus coins into one pile, and sell them—while leaving your main Bitcoin lockers completely locked and untouched!

**GOTCHA!!** MinerDNA takes your Bitcoin addresses, automatically converts them into their exact matching addresses across **all 5 copycat blockchains** (`BCH`, `BSV`, `XEC` via live protobuf decoding, plus `CLAM` and `BTG`), and checks whether those "untouched" Bitcoin keys were ever used together on *any* of the 5 side-chains!
- Combined in one spend on any fork → **`96.0`** (cryptographic slam dunk!).
- Swept into the same destination on any fork → **`86.0`**!
- Untouched on every fork → `Skipped` (no false penalty!).

**When can this get tricked?** Only if the owner never claimed any fork coins either (e.g., lost private keys or ultra-disciplined cold storage like Satoshi)—in which case this check cleanly stays `None` and lets Layer 1–3 hardware/RANSAC checks do the work.

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Even if two Bitcoin wallets never moved a single satoshi on Bitcoin, claiming their cloned "free fork money" together on Bitcoin Cash, BSV, eCash, CLAM, or Bitcoin Gold proves one person holds both Bitcoin private keys (<strong>86.0–96.0</strong>).

---

## Method #18: Outgoing Transaction Construction Habits (`tx_behavior`)

**Category:** `onchain_graph` (**Supporting Habit Only**) · **Max Weight:** `0.65` · **Citations:** Moser & Narayanan 2022 (FC 2022); Kalodner et al. 2020 (*BlockSci*); Kappos et al. 2022 (*USENIX Security 2022*)

### Track A — Technical Deep Dive

Different Bitcoin wallet applications construct outgoing transactions with subtly different software defaults. `extract_tx_fingerprint` (`extractor.py`) + `analyze_tx_behavior` (`analyzer.py`, requiring `≥ 2` outgoing transactions per wallet) computes an unweighted mean across up to **7 wallet-software axes**:

1. **Transaction Version Overlap:** `70.0` if `versions_A ∩ versions_B ≠ ∅` (`v1` vs. `v2`), else `25.0`.
2. **Opt-In RBF Rate (`nSequence < 0xFFFFFFFE`):** `max(15.0, 75.0 − 60.0 × |rbf_A − rbf_B|)`.
3. **Anti-Fee-Sniping Locktime Rate (`0 ≤ height − locktime ≤ 100`):** `max(15.0, 75.0 − 60.0 × |afs_A − afs_B|)` (Bitcoin Core / Electrum set `locktime ≈ tip_height`; older wallets left `locktime == 0`).
4. **BIP69 Lexicographic I/O Sorting Rate:** Checks whether inputs are sorted by `(txid, vout)` and outputs by `(value, scriptPubKey)` → `max(20.0, 75.0 − 55.0 × |bip69_A − bip69_B|)`.
5. **Uncompressed 65B Public Key Rate (from spend `scriptSig`):** `max(15.0, 75.0 − 55.0 × |uncomp_A − uncomp_B|)`.
6. **Zero-Fee Transaction Rate (`fee == 0`):** `max(20.0, 72.0 − 50.0 × |zf_A − zf_B|)` (common in 2009–2013, near `0%` post-2016).
7. **Guarded Change-Output Positional Bias (`≥ 5` consensus-verified 2-output txs):** Classifies wallet change placement as `always_first` (`≥ 90%` index 0), `always_last` (`≤ 10%`), `randomized` (`25–75%`), or `mixed`. Matching fixed bias (`always_first`/`always_last`) → `76.0`; both `randomized` → `64.0`; fixed vs. randomized → `24.0`.

Final `tx_behavior` score is `mean(sub_scores)` with **`weight = 0.65`** and **`confidence = "low"`**. Because millions of people share default Bitcoin Core or Electrum settings, `scorer.py` strictly restricts `tx_behavior` to **Supporting Habit** status (`≤ 55.0` alone; `±5.0` pt max nudge alongside `miner_score`).

### Track B — Plain-English Breakdown (Explained Like You're 18)

Different Bitcoin wallet apps (Bitcoin Core, Electrum, Ledger, MetaMask-style vaults, 2009 stock client) pack outgoing transactions with tiny software habits—like whether you put the change pocket on the left (`index 0`), on the right (`index 1`), or shuffle it randomly; whether you turn on Replace-By-Fee (`RBF`); whether you sort outputs alphabetically (`BIP69`); and whether you fill in the anti-fee-sniping `locktime` box.

If Wallet A behaves like a 2009 zero-fee `v1` client with 65-byte keys and Wallet B behaves like a 2025 `v2` RBF BIP69 wallet, `tx_behavior` scores low (`~20–30`), reinforcing that they don't match. If both act like standard Electrum wallets (`~70`), MinerDNA treats it strictly as a **tiny tie-breaker** (`weight 0.65`, max `±5` pts) because millions of strangers download Electrum!

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> Checks which wallet app's default quirks built each wallet's outgoing transactions—useful for ruling out mismatched wallet software, and strictly capped so two strangers using the same app never falsely merge.

---

# PART VI — COMPOSITE SCORING, ALL 5 GUARDRAILS, CLUSTERING & INFRASTRUCTURE

---

## Composite Scoring Engine & The Five Automated Guardrails (`miner_forensics/scorer.py`)

### Track A — Technical Deep Dive

Running 18 checks is only half the engineering challenge; combining them **without letting weak habits drown out hardware proof—or letting generic 2009 defaults falsely cluster two unspent 1-block strangers**—is where forensic pipelines succeed or fail [Ermilov et al. 2017; Moser & Narayanan 2022].

#### Step 1: Dual Evidence Decomposition
`score_pair` splits all active (`score ≠ None`, `weight > 0`) signals into two independent weighted averages:
- **`miner_score`** = `Σ(sᵢ · wᵢ) / Σ wᵢ` across all `11` hardware & software checks (`miner_hardware` + `miner_software`).
- **`onchain_score`** = `Σ(sⱼ · wⱼ) / Σ wⱼ` across all `7` on-chain/behavioral checks (`onchain_graph`).

#### Step 2: Strong On-Chain vs. Supporting Habit Partition
Only five high-precision signals qualify as **Strong On-Chain Evidence** (`strong_onchain_sigs`):
1. Any active `onchain_graph` signal (CIOH, direct transfer, sweep sink, shared funder).
2. `peel_chain_2hop ≥ 75.0` (`findNext2` CIOH, low-degree sink, or non-hub 2–4 hop meet-in-the-middle path).
3. `ecdsa_signatures ≥ 90.0` (exact nonce `r`-value collision **only**—never library profile!).
4. `dormant_awakening ≥ 75.0` (synchronized wake within `≤ 6` or `≤ 144` blocks after `≥ 1` year dormant).
5. `crosschain_fork_reuse ≥ 75.0` (shared co-spend, co-input, sweep, or direct transfer on `BCH`/`BSV`/`XEC`/`CLAM`/`BTG`).

All other on-chain signals (`tx_behavior`, `circadian_sleep`, non-collision `ecdsa_signatures`, weak `dormant_awakening < 75`, backward-only `peel_chain_2hop = 68`) are strictly **Supporting Habits**.

#### Step 3: Asymmetric Blending Rules
1. **Both `miner_score` AND Strong On-Chain:** `overall = 0.55 · miner_score + 0.45 · onchain_score`. If `max_strong_onchain ≥ 90.0` (e.g., CIOH `95.0`, ECDSA `r`-collision `96.0`, fork co-spend `96.0`, or `≤ 6`-block dormant wake `90.0`), apply floor **`overall = max(overall, 82.0)`**.
2. **`miner_score` + Supporting Habits Only (Guardrail G1a):** `overall = clamp(miner_score + clamp((onchain_score − 50.0) × 0.15, −5.0, +5.0), 0, 100)`. Weak habits can nudge `miner_score` by at most **`±5.0` points**.
3. **Strong On-Chain Only (Non-Mining Whales):** `overall = onchain_score`, with floor **`overall = max(overall, 85.0)`** if `max_strong_onchain ≥ 90.0`.
4. **Supporting Habits Only (Guardrail G1b):** **`overall = min(55.0, onchain_score)`** — hard-capped strictly below the `65.0` clustering threshold!
5. **Zero Active Signals:** `overall = 0.0`, verdict `"Insufficient / No Link Evidence"`.

#### Step 4: All Five Automated Anti-False-Positive Guardrails

| Guardrail | Exact Trigger Condition in Code | Enforced Protection |
| :--- | :--- | :--- |
| **G1 · Supporting-Habit Cap** | No Strong On-Chain proof; only `tx_behavior`, `circadian_sleep`, or non-collision `ecdsa_signatures` | Hard-caps `overall ≤ 55.0` alone, or `±5.0` pt max nudge alongside `miner_score` |
| **G2 · 5-Year Era-Gap Cap** | `era_gap_years > 5.0` AND NOT (`has_strong_onchain` and `max_strong_onchain ≥ 75.0`) | Hard-caps **`overall ≤ 35.0`** (`Unlikely Linked`) + explicit era caveat |
| **G3 · Tribute-Dust Shield** | Non-coinbase incoming `< 50,000 sat`, OR `≥ 10` outputs & `< 100,000 sat` | Stripped before CIOH, direct transfers, shared funders, and Hop-1 expansion |
| **G4 · Dust-Aware Exchange-Hub Shield** | Intermediate Hop-1/Hop-2 node has high clean non-dust fan-in/out (`> 20` tx sink) | Sets `hub_blocked = True`, halting BFS while setting `dust_rescued = True` on dusted solo wallets |
| **G5 · Single-Block / Zero-Tx Information Ceiling** | `len(blocks_a) == 1`, `len(blocks_b) == 1`, `0` outgoing txs on both, NO Strong On-Chain link, AND **zero** of the 8 breakthrough gates fire: `neighbor_ransac_cloud ≥ 72`, `extranonce_continuity ≥ 80`, `nonce_patterns ≥ 80`, `coinbase_structure ≥ 80`, `coinbase_outputs ≥ 80`, `block_policy ≥ 74`, `version_rolling ≥ 80`, `clock_skew_and_era ≥ 76` | Hard-caps **`overall ≤ 62.0`** (strictly below `65.0` cluster boundary) and forces **`confidence = "low"`** + explicit information-ceiling caveat! |

#### Step 5: Verdict Bands, Confidence & Connected-Component Clustering (`cluster_wallets`)
- **Verdict Bands:** `80.0–100.0` = **Strongly Linked** · `65.0–79.9` = **Probably Linked** · `45.0–64.9` = **Weakly / Ambiguously Linked** · `25.0–44.9` = **Unlikely Linked** · `0.0–24.9` = **Independent / Unrelated**.
- **Clustering (`τ = 65.0`):** Constructs an undirected graph adding edge `(A, B)` iff `overall_score ≥ threshold` (default `65.0`) and extracts BFS connected components sorted by cluster size descending.
- **Confidence Level (`_determine_confidence`):** Forced `"low"` if G5 ceiling triggered; `"high"` if any cryptographic/graph proof (`onchain_graph`, `peel_chain_2hop`, `crosschain_fork_reuse`, `ecdsa_signatures`) scores `≥ 85.0` (`high`), OR `≥ 2` high-confidence signals (`w ≥ 1.2`), OR (`min_blocks ≥ 4` and `≥ 3` med/high signals); `"medium"` if `≥ 2` med/high signals or extreme overall (`≥ 70` or `≤ 20`); else `"low"`.

#### Four Worked End-to-End Scoring Walkthroughs

1. **Case 1 — Satoshi Block `#9` ↔ Block `#10` (`78.9`, Probably Linked):** `miner_score = 78.9` (`neighbor_ransac_cloud = 92.0`, `extranonce = 86.0`, `nonce = 82.0`), `onchain_score = None` (131 dust spam txs stripped by G3!). Breakthrough gates pass (`92.0 ≥ 72`, `86.0 ≥ 80`, `82.0 ≥ 80`), so G5 does NOT cap → **`78.9/100`**, merged into **Cluster 1**!
2. **Case 2 — Dec 2009 `#30,178` ↔ `#30,808` (`82.0`, Strongly Linked):** `miner_score = 28.4` (separate concurrent CPUs), `onchain_score = 85.3` (`dormant_awakening = 90.0` at `0` blocks apart in `#978,871`). Blend: `0.55(28.4) + 0.45(85.3) = 54.0`, THEN the `max_strong_onchain ≥ 90.0` floor lifts it to **`82.0/100`** (`Strongly Linked`)!
3. **Case 3 — Satoshi Block `#9` ↔ Slush Pool 2012 (`23.6`, Independent):** `miner_score = 21.0`, `onchain_score = 67.8` (both happened to use 2009–2013 OpenSSL High-S `72.0` + zero-fee `tx_behavior = 62.0`!). Because neither is Strong On-Chain, **G1** restricts the adjustment to `clamp((67.8 − 50) × 0.15, −5, +5) = +2.67` → `21.0 + 2.67 =` **`23.6/100`**!
4. **Case 4 — Two Generic Unspent 1-Block 2009 Stock Hobbyists (`≤ 62.0`, Weakly Linked, NOT Clustered):** Both mined 1 empty `v1` `P2PK` block with `0` outgoing txs, normal synced clocks, different weeks, no RANSAC track, and no fork sweeps. Suppose raw generic compatibility yields `miner_score = 64.5`. Zero breakthrough gates fire → **G5 Single-Block Information Ceiling** caps `overall` at **`62.0`** and forces **`confidence = "low"`**, keeping them strictly **unmerged** below `65.0`!

### Track B — Plain-English Breakdown (Explained Like You're 18)

Imagine a courtroom jury trying to decide if Suspect A and Suspect B are the same person. A dumb scoring system would just average all 18 clues together—which would let 5 weak coincidences (*"Both wore black hoodies! Both live in New York! Both use iPhones!"*) outvote hard forensic evidence, or falsely convict two innocent 2009 hobbyists who both used default settings.

So MinerDNA's **Judge (`scorer.py`)** enforces **5 Iron-Clad Courtroom Rules**:
1. **Rule G1 (Weak Habits Can't Convict Anyone):** Sharing the same wallet app (`tx_behavior`), sleep schedule (`circadian_sleep`), or old OpenSSL software can NEVER push a score above `55/100` by itself (and can only nudge a hardware score by `±5` points max). You need `65/100` to cluster!
2. **Rule G2 (The 5-Year Time-Machine Rule):** Unless you have hard money-flow proof (`≥ 75`), two blocks mined over 5 years apart can NEVER score above `35/100`—nobody mines Bitcoin on the exact same physical rig across a 5-year hardware jump!
3. **Rule G3 (Ignore Troll Spam Dust):** Any unsolicited pennies (`< 50,000 sat`) sprayed onto old wallets get thrown out before the jury even sees them!
4. **Rule G4 (Stop at Public Exchanges):** Never merge two people just because both sent Bitcoin to Binance or Kraken (`HUB BLOCKED`), while smartly rescuing private wallets that only *look* busy because of dust spam!
5. **Rule G5 (The Single-Block Ceiling `≤ 62.0`):** If both wallets mined only **1 untouched block** and have **0 outgoing transactions**, MinerDNA refuses to cluster them (`caps at 62.0`, `low` confidence) *UNLESS* at least one of our **8 real breakthrough proofs** fires (same RANSAC laser track / cohort expansion, continuous `extraNonce`, Patoshi nonce proof, custom coinbase/AuxPoW/witness marker, exact unspent `P2PK` key reuse, rare intra-block fee/ordering template, custom version bits, or a confirmed broken PC clock spike—OR a Strong On-Chain / 5-chain fork spend!).

> [!TIP]
> <strong>18-Year-Old TL;DR:</strong> MinerDNA separates hard physical/cryptographic proof from soft everyday coincidences, enforces 5 strict anti-frame-up rules (including a hard <strong>62.0</strong> cap on generic 1-block silent wallets), and only merges wallets into a cluster at <strong>≥ 65.0</strong>.

---

## Supporting Infrastructure, Offline Indexing, OSINT & Verification (`77` Tests)

### Track A — Technical Deep Dive

Four engineering subsystems make MinerDNA reliable under real-world mainnet conditions:

1. **Offline `EraIndex` SQLite Archive (`miner_forensics/era_index.py`):** Resumable, thread-safe SQLite database (`era_index.sqlite`) storing immutable pre-BIP34 blocks (`#0..#227,835`) with full headers, `prev_block_timestamp`, **`next_block_timestamp`**, decoded `extraNonce`, native `RIPEMD160(SHA256(pubkey))` `P2PK` address derivation, AuxPoW geometry, `block_template`, and serialized `BlockRecord`. Populating a historical range makes `±20..±1,000` neighbor RANSAC, Track-Level Cohort Expansion, and Theil-Sen RTC crystal-drift queries execute in **milliseconds with zero external API calls**.
2. **Multi-Provider Failover & `HostRateLimiter` (`backends.py`, `fetcher.py`, `cache.py`):** Queries automatically fail over across `blockchain.info` (preserving oldest+newest legacy paging), `api.blockchain.info/haskoin-store/btc`, `blockstream.info`, `mempool.space`, Haskoin `BCH`, WhatsOnChain `BSV`, and `chronik.e.cash` (`XEC`), backed by persistent SQLite caching (`cache.sqlite`) and per-host token-bucket throttling (`Retry-After` aware, automatic bypass for `localhost` Bitcoin Core RPC / Electrum / private Esplora nodes).
3. **Read-Only Arkham Intelligence OSINT (`arkham.py`):** Optionally enriches wallets/clusters via authenticated `ARKHAM_API_KEY` (`https://api.arkm.com/intelligence/address/{address}`). Enforces **strict forensic separation**: OSINT labels never alter any score or cluster edge, preserve exact `source_wallet` provenance, flag **`CONFLICTING ENTITIES`** if two distinct external names collide inside one cluster, and never persist user-entered keys to disk or reports.
4. **Automated Verification Suite (`77` Tests Across `13` Modules):** Continuous regression coverage via `pytest` (`75` fast offline tests via `pytest -m "not live"` + `2` live Bitcoin mainnet calibration tests via `@pytest.mark.live`), spanning every branch of all 18 analyzers, Layer 0 Patoshi scoring, all 7 new single-block/zero-tx & RTC crystal-drift tests (`tests/test_single_block_forensics.py`), 5-chain XEC protobuf/CLAM/BTG checks, Dust/CoinJoin/Hub/Ceiling shields, 4-hop bidirectional BFS, `EraIndex` round-trips, Arkham provenance, HTML/PDF/JSON exports, and the Web UI + `/docs` GitBook proxy.

### Track B — Plain-English Breakdown (Explained Like You're 18)

Under the hood, four pieces of plumbing keep MinerDNA fast, honest, and crash-proof:
- **`EraIndex` (Offline History Book):** Because 2009–2013 Bitcoin blocks can never change, you can download them once into a local database on your laptop. After that, running giant `±500`-block RANSAC laser-track and crystal-clock scans takes milliseconds with zero internet lag or API blocks!
- **Automatic Backup APIs:** Public free blockchain websites sometimes throw "Slow Down! (`HTTP 429`)" errors. MinerDNA automatically caches everything it downloads and seamlessly hops to backup servers (`blockchain.info` → `Haskoin` → `blockstream.info` → `mempool.space`) without crashing.
- **Read-Only Arkham Name Tags:** If you plug in an Arkham API key, MinerDNA shows who Arkham thinks owns an address—**strictly as a sticky note on top**, never letting Arkham change the math scores, and waving a red `CONFLICTING ENTITIES` flag if our math groups two addresses that Arkham named differently!
- **77 Automated Robot Tests:** Before any update ships, 77 automated tests (`75` instant offline tests + `2` real mainnet tests across `13` test files) hammer every single rule, dust attack, clock spike, and webpage to make sure nothing breaks.

---

## Appendix: Complete Bibliography of All 30 Cited Studies (`citations.py`)

| # | Short Cite | Authors, Title & Venue | MinerDNA Checks Grounded in Study |
| :--- | :--- | :--- | :--- |
| 1 | **Mardia & Batschelet 1972** | K. V. Mardia, E. Batschelet — *Statistics of Directional Data (MWW Uniform Scores Test)*, Academic Press | `circadian_sleep` |
| 2 | **Berens 2009 / Zar 1999** | P. Berens (Greenwood & Durand 1955; Zar 1999 Eq. 27.4) — *CircStat: A MATLAB Toolbox for Circular Statistics*, J. Stat. Softw. 31(10) | `circadian_sleep` |
| 3 | **2010 GPU Pioneers** | L. Hanyecz, ArtForz, puddinpop, m0mchil, tcatm, J. Garzik, M. Palatinus — *Early 2010 OpenCL/CUDA GPU Mining & ByteReverse/getwork*, Bitcoin Archives | `hardware_generation` |
| 4 | **Androulaki et al. 2013** | E. Androulaki, G. Karame, M. Roeschlin, T. Scherer, S. Capkun — *Evaluating User Privacy in Bitcoin*, FC 2013 | `circadian_sleep` |
| 5 | **Lerner 2013** | S. D. Lerner — *The Well Deserved Fortune of Satoshi Nakamoto*, Bitslog | Layer 0, `nonce_patterns`, `nonce_nibbles`, `extranonce_continuity`, `neighbor_ransac_cloud` |
| 6 | **Meiklejohn et al. 2013** | S. Meiklejohn et al. — *A Fistful of Bitcoins: Characterizing Payments Among Men with No Names*, ACM IMC 2013 | `onchain_graph`, `peel_chain_2hop` |
| 7 | **Ron & Shamir 2013** | D. Ron, A. Shamir — *Quantitative Analysis of the Full Bitcoin Transaction Graph*, FC 2013 | Graph & dormancy foundation |
| 8 | **OrganOfCorti & TechMiX 2014** | OrganOfCorti & TechMiX — *Satoshi's Hashrate / Neighborhood Pool Watch (Patoshi Subranges)* | Layer 0, `nonce_patterns`, `neighbor_ransac_cloud` |
| 9 | **Spagnuolo et al. 2014** | M. Spagnuolo, F. Maggi, S. Zanero — *BitIodine: Extracting Intelligence from the Bitcoin Network*, FC 2014 | Modular clustering + OSINT provenance |
| 10 | **Monaco 2015** | J. V. Monaco — *Identifying Bitcoin Users by Transaction Behavior*, SPIE 9497 | `circadian_sleep` |
| 11 | **Nick 2015** | J. Nick — *Data-Driven De-Anonymization in Bitcoin*, ETH Zurich Master's Thesis | `onchain_graph`, guarded change |
| 12 | **Harrigan & Fretter 2016** | M. Harrigan, C. Fretter — *The Unreasonable Effectiveness of Address Clustering*, IEEE UIC 2016 | `onchain_graph` |
| 13 | **Ermilov et al. 2017** | D. Ermilov, M. Panov, Y. Yanovich — *Automatic Bitcoin Address Clustering*, IEEE ICMLA 2017 | False-positive cluster-merge guardrails |
| 14 | **BitMEX Research 2018** | BitMEX Research — *Satoshi's 1 Million Bitcoin*, BitMEX Research Blog | Layer 0 `#20,000` caveat, `extranonce`, `neighbor_ransac_cloud`, `hardware_generation` |
| 15 | **Breitner & Heninger 2019** | J. Breitner, N. Heninger — *Biased Nonce Sense: Lattice Attacks against Weak ECDSA Signatures*, FC 2019 | `ecdsa_signatures` |
| 16 | **Lerner 2019** | S. D. Lerner — *The Return of the Deniers and the Revenge of Patoshi*, Bitslog | Layer 0 `#54,316` window, `nonce_patterns` |
| 17 | **Neudecker & Hartenstein 2019** | T. Neudecker, H. Hartenstein — *An Empirical Analysis of Blockchain Forks in Bitcoin*, FC 2019 | `block_time_differences` (`0–60 s` bursts) |
| 18 | **Romiti et al. 2019** | M. Romiti, A. Judmayer, A. Zamyatin, B. Haslhofer — *A Deep Dive into Bitcoin Mining Pools*, WEIS 2019 | `coinbase_structure`, `coinbase_outputs`, `block_policy`, `onchain_graph` |
| 19 | **Kalodner et al. 2020** | H. Kalodner et al. — *BlockSci: Design and Applications of a Blockchain Analysis Platform*, USENIX Security 2020 | `ecdsa_signatures`, `tx_behavior`, `crosschain_fork_reuse` |
| 20 | **Karaivanov 2020** | D. Karaivanov (building on S. Thomas) — *Where Was Satoshi Nakamoto?*, The Chain Bulletin | `circadian_sleep` (`05:00–11:00 UTC` trough) |
| 21 | **Le Calvez / Coin Metrics 2020** | A. Le Calvez — *Block 3,654 / February 2009 50 BTC Coinbase Movement Analysis*, Coin Metrics | `dormant_awakening`, Layer 0 Non-Patoshi |
| 22 | **Lerner 2020 (Timestamps)** | S. D. Lerner — *A New Mystery in Patoshi Timestamps*, Bitslog | Layer 0 (`0` inversions, `≥ 300 s`), `clock_skew_and_era`, `block_time_differences` |
| 23 | **Whale Alert 2020** | Whale Alert — *The Satoshi Fortune*, Whale Alert Research | Layer 0 (`coinbase_spend_status`), `dormant_awakening` |
| 24 | **Lerner 2020 (Machine)** | S. D. Lerner — *The Patoshi Mining Machine*, Bitslog | Layer 0, `hardware_generation`, `extranonce_continuity`, `neighbor_ransac_cloud` |
| 25 | **Li et al. 2020** | S.-N. Li, C. Campajola, C. J. Tessone — *Statistical Detection of Selfish Mining*, Scientific Reports / IEEE ICBC | `block_time_differences` |
| 26 | **Oskarsdottir & Mallett 2021** | M. Oskarsdottir, J. Mallett — *Strangely Mined Bitcoins*, PLOS ONE 16(9): e0258001 | `nonce_nibbles` (Z & P anomalies) |
| 27 | **Cross-Chain Fork Studies 2021** | M. Harrigan et al. / TU Wien — *Reuse of Public Keys and Hard-Fork Clustering Across UTXO Cryptocurrencies*, arXiv | `crosschain_fork_reuse` |
| 28 | **Moser & Narayanan 2022** | M. Moser, A. Narayanan — *Resurrecting Address Clustering in Bitcoin*, FC 2022 | `peel_chain_2hop`, `tx_behavior`, guarded change |
| 29 | **Kappos et al. 2022** | G. Kappos et al. — *How to Peel a Million: Validating and Expanding Bitcoin Clusters*, USENIX Security 2022 | `peel_chain_2hop` (`findNext2`), `tx_behavior` |
| 30 | **arXiv:2501.11091 (2025)** | arXiv:2501.11091 Authors — *Bitcoin: A Non-Continuous Time System*, arXiv preprint | Layer 0, `clock_skew_and_era`, `block_time_differences` |
