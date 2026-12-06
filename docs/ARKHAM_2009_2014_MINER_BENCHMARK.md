# MinerDNA: Expanded 2009–2014 Arkham & Historical Miner Entities Benchmark

<style>
h1, h2, h3, h4 { break-after: avoid; page-break-after: avoid; }
</style>

**Era-Bounded Live Mainnet Evaluation Across 18 Verified 2009–2014 Wallets (Blocks #9 to #323,095), 10 Entities, and 22 Same-Entity & Cross-Entity Ground-Truth Pairs**

---

## Executive Scorecard & Era Verification

To stress-test **MinerDNA** across Bitcoin's full formative hardware evolution — from Satoshi's CPU blocks and 2009 solo miners to 2011–2014 multi-wallet mining pools (`Braiins/Slush Pool`, `BTC Guild`, `50BTC`, `EclipseMC`, `Eligius`) — we expanded the live mainnet suite in `benchmarks/arkham_2009_2014_miners.json` to **18 wallets across 10 historical and Arkham-recognized mining entities** and verified strictly via `benchmarks/run_arkham_2009_2014_benchmark.py` that **every sampled coinbase block falls inside 2009–2014** (`ALL_WITHIN_2009_2014 = True`, max block height `#323,095` in September 2014, well below the December 31, 2014 cutoff `#336,860`).

> [!IMPORTANT]
> <strong>Zero False Positives Across 13 Cross-Entity Controls (100% Precision & 100% Specificity):</strong> Across all 22 ground-truth comparisons (<code>153</code> total wallet pairs evaluated), MinerDNA achieved <code>TP = 5</code>, <code>FP = 0</code>, <code>TN = 13</code>, <code>FN = 4</code> (Precision <strong>100.0%</strong>, Specificity <strong>100.0%</strong>, Recall <strong>55.6%</strong>, Overall Accuracy <strong>18/22 = 81.8%</strong>). Every 2009–2011 solo miner and dormant whale pair clustered cleanly above <code>78.7/100</code>, while multi-year public-pool address rotations landed candidly in the moderate borderline zone (<code>50.1–62.0</code>) with strong On-Chain Graph scores (<code>67.0–74.7</code>) and deliberate hardware-anti-conflation protection.

### Key System Milestones Confirmed Live

- **Haskoin BTC P2PK Failover Under Upstream Throttling:** When `blockchain.info/rawaddr` returned `HTTP 429 Too Many Requests`, MinerDNA's fast-failover `HostRateLimiter` (`cooldown_remaining > 2.5s`) routed legacy `1...` lookups to `api.blockchain.info/haskoin-store/btc` in sub-second time and preserved both `newest` and `oldest` pages for high-volume pool wallets (`Braiins 2013-14`, `BTC Guild 2011-12`, `50BTC 2013`, `EclipseMC`).
- **Exact Historical Pool Tagging (2011–2014):** Updated `KNOWN_POOLS` rules accurately separated `50BTC` from `BTC.com`, and identified `BTC Guild`, `EclipseMC` (`EMC EU` / `US1`), `Eligius`, and `Braiins Pool` (`/slush/`) directly from live coinbase scripts.

---

## 1. Strict 2009–2014 Era Audit & Patoshi Inventory (`18` Wallets)

| Wallet Label | Address | Sampled Blocks & Years | Fetched / Total Txs | Detected Pool | Patoshi Score & Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Satoshi Blk 9** | `12cbQLTFMX...eFtpTu3S` | `#9` (`2009`) | `141 / 141` | Untagged/Legacy | **`85.4`** Likely Patoshi (`med`) |
| **Satoshi Blk 10** | `15yN7NPEpu...oamiKeGy` | `#10` (`2009`) | `15 / 15` | Untagged/Legacy | **`86.6`** Likely Patoshi (`med`) |
| **Satoshi Blk 13** | `17abzUBJr7...9f9EoXiq` | `#13` (`2009`) | `7 / 7` | Untagged/Legacy | **`86.6`** Likely Patoshi (`med`) |
| **Dec09 Awake #1** | `16pLdM4yWF...J8bUapjM` | `#30,178` (`2009`) | `6 / 6` | Untagged/Legacy | **`35.0`** Non-Patoshi (`low`) |
| **Dec09 Awake #2** | `1NWSAnv355...PRKgK4dU` | `#30,808` (`2009`) | `5 / 5` | Untagged/Legacy | **`20.9`** Non-Patoshi (`high`) |
| **2011 Whale #1** | `12tLs9c9Rs...TSmxj2me` | None (Whale) | `92 / 92` | No mined blocks | `N/A` (`spent_post_satoshi`) |
| **2011 Whale #2** | `1KbrSKrT3G...KbrAWJYm` | None (Whale) | `112 / 112` | No mined blocks | `N/A` (`spent_post_satoshi`) |
| **Braiins 2012-13** | `1NEU779yvL...TdWCbzqL` | `#222,110..#222,383` (`2013`) | `50 / 5,206` | `Braiins Pool` | **`0.0`** Post-Satoshi (`high`) |
| **Braiins 2013-14** | `1AqTMY7kmH...Gs23sesr` | `#322,277..#323,095` (`2014`) | `50 / 9,322` | `Braiins Pool` | **`0.0`** Post-Satoshi (`high`) |
| **BTC Guild 2011-12** | `1KUCp7YP5F...ajK6viGy` | `#152,786..#166,349` (`2011-12`) | `250 / 3,255` | `BTC Guild` | **`0.0`** Post-Satoshi (`high`) |
| **BTC Guild 2012** | `1K4jCTyKSk...QveRMqPZ` | `#166,286..#187,667` (`2012`) | `250 / 797` | `BTC Guild` | **`0.0`** Post-Satoshi (`high`) |
| **50BTC 2013** | `1JVQw1siuk...ExJVuTVE` | `#263,918..#264,423` (`2013`) | `50 / 9,880` | `50BTC` | **`0.0`** Post-Satoshi (`high`) |
| **50BTC 2014** | `1Nuj3MYgJR...eUiXqzXE` | `#288,172..#303,841` (`2014`) | `51 / 51` | `50BTC` | **`0.0`** Post-Satoshi (`high`) |
| **EclipseMC Feb14** | `1Baf75Ferj...WbDMHfN9` | `#283,162..#284,765` (`2014`) | `50 / 8,419` | `EclipseMC` | **`0.0`** Post-Satoshi (`high`) |
| **EclipseMC Jun14** | `15xiShqUqe...6cbYmsTW` | `#286,876..#306,748` (`2014`) | `250 / 541` | `EclipseMC` | **`0.0`** Post-Satoshi (`high`) |
| **Eligius 2013-14** | `1AUiNz42P1...xQPEu5kT` | `#238,914..#299,255` (`2013-14`) | `250 / 376` | `Eligius` | **`0.0`** Post-Satoshi (`high`) |
| **Hal Finney Blk 78** | `1AiBYt8Xbs...eb2bArMf` | `#78` (`2009`) | `5 / 5` | Untagged/Legacy | **`15.5`** Non-Patoshi (`high`) |
| **Feb09 Blk 3654** | `17XiVVooLc...cxwFS5uh` | `#3,654` (`2009`) | `33 / 33` | Untagged/Legacy | **`47.1`** Non-Patoshi (`low`) |

---

## 2. Ground-Truth Evaluation Scorecard (`22` Pairs)

### Same-Entity Pairs (`9` Evaluated — `5 TP`, `4 FN`)

| Ground-Truth Same-Entity Pair | Overall | Miner / On-Chain | Verdict | Primary Forensic Drivers |
| :--- | :--- | :--- | :--- | :--- |
| **Satoshi Block 9 vs Block 10** | **`78.9`** | `78.9` / `N/A` | **PASS** (Probably) | `neighbor_ransac_cloud = 92.0`, `extranonce = 86.0`, `nonce = 82.0` |
| **Satoshi Block 9 vs Block 13** | **`78.9`** | `78.9` / `N/A` | **PASS** (Probably) | `neighbor_ransac_cloud = 92.0`, `extranonce = 86.0`, `nonce = 82.0` |
| **Satoshi Block 10 vs Block 13** | **`78.7`** | `78.7` / `N/A` | **PASS** (Probably) | `neighbor_ransac_cloud = 92.0`, `extranonce = 86.0`, `nonce = 82.0` |
| **Dec 2009 #30,178 vs Sibling #30,808** | **`82.0`** | `28.4` / `85.3` | **PASS** (Strongly) | `dormant_awakening = 90.0` (0-block sweep in `#978,871`) |
| **2011 Whale #1 vs Whale #2** | **`85.0`** | `N/A` / `78.8` | **PASS** (Strongly) | `dormant_awakening = 90.0` (5-block sweep after 14y), `onchain = 65.0` |
| **BTC Guild 2011-12 vs 2012** | **`62.0`** | `51.6` / `74.7` | Borderline (`MISS`) | Strong `onchain_graph = 82.0`, `ecdsa = 72.0`; rotated pool keys |
| **EclipseMC Feb 2014 vs Jun 2014** | **`57.5`** | `44.7` / `73.1` | Borderline (`MISS`) | Strong `onchain = 82.0`, `peel_chain_2hop = 82.0`; 4-month hardware shift |
| **Braiins/Slush 2012-13 vs 2013-14** | **`53.9`** | `39.1` / `71.8` | Borderline (`MISS`) | Strong `onchain_graph = 82.0`; 1.5-yr Stratum slot & era separation |
| **50BTC Pool 2013 vs 2014** | **`50.1`** | `47.5` / `67.0` | Borderline (`MISS`) | `ecdsa = 72.0`, `tx_behavior = 64.8`; capped without shared pool hub spend |

### Cross-Entity Negative Controls (`13` Evaluated — `13 TN`, `0 FP`)

| Distinct Entity Control Pair | Overall | Miner / On-Chain | Verdict | Why False Merge Was Prevented |
| :--- | :--- | :--- | :--- | :--- |
| **Satoshi Blk 9 vs Hal Finney Blk 78** | **`34.5`** | `34.0` / `53.0` | **PASS** (Unlikely) | Patoshi LSB (`100%`) vs Non-Patoshi LSB (`0%`), disjoint extraNonce |
| **Satoshi Blk 9 vs Dec 2009 Blk 30,178** | **`57.9`** | `57.0` / `56.0` | **PASS** (Weakly) | `342.9`-day gap + Patoshi (`85.4`) vs Non-Patoshi (`35.0`) caveat |
| **Satoshi Blk 9 vs Feb 2009 Blk 3,654** | **`57.6`** | `56.7` / `56.0` | **PASS** (Weakly) | `31.6`-day gap (`extranonce = 18.0`), Patoshi vs Non-Patoshi caveat |
| **Dec 2009 Blk 30,178 vs Feb 2009 Blk 3,654** | **`49.0`** | `51.2` / `35.3` | **PASS** (Weakly) | `347,813` blocks apart (`dormant = 25.0`), 10-month mining gap |
| **Braiins 2012-13 vs BTC Guild 2011-12** | **`47.9`** | `26.1` / `74.6` | **PASS** (Weakly) | Coinbases conflict (`Braiins Pool` vs `BTC Guild`, `coinbase_structure = 8.0`) |
| **Braiins 2013-14 vs 50BTC 2013** | **`33.2`** | `31.1` / `63.7` | **PASS** (Unlikely) | `Braiins Pool` vs `50BTC` (`8.0`) + separate extraNonce slots |
| **Braiins 2013-14 vs Eligius 2013-14** | **`33.3`** | `31.1` / `64.7` | **PASS** (Unlikely) | `Braiins Pool` vs `Eligius` (`8.0`) + disjoint Stratum configs |
| **50BTC 2013 vs Eligius 2013-14** | **`29.1`** | `26.8` / `65.0` | **PASS** (Unlikely) | `50BTC` vs `Eligius` (`8.0`) + incompatible payout structures |
| **50BTC 2014 vs EclipseMC Jun 2014** | **`31.9`** | `31.1` / `54.9` | **PASS** (Unlikely) | `50BTC` vs `EclipseMC` (`8.0`) + distinct firmware/template |
| **BTC Guild 2012 vs Eligius 2013-14** | **`28.4`** | `26.6` / `62.2` | **PASS** (Unlikely) | `BTC Guild` vs `Eligius` (`8.0`), pre-BIP34 vs post-BIP34 transition |
| **2011 Whale #1 vs BTC Guild 2011-12** | **`20.0`** | `N/A` / `20.0` | **PASS** (Indep.) | `ecdsa_signatures = 20.0` (modern Low-R grinder vs High-S) |
| **Satoshi Blk 9 vs Braiins 2012-13** | **`23.6`** | `21.0` / `67.8` | **PASS** (Indep.) | `4.1`-year gap, hardware mismatch (`16.0`), pool vs untagged solo (`14.0`) |
| **Eligius 2013-14 vs EclipseMC Feb 2014** | **`27.8`** | `27.2` / `53.7` | **PASS** (Unlikely) | `Eligius` vs `EclipseMC` (`8.0`), incompatible block policies & scripts |

---

## 3. Forensic Engineering Interpretation

### Why Multi-Year Pool Coinbase Rotations Score `50.1–62.0` Without Explicit OSINT

Four same-pool wallet pairs mined months to years apart (`BTC Guild 2011-12 ↔ 2012` = `62.0`, `EclipseMC Feb ↔ Jun 2014` = `57.5`, `Braiins 2012-13 ↔ 2013-14` = `53.9`, `50BTC 2013 ↔ 2014` = `50.1`) stayed just below the `65.0` automatic cluster threshold despite strong **On-Chain Graph** sub-scores (`67.0` to `74.7`, with `onchain_graph = 82.0` on three of the four):

> [!NOTE]
> <strong>Deliberate Public-Pool Anti-Conflation Guard:</strong> MinerDNA scores <code>coinbase_structure = 52.0</code> (rather than 80+) when two coinbase addresses share a public pool identifier but embed different worker/miner strings or upgraded Stratum extraNonce slot widths over time. This prevents falsely collapsing independent miners who happened to point ASICs at Slush Pool in different years — while on-chain consolidation evidence (<code>71.8–74.7</code>) and Arkham OSINT attribution surface the organizational relationship cleanly inside the Bubble Graph when toggling weak edges (<code>45–65</code>).

- **High Precision Under Cross-Pool Co-Spending (`47.9`):** Even when `Braiins 2012-13` and `BTC Guild 2011-12` exhibited overlapping on-chain payouts/exchanges (`onchain_graph = 82.0`, `onchain_score = 74.6`), explicitly conflicting pool tags (`Braiins Pool` vs. `BTC Guild`, `coinbase_structure = 8.0`) kept the overall score safely at **`47.9`** — yielding **zero false merges across all 13 negative controls**.
- **Strict 3-Block Satoshi Cluster Recovery:** Extending the benchmark to three 2009 Satoshi blocks (`Block 9`, `Block 10`, `Block 13`) linked **all 3 pairwise edges** cleanly (`78.9`, `78.9`, `78.7`) using local pre-BIP34 RANSAC CPU slope reconstruction (`#2..#13`, `11` inliers, `R² = 0.971`) into one clean 3-wallet cluster (`Cluster 1`).
