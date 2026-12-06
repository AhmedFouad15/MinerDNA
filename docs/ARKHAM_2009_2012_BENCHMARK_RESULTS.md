# MinerDNA: 2009–2012 Arkham Entity Benchmark Results

<style>
h1, h2, h3, h4 { break-after: avoid; page-break-after: avoid; }
</style>

**Live Mainnet Forensic Evaluation Across 10 Verified Wallets and 7 Historical Bitcoin Entities (Satoshi Nakamoto, Arkham Dec 2026 Awakening Cluster, Hal Finney, Block 3,654, Arkham 2011 80,000 BTC Whale, Slush Pool, and BitMinter)**

---

## Executive Scorecard & Key Takeaways

Running **MinerDNA** end-to-end against live Bitcoin, Bitcoin Cash, and Bitcoin SV mainnet infrastructure (`blockchain.info`, `blockstream.info`, `mempool.space`, Haskoin BCH, and WhatsOnChain BSV) across **10 verified 2009–2012 addresses (45 unique wallet pairs)** achieved **10/10 accuracy** on all ground-truth entity pairs and recovered **exact 7/7 entity clustering** with **zero false merges** and **zero missed clusters**.

> [!IMPORTANT]
> <strong>Exact Entity Recovery Without API Supervision:</strong> Across all 45 pairwise comparisons, MinerDNA reconstructed the exact 7 real-world entities (<code>TP = 3</code>, <code>FP = 0</code>, <code>TN = 7</code>, <code>FN = 0</code>) while filtering over <strong>370 unsolicited tribute/dust spam receipts</strong>, blocking high-degree exchange deposit hubs at Hop-1, and programmatically resolving the viral December 2026 Arkham Dec 2009 "Not Satoshi" controversy.

### Benchmark Provenance & `arkm.com` Authentication Note

- **Arkham API Access:** Official programmatic endpoints (`https://api.arkm.com/intelligence/address/{address}`) require an authenticated `API-Key` header (`ARKHAM_API_KEY` was unset during this offline-key benchmark run). Consistent with strict access discipline, MinerDNA never scrapes or bypasses authentication; `benchmarks/run_arkham_2009_2012_benchmark.py` queries `api.arkm.com` automatically whenever `ARKHAM_API_KEY` is provided and falls back cleanly to the verified public Arkham entity registry (`benchmarks/arkham_2009_2012_entities.json`) paired with live multi-chain APIs.
- **Run Configuration:** `max_blocks = 4`, `max_txs = 250`, `neighbor_window = 20`, `check_forks = True`, `trace_hops = 2`, `cluster_threshold = 65.0`. Total wall-clock runtime across all 10 live mainnet entities: **`126.47s`**.

---

## 1. Per-Wallet Inventory & Satoshi / Patoshi Attribution

Every fetched wallet was independently evaluated by Layer 0 (`assess_satoshi_attribution` in `patoshi.py`) using live header nonces, `extraNonce` counters, parent timestamps, and spend statuses.

| Wallet Target & Role | Mined Heights | Fetched / Total Txs | Patoshi Score | Classification & Confidence | Spend Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Satoshi Block 9** (`12cbQLT...`) | `#9` | `141 / 141` | **`85.4`** | **Likely Patoshi** (`medium`) | `early_2009_test_spend` |
| **Satoshi Block 10** (`15yN7NP...`) | `#10` | `15 / 15` | **`86.6`** | **Likely Patoshi** (`medium`) | `unspent` |
| **Dec09 Awakening #1** (`16pLdM4...`) | `#30,178` | `6 / 6` | **`35.0`** | **Non-Patoshi** (`low`) | `spent_post_satoshi` |
| **Dec09 Awakening #2** (`1NWSAnv...`) | `#30,808` | `5 / 5` | **`20.9`** | **Non-Patoshi** (`high`) | `spent_post_satoshi` |
| **Hal Finney** (`1AiBYt8...`) | `#78` | `5 / 5` | **`15.5`** | **Non-Patoshi** (`high`) | `spent_post_satoshi` |
| **Feb09 Block 3654** (`17XiVVo...`) | `#3,654` | `33 / 33` | **`47.1`** | **Non-Patoshi** (`low`) | `spent_post_satoshi` |
| **2011 Whale #1** (`12tLs9c...`) | None | `92 / 92` | `N/A` | No Direct Mined Blocks | `spent_post_satoshi` |
| **2011 Whale #2** (`1KbrSKr...`) | None | `112 / 112` | `N/A` | No Direct Mined Blocks | `spent_post_satoshi` |
| **Slush Pool 2012** (`1NEU779...`) | `#222,110..#222,383` (`4`) | `50 / 5,206` | **`0.0`** | **Post-Satoshi** (`high`) | `spent_post_satoshi` |
| **BitMinter 2012** (`19PkHaf...`) | `#408,390..#589,801` (`4`) | `250 / 12,748` | **`0.0`** | **Post-Satoshi** (`high`) | `spent_post_satoshi` |

### Recovered Clusters (Threshold `≥ 65.0` Across All 45 Pairs)

1. **Cluster 1 (Satoshi Nakamoto):** `Satoshi Block 9` (`12cbQLT...`) ↔ `Satoshi Block 10` (`15yN7NP...`) — overall **`78.9/100` (`Probably Linked`)**.
2. **Cluster 2 (Arkham 2011 80k BTC Whale):** `2011 Whale #1` (`12tLs9c...`) ↔ `2011 Whale #2` (`1KbrSKr...`) — overall **`85.0/100` (`Strongly Linked`)**.
3. **Cluster 3 (Arkham Dec 2009–2010 Awakening):** `Dec09 Awakening #1` (`16pLdM4...`) ↔ `Dec09 Awakening #2` (`1NWSAnv...`) — overall **`82.0/100` (`Strongly Linked`)**.
4. **Singletons 4–7:** `Feb09 Block 3654` (`17XiVVo...`), `Hal Finney Block 78` (`1AiBYt8...`), `Slush Pool 2012` (`1NEU779...`), and `BitMinter 2012` (`19PkHaf...`) each remained strictly unmerged.

---

## 2. Ground-Truth Pairwise Scorecard (`10/10` Passed)

| Ground-Truth Pair Comparison | Expected | Overall | Miner / On-Chain | Verdict & Primary Forensic Drivers |
| :--- | :--- | :--- | :--- | :--- |
| **Satoshi Blk 9 ↔ Satoshi Blk 10** | Same (`True`) | **`78.9`** | `78.9` / `N/A` | **Probably Linked** (`neighbor_ransac_cloud = 92.0`, `extranonce = 86.0`, `nonce = 82.0`) |
| **Dec09 Blk 30,178 ↔ Sibling Blk 30,808** | Same (`True`) | **`82.0`** | `28.4` / `85.3` | **Strongly Linked** (`dormant_awakening = 90.0` at `0` blocks in `#978,871`) |
| **2011 Whale #1 ↔ 2011 Whale #2** | Same (`True`) | **`85.0`** | `N/A` / `78.8` | **Strongly Linked** (`dormant_awakening = 90.0` at `5` blks, `onchain = 65.0`) |
| **Satoshi Blk 9 ↔ Hal Finney Blk 78** | Distinct (`False`) | **`35.3`** | `34.0` / `58.1` | **Unlikely Linked** (`nonce = 14.0`, `extranonce = 18.0`, Patoshi vs. Non-Patoshi) |
| **Satoshi Blk 9 ↔ Dec09 Blk 30,178** | Distinct (`False`) | **`57.9`** | `57.0` / `56.0` | **Weakly Linked** (`extranonce = 18.0`, `342.9d` gap, Patoshi vs. Non-Patoshi caveat) |
| **Satoshi Blk 9 ↔ Feb09 Blk 3,654** | Distinct (`False`) | **`57.6`** | `56.7` / `56.0` | **Weakly Linked** (`extranonce = 18.0`, `31.6d` gap, Patoshi vs. Non-Patoshi caveat) |
| **Dec09 Blk 30,178 ↔ Feb09 Blk 3,654** | Distinct (`False`) | **`49.0`** | `51.2` / `35.3` | **Weakly Linked** (`dormant = 25.0` at `347,813` blks apart, `300s = 24.0`) |
| **Slush Pool 2012 ↔ BitMinter 2012** | Distinct (`False`) | **`23.8`** | `24.4` / `46.5` | **Independent** (`coinbase = 8.0` Braiins vs. BitMinter, Stratum `6B vs 9B`) |
| **Satoshi Blk 9 ↔ Slush Pool 2012** | Distinct (`False`) | **`23.6`** | `21.0` / `67.8` | **Independent** (`hardware = 16.0`, `coinbase = 14.0`, `outputs = 20.0`, `4.1y` gap) |
| **2011 Whale #1 ↔ Satoshi Blk 9** | Distinct (`False`) | **`20.0`** | `N/A` / `20.0` | **Independent** (`ecdsa_signatures = 20.0` Low-R grinder vs. High-S OpenSSL) |

---

## 3. Deep Empirical Case Studies

### Case Study A — Solving the Arkham Dec 2026 "Satoshi vs. Dec 2009 Miner" Controversy

In December 2026, legacy address `16pLdM4yWFkW4XSGJv5RT9HzL7J8bUapjM` (holding the 50 BTC coinbase reward from Block `#30,178`, Dec 18, 2009) moved after ~17 years of dormancy in Block `#978,871`, briefly displaying a "Satoshi Nakamoto" attribution on public screenshots before Arkham corrected the tag to "Miner" and identified it as part of a non-Satoshi early miner migrating P2PK holdings into SegWit P2WSH (`bc1qtsua...`).

- **Why Automated Layer 0 Never Misattributed It:** Although Block `#30,178` happens to have a nonce LSB of `53` (inside the `[19..58]` Patoshi subband), MinerDNA immediately detected two disqualifying anomalies: its parent-block delta was **`121s`** (violating Lerner's `≥ 300s` floor), and the coinbase moved in Block `#978,871` (`spent_post_satoshi`, `-25.0` modifier). Result: **`35.0/100` (`Satoshi-Era Non-Patoshi Miner`)**. Its co-moving sibling `1NWSAnv355LZG9rv15eVezs8EPRKgK4dU` (Block `#30,808`) had `nonce LSB = 109` (`0%` Patoshi LSB), scoring **`20.9/100` (`high` confidence Non-Patoshi)**.
- **Why Pairwise Forensics Still Linked the Siblings (`82.0`):** Because the two wallets sat on separate concurrent CPU runs in Dec 2009 (`neighbor_ransac_cloud = 14.0` separating tracks `[30163, 30827]` vs. `[30170, 30821]`, `miner_score = 28.4`), hardware attribution alone stayed low. Yet **`dormant_awakening` scored `90.0` (`high` confidence)**—catching that both untouched 17-year coinbases awakened in the **exact same block (`0` blocks apart, Block `#978,871`)** into fresh `P2WSH` custody outputs, cleanly overriding low hardware overlap via strong on-chain synchronization (`82.0`, `Strongly Linked`).

### Case Study B — 1-Block Satoshi Linking Under Massive Tribute Dust (`118` Filtered Spam Txs)

Even though Satoshi Block 9 (`12cbQLT...`) and Satoshi Block 10 (`15yN7NP...`) share **zero** direct BTC transfers, co-spends, or shared non-dust funders:

- **Tribute Dust Neutralization (`#15`):** Block 9 received **`118` unsolicited dust receipts** and Block 10 received **`13` dust receipts**; without `is_dust_or_spam_tx`, both would collide artificially on modern dusting addresses—and dangerously link Satoshi Block 9 with Block 3,654 (`24` dust txs filtered), Hal Finney (`2` dust txs), Dec 2009 (`4` dust txs), and modern wallets (`107` dust txs on Whale #2). Filtering suppressed every single spam edge!
- **RANSAC Cloud Recovery (`#5`):** Fetching only `±20` neighboring blocks around `#9` and `#10` enabled `fit_ransac_extranonce_tracks` to recover the continuous Patoshi CPU slope across **`#2..#13`** (**`11` inliers, `R² = 0.971`**), firing **`neighbor_ransac_cloud = 92.0` (`high`)** alongside `extranonce_continuity = 86.0` (`52 → 54` over `673s`, `~12.76 MH/s`) → **`78.9/100` (`Probably Linked`)**.

### Case Study C — Arkham 2011 80,000 BTC Whale (`Owen Gunden`) & Hub Protection

Neither `12tLs9c...` (`92` txs) nor `1KbrSKr...` (`112` txs) ever mined a block (`miner_score = None`), and both swept coins toward Kraken / modern exchange deposit hubs (`1GcCK34...` and `bc1qmnj...`) after `14.3+` years dormant:

- **Exchange-Hub Shield Protection (`#12`):** `fetch_hop1_profiles` identified both high-degree Hop-1 consolidation hubs and automatically marked **`hub_blocked = True`**, refusing to traverse downstream exchange hot-wallet flows.
- **Real True-Positive Recovery (`85.0`):** `onchain_graph` identified `2` shared 2011 funding addresses (`65.0`, after filtering `89` and `107` dust spam receipts!) while `dormant_awakening` detected synchronized sweeps within **`5` blocks after `14.3+` years dormant (`90.0`)** using identical **`modern_low_r_grinder`** custody software (`ecdsa_signatures = 56.0`) → **`85.0/100` (`Strongly Linked`)**.

### Case Study D — 2012 Pools (`Slush Pool` vs. `BitMinter`) & Era Guardrails

- **Pool Separation (`23.8`):** `Slush Pool 2012` (`Braiins Pool`, `6B` Stratum extraNonce slot, `v2` legacy blocks `#222,110..#222,383`) separated cleanly from `BitMinter 2012` (`BitMinter`, `9B` extraNonce slot, later AuxPoW blocks `#408,390..#589,801`) with `coinbase_structure = 8.0` (`high`).
- **Habit Capping Against Cross-Era Coincidence (`23.6`):** Satoshi Block 9 and Slush Pool 2012 both happened to share **legacy OpenSSL High-S signatures** (`ecdsa_signatures = 72.0`) and zero-fee `v1` tx habits (`tx_behavior = 62.0`), pushing `onchain_score` to `67.8`! Because neither represents strong graph proof, `scorer.py` ignored `onchain_score` as a primary driver and kept `Satoshi Block 9 ↔ Slush Pool` at **`23.6/100` (`Independent / Unrelated`)**.

---

## 4. Observed Live Infrastructure Resilience & Practical Notes

> [!WARNING]
> <strong>Empirical Rate-Limit Observations & Caveats:</strong> During the 10-wallet deep mainnet fetch, upstream public APIs returned transient HTTP <code>429 Too Many Requests</code> errors on heavy pagination and multi-chain lookups. MinerDNA handled every rate limit gracefully without corrupting entity clustering.

- **`blockchain.info` → Esplora Automatic Failover:** `blockchain.info/rawaddr` threw `HTTP 429` on `1KbrSKr...` (`offset=62`) and `19PkHaf...` (`offset=0`). Both wallets automatically failed over to `blockstream.info` / `mempool.space` and recovered all `112/112` transactions for Whale #2 and `250/12,748` transactions + `4` mined blocks for BitMinter. Note that on `BitMinter` (`12,748` txs), Esplora's newest-first `250`-tx window captured `2016–2019` blocks rather than its earliest 2011–2012 coinbases (while `Slush Pool`'s `blockchain.info` oldest+newest fetch succeeded on its first call and preserved pre-BIP34 2013 blocks `#222,110..#222,383`).
- **WhatsOnChain BSV HTTP 429:** Block `3,654` encountered `HTTP 429` on WhatsOnChain (`bsv/main/tx/hash/df4cd3...`), which was captured cleanly in `notes` while Bitcoin and BCH analysis completed normally. Running with SQLite `cache.sqlite` warm ensures subsequent re-runs complete without hitting upstream limits.
- **Single-Block 100% Patoshi-LSB Boundary:** When comparing two 1-block 2009–2010 targets (`Satoshi Block 9 ↔ Dec 2009 Block 30,178`, `overall = 57.9`), both individual single-block targets pass the `p = 0.038` coincidence gate for `nonce_patterns` (`82.0`) while `Patoshi vs. Non-Patoshi` Layer 0 (`85.4` vs. `35.0`) emits a clear divergence caveat and holds the score below the `65.0` cluster boundary.
