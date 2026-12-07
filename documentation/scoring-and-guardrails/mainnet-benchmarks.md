---
description: Live Bitcoin, BCH, and BSV mainnet validation across 10 verified 2009–2012 wallets (45 pairs, 7 entities) achieving 10/10 ground-truth accuracy and exact 7/7 cluster recovery.
icon: chart-bar
---

# Live Mainnet Benchmarks & Case Studies

MinerDNA was evaluated end-to-end against live Bitcoin, Bitcoin Cash, and Bitcoin SV mainnet APIs (`blockchain.info`, `blockstream.info`, `mempool.space`, Haskoin BCH, and WhatsOnChain BSV) across **10 verified 2009–2012 Bitcoin addresses (`45` unique wallet pairs)** spanning **7 distinct historical entities**: Satoshi Nakamoto, the Arkham December 2009 Awakening Cluster, Hal Finney, February 2009 Block `#3,654`, the Arkham 2011 80,000 BTC Whale, Slush Pool, and BitMinter.

{% hint style="success" %}
**Empirical Result — Exact Entity Recovery Without API Supervision:** Across all `45` pairwise evaluations (`max_blocks = 4`, `max_txs = 250`, `neighbor_window = 20`, `check_forks = True`, `trace_hops = 2`, `cluster_threshold = 65.0`, total runtime `126.47s`), MinerDNA achieved **10/10 ground-truth pair accuracy** (`TP = 3`, `FP = 0`, `TN = 7`, `FN = 0`) and reconstructed all **7/7 real-world entity clusters** with **zero false merges** and **zero missed clusters**, while filtering over **370 unsolicited tribute-dust spam transactions**.
{% endhint %}

## Per-Wallet Layer 0 Inventory

| Target & Historical Role | Mined Heights | Fetched / Total Txs | Patoshi Score | Layer 0 Classification | Spend Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Satoshi Block 9** (`12cbQLT...`) | `#9` | `141 / 141` | **`85.4`** | **Likely Patoshi** (`medium`) | `early_2009_test_spend` |
| **Satoshi Block 10** (`15yN7NP...`) | `#10` | `15 / 15` | **`86.6`** | **Likely Patoshi** (`medium`) | `unspent` |
| **Dec 2009 Awakening #1** (`16pLdM4...`) | `#30,178` | `6 / 6` | **`35.0`** | **Non-Patoshi** (`low`) | `spent_post_satoshi` |
| **Dec 2009 Awakening #2** (`1NWSAnv...`) | `#30,808` | `5 / 5` | **`20.9`** | **Non-Patoshi** (`high`) | `spent_post_satoshi` |
| **Hal Finney** (`1AiBYt8...`) | `#78` | `5 / 5` | **`15.5`** | **Non-Patoshi** (`high`) | `spent_post_satoshi` |
| **Feb 2009 Block 3,654** (`17XiVVo...`) | `#3,654` | `33 / 33` | **`47.1`** | **Non-Patoshi** (`low`) | `spent_post_satoshi` |
| **2011 Whale #1** (`12tLs9c...`) | None | `92 / 92` | `N/A` | No Direct Mined Blocks | `spent_post_satoshi` |
| **2011 Whale #2** (`1KbrSKr...`) | None | `112 / 112` | `N/A` | No Direct Mined Blocks | `spent_post_satoshi` |
| **Slush Pool 2012** (`1NEU779...`) | `#222,110..#222,383` (`4`) | `50 / 5,206` | **`0.0`** | **Post-Satoshi** (`high`) | `spent_post_satoshi` |
| **BitMinter 2012** (`19PkHaf...`) | `#408,390..#589,801` (`4`) | `250 / 12,748` | **`0.0`** | **Post-Satoshi** (`high`) | `spent_post_satoshi` |

## Ground-Truth Pairwise Scorecard (`10/10` Passed)

| Ground-Truth Pair Comparison | Expected | Overall | Miner / On-Chain | Verdict & Decisive Signals |
| :--- | :--- | :--- | :--- | :--- |
| **Satoshi Blk 9 ↔ Satoshi Blk 10** | Same | **`78.9`** | `78.9` / `N/A` | **Probably Linked** (`neighbor_ransac_cloud = 92.0`, `extranonce = 86.0`, `nonce = 82.0`) |
| **Dec 2009 Blk 30,178 ↔ Sibling Blk 30,808** | Same | **`82.0`** | `28.4` / `85.3` | **Strongly Linked** (`dormant_awakening = 90.0` at `0` blocks in `#978,871`) |
| **2011 Whale #1 ↔ 2011 Whale #2** | Same | **`85.0`** | `N/A` / `78.8` | **Strongly Linked** (`dormant_awakening = 90.0` at `5` blocks, `onchain = 65.0`) |
| **Satoshi Blk 9 ↔ Hal Finney Blk 78** | Distinct | **`35.3`** | `34.0` / `58.1` | **Unlikely Linked** (`nonce = 14.0`, `extranonce = 18.0`, Patoshi vs. Non-Patoshi) |
| **Satoshi Blk 9 ↔ Dec 2009 Blk 30,178** | Distinct | **`57.9`** | `57.0` / `56.0` | **Weakly Linked** (`extranonce = 18.0`, `342.9d` gap, Patoshi divergence caveat) |
| **Satoshi Blk 9 ↔ Feb 2009 Blk 3,654** | Distinct | **`57.6`** | `56.7` / `56.0` | **Weakly Linked** (`extranonce = 18.0`, `31.6d` gap, Patoshi divergence caveat) |
| **Dec 2009 Blk 30,178 ↔ Feb 2009 Blk 3,654** | Distinct | **`49.0`** | `51.2` / `35.3` | **Weakly Linked** (`dormant = 25.0` at `347,813` blks apart, `300s = 24.0`) |
| **Slush Pool 2012 ↔ BitMinter 2012** | Distinct | **`23.8`** | `24.4` / `46.5` | **Independent** (`coinbase = 8.0` Braiins vs. BitMinter, Stratum `6B vs 9B`) |
| **Satoshi Blk 9 ↔ Slush Pool 2012** | Distinct | **`23.6`** | `21.0` / `67.8` | **Independent** (`hardware = 16.0`, `coinbase = 14.0`, `outputs = 20.0`, `4.1y` gap) |
| **2011 Whale #1 ↔ Satoshi Blk 9** | Distinct | **`20.0`** | `N/A` / `20.0` | **Independent** (`ecdsa_signatures = 20.0` Low-R grinder vs. High-S OpenSSL) |

## Four Empirical Case Studies

<details>
<summary>Case Study A — Resolving the Dec 2009 Block #30,178 "Not Satoshi" Awakening</summary>

Legacy address `16pLdM4...` (Block `#30,178`, Dec 18, 2009) moved after ~17 years dormant in Block `#978,871`, briefly sparking online speculation that Satoshi had moved coins because its nonce LSB (`53`) sits inside `[19..58]`.

- **Layer 0 Refutation:** MinerDNA immediately caught that Block `#30,178` had a parent delta of `121s` (failing Lerner's `≥ 300s` floor) and spent post-`#54,316` (`-25.0` modifier), scoring **`35.0/100` (`Non-Patoshi`)**. Its sibling `1NWSAnv...` (Block `#30,808`) had `LSB = 109` (`0%` Patoshi LSB), scoring **`20.9/100` (`high` confidence Non-Patoshi)**.
- **Sibling Entity Linkage (`82.0`):** Even though the two blocks sat on separate concurrent Dec 2009 CPU runs (`neighbor_ransac_cloud = 14.0`, `miner_score = 28.4`), `dormant_awakening` fired at **`90.0` (`high`)**—catching both 17-year coinbases awakening in the **exact same block (`0` blocks apart, `#978,871`)** into fresh `P2WSH` outputs, producing **`82.0/100` (`Strongly Linked`)**.

</details>

<details>
<summary>Case Study B — Linking 1-Block Satoshi Wallets Under 118 Tribute-Dust Attacks</summary>

Satoshi Block `#9` (`12cbQLT...`) and Block `#10` (`15yN7NP...`) share zero direct transfers, co-spends, or non-dust funders—while Block `#9` received **`118` unsolicited dust receipts** and Block `#10` received **`13` dust receipts**.

- **Dust Hygiene:** `is_dust_or_spam_tx` neutralized every single modern dusting overlap across Block `#9`, Block `#10`, Block `#3,654` (`24` dust txs), Hal Finney (`2`), and the 2011 Whale (`107`).
- **RANSAC Cloud Recovery:** Fetching `±20` surrounding blocks allowed `fit_ransac_extranonce_tracks` to recover the continuous Patoshi CPU slope across `#2..#13` (**`11` inliers, `R² = 0.971`**), firing `neighbor_ransac_cloud = 92.0` (`high`) alongside `extranonce_continuity = 86.0` (`52 → 54` over `673s`, `~12.76 MH/s`) → **`78.9/100` (`Probably Linked`)**.

</details>

<details>
<summary>Case Study C — Arkham 2011 80,000 BTC Whale & Exchange-Hub Protection</summary>

Neither `12tLs9c...` (`92` txs) nor `1KbrSKr...` (`112` txs) mined blocks (`miner_score = N/A`), and both swept coins toward Kraken exchange deposit hubs after `14.3+` years dormant:
- **Hub Shield:** `_assess_hop_address` detected both high-degree Hop-1 consolidation hubs and automatically marked `hub_blocked = True`, refusing to traverse downstream exchange hot wallets.
- **True-Positive Linkage (`85.0`):** `onchain_graph` found `2` shared 2011 funding sources (`65.0`, after stripping `89` and `107` dust receipts) and `dormant_awakening` caught synchronized sweeps `5` blocks apart (`90.0`) using identical `modern_low_r_grinder` custody software → **`85.0/100` (`Strongly Linked`)**.

</details>

<details>
<summary>Case Study D — 2012 Pools (Slush vs. BitMinter) & Cross-Era Habit Capping</summary>

- **Pool Separation (`23.8`):** `Slush Pool 2012` (`Braiins Pool`, `6B` Stratum slot) cleanly separated from `BitMinter 2012` (`BitMinter`, `9B` slot, AuxPoW) via `coinbase_structure = 8.0` (`high`).
- **Habit Capping (`23.6`):** Satoshi Block `#9` and Slush Pool 2012 both happened to share legacy OpenSSL High-S signatures (`ecdsa = 72.0`) and zero-fee `v1` habits (`tx_behavior = 62.0`), lifting `onchain_score` to `67.8`. Because neither is Strong On-Chain proof, `scorer.py` limited the adjustment to `±5` pts and kept the pair at **`23.6/100` (`Independent / Unrelated`)**.

</details>

## Automated Verification Suite (`77` Tests Passing)

In addition to live mainnet benchmarks, MinerDNA is continuously verified by **`77` automated `pytest` tests** across `13` test modules:

| Test Group | Count | Scope Covered |
| :--- | :--- | :--- |
| **Fast Offline Suite (`pytest -m "not live"`)** | **`75`** | Full branch coverage across all 18 analyzers, Patoshi Layer 0 attribution, 7 single-block/zero-tx & RTC crystal-clock drift tests (`test_single_block_forensics.py`), XEC Chronik protobuf + BCH/BSV/CLAM/BTG forks, Dust/CoinJoin/Hub/Single-Block-Ceiling shields, 4-hop bidirectional BFS, `EraIndex` SQLite round-trips, Arkham provenance, PDF/HTML/JSON reports, web UI & `/docs` proxy |
| **Live Mainnet Calibration (`@pytest.mark.live`)** | **`2`** | End-to-end live mainnet calibration (`Satoshi vs. Hal Finney vs. modern pools` and `2010 CPU vs. GPU` calibration) |
| **Total Automated Verification** | **`77`** | **`77 passed`** with zero regressions across core forensics, CLI, and web APIs |
