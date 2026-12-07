---
description: Per-wallet Satoshi / Patoshi attribution engine (patoshi.py) implementing 7 weighted criteria, hard LSB disqualification caps, and BitMEX Research caveats.
icon: fingerprint
---

# Layer 0: Satoshi / Patoshi Attribution

**Module:** `miner_forensics/patoshi.py` (`assess_satoshi_attribution`)  
**Used by:** [Inspect Mode](../services/inspect-mode.md) (primary output) and [Investigate Mode](../services/investigate-mode.md) (per-wallet inventory & Patoshi vs. Non-Patoshi pairwise divergence caveats)  
**Research Grounding:** [Lerner (2013, 2019, 2020)](../research/citations.md), [OrganOfCorti & TechMiX (2014)](../research/citations.md), [BitMEX Research (2018)](../research/citations.md), [Whale Alert (2020)](../research/citations.md), [Le Calvez / Coin Metrics (2020)](../research/citations.md), [arXiv:2501.11091 (2025)](../research/citations.md)

## Overview

Before comparing two wallets against each other, MinerDNA evaluates each target individually against the empirically documented **Patoshi** signature widely attributed to Satoshi Nakamoto. Because no single check proves authorship on a 1-block wallet—where even the Patoshi LSB band occurs by pure chance `50/256 = 19.53%` of the time—Layer 0 combines **7 structured criteria** with strict hard disqualification caps and transparent historical uncertainty caveats.

{% hint style="danger" %}
**Hard LSB Disqualification Guards:** Failing Patoshi's restricted nonce LSB band caps the final score regardless of block height, timestamp pacing, or legacy `P2PK` formatting:
- `patoshi_lsb_rate == 0%` → caps `satoshi_score ≤ 28.0` (`confidence = "high"`)
- `patoshi_lsb_rate < 50%` → caps `satoshi_score ≤ 48.0`
{% endhint %}

## The 7 Attribution Criteria

### 1. Mined Blocks Presence (`mined_blocks_present`)

- **How it works:** Verifies whether the address directly received coinbase block rewards (or resolves a direct `block:<height>` token). If `0` mined blocks exist, returns `satoshi_score = N/A` (`No Direct Mined Blocks`) and checks whether earliest transaction height `≤ #100,000` indicates a Satoshi-era recipient rather than a miner.
- **Drawbacks:** On heavily active addresses exceeding `max_txs`, earliest coinbase payouts can sit outside a newest-first Esplora window unless oldest-first legacy paging or Electrum is used.

### 2. Active Patoshi Height Window (`patoshi_height_window`)

- **How it works:** Evaluates block heights against published Patoshi boundaries (`PATOSHI_MAX_HEIGHT = 54,316` from Lerner 2019 & Whale Alert 2020; `PATOSHI_CORE_HEIGHT = 36,288` from Lerner 2013; `BITMEX_HIGH_CONF_HEIGHT = 20,000` from BitMEX Research 2018):
  - All blocks `> #54,316`: immediately returns `0.0` (`Post-Satoshi Era (Not Patoshi)`, `high` confidence).
  - Mixed pre/post `#54,316`: fails at `15.0` (`wt 1.5`, `high` confidence).
  - Max height `≤ #20,000`: passes at `92.0` (`wt 1.3`).
  - Max height `#20,001 .. #36,288`: passes at `84.0` (`wt 1.2`) and appends a BitMEX Research (2018) sensitivity caveat.
  - Max height `#36,289 .. #54,316`: passes at `72.0` (`wt 1.1`) and warns of substantially higher hobbyist miner overlap.
- **Drawbacks:** Height alone cannot separate Satoshi from Hal Finney, Martti Malmi, or dozens of other 2009–2010 miners.

### 3. Restricted Nonce LSB Band & Sub-Bands (`patoshi_nonce_lsb`)

- **How it works:** Computes the fraction of early blocks whose `nonce & 0xFF` lies in `[0..9] ∪ [19..58]` (`50/256 = 19.53125%` uniform probability) and decomposes every nonce across OrganOfCorti & TechMiX's (2014) five active sub-bands (`B0: 0..9`, `B1: 19..28`, `B2: 29..38`, `B3: 39..48`, `B4: 49..58`), the forbidden gap (`GAP: 10..18`), and outside (`OUT: 59..255`), computing exact binomial tail `p = P(X ≥ k | n, 50/256)`.
- **Scoring & weights:**
  - `100%` hit rate: `94.0` (`≥ 3` blocks) or `86.0` (`1–2` blocks), `wt 2.8`.
  - `80–99%` hit rate: `76.0` (`wt 2.5`) plus explicit warning if any hit lands in `GAP (10..18)`.
  - `< 80%` hit rate: fails at `5.0` (`0%`) or `25 × rate`, `wt 3.0`, triggering the hard disqualification caps above.
- **Drawbacks:** A single non-Patoshi block still has a `19.53%` random chance of landing inside the band; 1-block assessments always append an explicit sample-size caveat.

### 4. Zero Timestamp Inversions (`zero_timestamp_inversions`)

- **How it works:** Implements Lerner's (2020) single-PC clock monotonicity rule. Counts both parent inversions (`block.timestamp < prev_block_timestamp`) and internal height-ordered inversions (`t[j] < t[i]` for `h[j] > h[i]`).
- **Scoring & weights:** `0` inversions pass at `84.0` (`wt 1.4`); any inversion fails at `10.0` (`wt 1.8`).
- **Drawbacks:** Because `~97–98%` of independent single-PC blocks are also non-inverted ([arXiv:2501.11091](../research/citations.md)), passing is necessary rather than sufficient.

### 5. Patoshi `≥ 300`-Second Inter-Block Floor (`patoshi_300s_gap_rule`)

- **How it works:** Implements Lerner's (2020) discovery that after bootstrap blocks (`height < 500`, marked `INFO`), Patoshi blocks maintain `block.timestamp − prev_block_timestamp ≥ 300s`.
- **Scoring & weights:** `100%` compliance passes at `88.0` (`wt 1.4`); `75–99%` passes at `65.0` (`wt 1.1`); `< 75%` fails at `18.0` (`wt 1.5`).
- **Accuracy & drawbacks:** Immediately caught non-Patoshi Dec 2009 Block `#30,178` (`Δt = 121s` despite `LSB = 53`). However, a random Poisson block has `e^(−300/600) ≈ 60.65%` chance of passing on its own.

### 6. Coinbase Dormancy & Spend Status (`coinbase_spend_status`)

- **How it works:** Encodes Whale Alert's (2020) audit of 22,503 Patoshi blocks (`~1,125,150 BTC`), distinguishing untouched coinbases and documented January 2009 test spends (`height ≤ 1,000`, e.g., Block 9 sent to Hal Finney at height 170) from later spends.
- **Scoring & additive modifiers:**
  - `unspent`: `88.0` (`wt 1.2`, modifier `0.0`).
  - `early_2009_test_spend` (`≤ #1,000`): `80.0` (`wt 1.1`, modifier `0.0`).
  - `spent_2009_2010` (`#1,001..#54,316`): `35.0` (`wt 1.3`, **modifier `-10.0`**).
  - `spent_post_satoshi` (`> #54,316` or unconfirmed): `10.0` (`wt 1.8`, **modifier `-25.0`**).
  - Direct `block:<height>` targets: `INFO` (spend status not evaluated).
- **Drawbacks:** Reflects a strong historical empirical prior rather than cryptographic impossibility; if an actual Patoshi coinbase were ever spent today, this modifier would penalize it heavily.

### 7. Legacy Coinbase Template (`legacy_coinbase_template`)

- **How it works:** Verifies `block.version == 1`, `p2pk` coinbase reward output, and zero detected mining pool ASCII tags (`82.0`, `wt 0.8` vs. fail `25.0`, `wt 1.0`).
- **Drawbacks:** Shared by virtually every unmodified 2009–2010 `bitcoind` miner, so it intentionally carries the lowest weight (`0.8`).

## Classification Formula & Bands

```text
raw_score = clamp( weighted_mean(active_checks) + spend_modifier, 0.0, 100.0 )
if lsb_rate == 0.0: raw_score = min(raw_score, 28.0)
elif lsb_rate < 0.5: raw_score = min(raw_score, 48.0)
```

| Final `satoshi_score` | Classification |
| :--- | :--- |
| **`≥ 72.0`** | **Likely Patoshi (Satoshi)** |
| **`52.0 – 71.9`** | **Possible Patoshi (Inconclusive / Noisy Window)** |
| **`< 52.0`** | **Satoshi-Era Non-Patoshi Miner (Other Early Miner)** |
| **`0.0`** (all blocks `> #54,316`) | **Post-Satoshi Era (Not Patoshi)** |
