---
description: CoinJoin-guarded CIOH, unsolicited tribute-dust hygiene, precision-guarded change voting, dust-aware exchange-hub blocking, and 2–4 hop bidirectional peel-chain tracing.
icon: diagram-project
---

# On-Chain Graph, Dust Hygiene & Multi-Hop Peel Chains

These two analyzers trace direct, 1-hop, and multi-hop (2–4 hop) Bitcoin transaction flows while defending against the three classic failure modes of naive blockchain clustering: **tribute dusting**, **CoinJoin mixes**, and **exchange deposit hubs**.

---

## 1. Direct & 1-Hop On-Chain Graph + Tribute Dust Hygiene (`onchain_graph`)

**Category:** `onchain_graph` *(Strong On-Chain)* · **Score Range:** `20.0–98.0` · **Weight:** `0.50–3.00` · **Confidence:** `low` to `high`  
**Cited Research:** [Meiklejohn et al. (ACM IMC 2013)](../research/citations.md), [Ron & Shamir (FC 2013)](../research/citations.md), [Spagnuolo et al. (FC 2014)](../research/citations.md), [Nick (ETH Zurich 2015)](../research/citations.md), [Harrigan & Fretter (IEEE UIC 2016)](../research/citations.md), [Ermilov et al. (IEEE ICMLA 2017)](../research/citations.md), [Romiti et al. (WEIS 2019)](../research/citations.md)

### Mandatory Pre-Filters

1. **CoinJoin Shield (`_is_likely_coinjoin`):** Any transaction with `≥ 10` distinct input addresses and `≥ 3` equal-value outputs is excluded from Common-Input-Ownership (CIOH) co-spends and sweep/funder extraction.
2. **Tribute / Dust Spam Hygiene (`is_dust_or_spam_tx`):** Unsolicited incoming receipts `< 50,000 sats` (or `< 100,000 sats` inside multi-recipient batches with `≥ 10` outputs) are stripped from direct transfers and shared funding sources. In MinerDNA's 2009–2012 live benchmark, this filter neutralized **370+ spam receipts** (including `118` dust txs on Satoshi Block `#9` and `107` on 2011 Whale `#2`) with zero false merges.

### Priority Scoring Tiers

| Detected Relationship | Score | Weight | Confidence | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Direct coinbase payout match (`block:<height>`) | `98.0` | `2.50` | `high` | Target address directly appears in the block's coinbase payout |
| **Non-CoinJoin CIOH co-spend** | `95.0` | `3.00` | `high` | Maximum weight in MinerDNA; enforces overall score floor `≥ 82 / ≥ 85` |
| Direct transfer + shared sweep destination | `88.0` | `2.50` | `high` | Combined direct flow and common consolidation sink |
| Shared outgoing sweep/consolidation sink(s) | `82.0` | `2.20` | `high` (`≥2`) / `medium` | Both wallets swept coins into the same destination |
| Direct non-dust transfer | `76.0` | `1.80` | `medium` | One target transferred `≥ 50k` sats directly to the other |
| Shared non-dust funding source | `65.0` | `1.20` | `low` | Caveated: could be same exchange or mining pool payout wallet |
| CoinJoin-only co-input | `20.0` | `0.50` | `low` | Explicitly excluded from CIOH linkage |
| No direct / 1-hop link found | `N/A` | `0.00` | `low` | Never penalizes separated cold-storage wallets |

### Accuracy & Drawbacks

- **Accuracy:** Non-CoinJoin CIOH offers `~95–99%+` empirical precision ([Meiklejohn et al. 2013](../research/citations.md); [Nick 2015](../research/citations.md)).
- **Drawbacks:** 2-party PayJoin (BIP78) or `< 10`-input CoinJoins evade `_is_likely_coinjoin`; two unrelated users sending funds to the same reused merchant/exchange deposit address trigger `shared_sweeps` (`82.0`); direct payments (`76.0`) prove transactional interaction rather than shared ownership; active addresses exceeding `max_txs` can miss older linking transactions; unspent cold wallets yield `N/A`.

---

## 2. Multi-Hop Peel Chain & Bidirectional BFS (`peel_chain_2hop`)

**Category:** `onchain_graph` *(Strong On-Chain when `score ≥ 75.0`)* · **Score Range:** `35.0–88.0` · **Weight:** `0.45–2.40` · **Confidence:** `low` to `high`  
**Cited Research:** [Kappos et al. (USENIX Security 2022)](../research/citations.md), [Moser & Narayanan (FC 2022)](../research/citations.md), [Meiklejohn et al. (ACM IMC 2013)](../research/citations.md)

### Three-Stage Precision-Guarded Pipeline

1. **Precision-Guarded Hop-1 Selection (`detect_guarded_change_output`):** Ranks up to `5` highest-value (`≥ 50,000 sats`) outgoing single-output sweeps or 2-output change outputs. To prevent false change assignments, 2-output transactions require either direct self-address reuse or **`≥ 2` unanimous independent votes with `0` conflicts** across:
   - Optimal change (`value < min(input_values)` on multi-input spends)
   - Power-of-ten rounding asymmetry (`≥ 5` trailing zeros vs. `≤ 3` with `Δ ≥ 3`)
   - **Satoshi-safe script-type preservation** (explicitly exempts raw `P2PK` coinbase spends whose change goes to `P2PKH`)
   - Fresh change address (`≤ 2` txs) vs. active deposit hub (`≥ 10` txs)
   - Abstains completely on CoinJoins, equal-value outputs, dust (`< 546 sats`), or `≠ 2` spendable outputs.
2. **Dust-Aware Exchange-Hub Shield (`_assess_hop_address`):** Blocks high-degree intermediate addresses (`raw_tx_count > 10`, hard reject `> 200`) so exchange hot wallets are never traversed, **while rescuing dusted wallets** (`raw_tx_count ≤ 200` and real non-dust txs `≤ 10` → `dust_rescued = True`). Shared Hop-2 sinks with `> 20` transactions are likewise excluded.
3. **Convergence & Bidirectional K-Hop Meet-in-the-Middle BFS (`trace_hops = 2..4`):**
   - 2-hop `findNext2` CIOH convergence across non-hub Hop-1 addresses → **`88.0`** (`wt 2.40`, `high`).
   - Direct Hop-1 transfer to partner target or partner's Hop-1 address → **`80.0`** (`wt 1.90`, `medium`).
   - Shared low-degree (`≤ 20 tx`) Hop-2 sink → **`82.0`** (matching peel template `(version, rbf, locktime_nonzero)`) or **`80.0`** (`wt 2.00`, `medium`).
   - Bidirectional `2..4`-hop meet-in-the-middle path → **`82.0`** (`≤ 3` hops, `wt 2.10`) or **`78.0`** (`4` hops, `wt 1.80`, `medium`).
   - Multi-hop forward convergence sink → **`80.0`** (`wt 1.90`, `medium`).
   - Multi-hop backward shared funding ancestor → **`68.0`** (`wt 1.30`, `low`).
   - Matching / divergent Hop-2 peel templates only → **`62.0`** / **`35.0`** (`wt 0.45`, `low`).

### Accuracy & Drawbacks

- **Accuracy:** Kappos et al. (2022) measured a `0.02%` false discovery rate for strict `findNext2` peel-chain clustering, reinforced here by unanimous-vote abstention and exchange-hub blocking.
- **Drawbacks:** Opt-in (`trace_hops ≥ 2` / Deep Analysis); blocking `> 10` non-dust tx intermediaries sacrifices recall on busy personal consolidation wallets to prevent cluster collapse; only the top `5` largest-value Hop-1 outputs per wallet are expanded; single-output payments to OTC counterparties mimic self-sweeps over `3–4` hops; batched (`> 2` output) transactions abstain.
