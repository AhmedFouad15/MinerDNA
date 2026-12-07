---
description: How scorer.py blends miner hardware/software fingerprints with on-chain graph evidence under strict false-positive guardrails and verdict thresholds.
icon: shield-halved
---

# Composite Scoring & False-Positive Guardrails

**Module:** `miner_forensics/scorer.py` (`score_pair`, `cluster_wallets`, `build_cluster_attributions`)

A flat average across 18 heterogeneous signals would allow weak software defaults (like shared zero-fee `v1` transactions or matching continental timezones) to dilute strong physical divergence—or falsely merge unrelated wallets. MinerDNA uses a **decomposed two-track scoring model** paired with **five hard anti-false-positive guardrails** (including the Single-Block / Zero-Tx Information Ceiling).

## Decomposed Two-Track Architecture

```mermaid
flowchart TD
    Sigs["18 Pairwise Checks"] --> Miner["miner_score = weighted mean of 11 Hardware + Software checks"]
    Sigs --> OnChain["onchain_score = weighted mean of 7 On-Chain checks"]
    OnChain --> Strong{"Any Strong On-Chain signal? (onchain_graph, peel >= 75, ecdsa >= 90, dormant >= 75, fork >= 75)"}

    Miner --> Both{"miner_score present?"}
    Strong -->|Yes| Both
    Strong -->|No| WeakPath{"miner_score present?"}

    Both -->|Yes| Blend["0.55 * miner + 0.45 * onchain (floor >= 82 if max_strong >= 90)"]
    Both -->|No| StrongOnly["onchain_score (floor >= 85 if max_strong >= 90)"]

    WeakPath -->|Yes| Nudge["miner_score + clamp((onchain - 50) * 0.15, -5, +5)"]
    WeakPath -->|No| HabitCap["min(55.0, onchain_score) — Cannot Cross 65.0 Cluster Threshold"]

    Blend --> EraGuard["Era-Gap Guard: if era_gap > 5y & no strong onchain >= 75 -> cap <= 35.0"]
    StrongOnly --> EraGuard
    Nudge --> EraGuard
    HabitCap --> EraGuard
    EraGuard --> Final["Final Score (0..100), Verdict, Confidence & Caveats"]
```

## Exact Blending & Guardrail Rules

| Evidence Regime | Formula / Cap | Design Rationale |
| :--- | :--- | :--- |
| **Miner + Strong On-Chain** | `0.55 × miner_score + 0.45 × onchain_score`; floor `≥ 82.0` if `max_strong_onchain ≥ 90.0` | Enables verified key-control or synchronized vault sweeps to link one operator running multiple mining rigs. |
| **Miner + Supporting Habits Only** | `miner_score + clamp((onchain_score − 50) × 0.15, −5.0, +5.0)` | Prevents shared legacy software habits (e.g., OpenSSL High-S + zero-fee `v1`) from overriding incompatible hardware. |
| **Strong On-Chain Only** (`miner_score = N/A`) | `onchain_score`; floor `≥ 85.0` if `max_strong_onchain ≥ 90.0` | Links non-mining whale or treasury wallets via direct graph, peel-chain, dormancy, or fork evidence. |
| **Supporting Habits Only** | Hard cap `min(55.0, onchain_score)` | Guarantees weak timezone (`circadian_sleep`) or client defaults (`tx_behavior`) can never cross the `65.0` cluster boundary. |
| **Multi-Year Era-Gap Guard** | If `era_gap > 5.0 years` and no strong on-chain `≥ 75.0` → hard cap `min(35.0, overall)` | Blocks implausible single-machine attributions across multi-year hardware generations. |
| **Single-Block Information Ceiling** | If both wallets have `1` mined block, `0` outgoing txs, and no breakthrough signal → hard cap `min(62.0, overall)` (`low` confidence) | Prevents two generic unspent single-block wallets from crossing the `65.0` cluster boundary on `v1`/empty defaults alone. |

## Five Built-In Anti-False-Positive Shields

1. **Tribute / Dust Spam Hygiene (`is_dust_or_spam_tx`):** Filters incoming unsolicited receipts `< 50,000 sats` (or `< 100,000 sats` in `≥ 10`-output batches), stopping dusting campaigns from bridging Satoshi/whale wallets.
2. **CoinJoin Exclusion (`_is_likely_coinjoin`):** Excludes multi-party mixing transactions (`≥ 10` input addresses and `≥ 3` equal-value outputs) from CIOH co-spends and sweep/funder graphs.
3. **Dust-Aware Exchange-Hub Shield (`_assess_hop_address`):** Halts multi-hop traversal at high-degree hubs (`> 10` real non-dust txs or `> 200` raw txs) while rescuing dusted personal wallets (`≤ 200` raw, `≤ 10` non-dust).
4. **Public-Pool & Patoshi Divergence Caveats:** Automatically caps same-public-pool `coinbase_structure` scores (`≤ 66.0`) and emits explicit caveats when comparing shared pools, single-block samples, blocks `> #20,000` (BitMEX sensitivity), or Patoshi vs. Non-Patoshi early miners.
5. **Single-Block / Zero-Tx Information Ceiling (`score_pair`):** When both wallets only mined `1` unspent block with `0` outgoing transactions and show no breakthrough corroboration (`neighbor_ransac_cloud ≥ 72`, `extranonce_continuity ≥ 80`, `nonce_patterns ≥ 80`, `coinbase_structure ≥ 80`, `coinbase_outputs ≥ 80`, `block_policy ≥ 74`, `version_rolling ≥ 80`, `clock_skew_and_era ≥ 76`, or Strong On-Chain proof), `overall` is capped at **`62.0`** (`low` confidence) with an explicit caveat.

## Verdict Bands & Connected-Component Clustering

| Overall Score | Verdict | Default Clustering (`threshold = 65.0`) |
| :--- | :--- | :--- |
| **`80.0 – 100.0`** | **Strongly Linked** | Merged into same connected entity cluster |
| **`65.0 – 79.9`** | **Probably Linked** | Merged into same connected entity cluster |
| **`45.0 – 64.9`** | **Weakly / Ambiguously Linked** | Kept separate |
| **`25.0 – 44.9`** | **Unlikely Linked** | Kept separate |
| **`0.0 – 24.9`** | **Independent / Unrelated** | Kept separate |

`cluster_wallets` computes connected components via BFS across edges where `verdict ≠ "Insufficient / No Link Evidence"` and `overall_score ≥ cluster_threshold`. `build_cluster_attributions` then aggregates any optional Arkham OSINT labels per cluster—preserving exact source-wallet provenance and flagging `conflict = True` if two distinct entity labels ever collide inside one cluster.
