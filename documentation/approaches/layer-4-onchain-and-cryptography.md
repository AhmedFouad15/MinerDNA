---
description: Six on-chain transaction graph, cryptographic signature, dormancy, and 5-chain cross-chain fork/airdrop checks with automated dust, CoinJoin, and exchange-hub shields.
icon: circle-nodes
---

# Layer 4: On-Chain Graph, Cryptography & Hard Forks

Layer 4 analyzes how wallets spend, sign, consolidate, awaken, and interact across Bitcoin mainnet and five independent UTXO forks/airdrops (`BCH`, `BSV`, `XEC`, `CLAM`, `BTG`) (`category = "onchain_graph"` in `miner_forensics/analyzer.py`). Because famous 2009–2010 addresses are constantly targeted by dusting spam and modern wallets funnel into shared exchanges, every check in Layer 4 is paired with explicit precision shields and split cleanly into **Strong On-Chain Signals** vs. **Supporting Behavioral Habits**.

<table data-view="cards"><thead><tr><th></th><th></th><th></th><th data-hidden data-card-target data-type="content-ref"></th></tr></thead><tbody><tr><td><h3><i class="fa-diagram-project" style="color:$primary;">:diagram-project:</i></h3></td><td><strong>On-Chain Graph, Dust Hygiene &amp; Multi-Hop Peel Chains</strong></td><td>CoinJoin-guarded CIOH, tribute-dust filtering (&lt;50k sat), 5-vote guarded change detection, dust-aware hub shields, and 2–4 hop bidirectional BFS.</td><td><a href="onchain-graph-and-peel-chains.md">onchain-graph-and-peel-chains.md</a></td></tr><tr><td><h3><i class="fa-key" style="color:$primary;">:key:</i></h3></td><td><strong>ECDSA Signatures, Dormant Awakening &amp; Wallet Habits</strong></td><td>DER (r, s) nonce r-collisions, OpenSSL High-S vs. Low-R grinding, synchronized multi-year cold-vault wakes, and outgoing tx construction fingerprints.</td><td><a href="ecdsa-dormancy-and-tx-behavior.md">ecdsa-dormancy-and-tx-behavior.md</a></td></tr><tr><td><h3><i class="fa-code-branch" style="color:$primary;">:code-branch:</i></h3></td><td><strong>Cross-Chain Fork &amp; Airdrop Key Reuse (5 Chains)</strong></td><td>Post-fork BCH (#478,558+), BSV (#556,766+), live Chronik eCash/XEC (#661,648+), plus optional CLAM (May 2014) and BTG (#491,407+) sweeps proving shared private keys even when BTC UTXOs are untouched.</td><td><a href="crosschain-fork-reuse.md">crosschain-fork-reuse.md</a></td></tr></tbody></table>

## Strong On-Chain vs. Supporting Habit Classification

| Analyzer ID | Evidentiary Tier in `scorer.py` | Max Weight | Can Link Wallets Independently? | Key Research Cited |
| :--- | :--- | :--- | :--- | :--- |
| `onchain_graph` | **Strong On-Chain** (any active score) | `3.00` | Yes (CIOH floors overall `≥ 82 / ≥ 85`) | [Meiklejohn 2013; Nick 2015; Harrigan 2016](../research/citations.md) |
| `peel_chain_2hop` | **Strong On-Chain** when `score ≥ 75.0` | `2.40` | Yes (`findNext2` CIOH & non-hub sinks) | [Kappos et al. 2022; Moser & Narayanan 2022](../research/citations.md) |
| `ecdsa_signatures` | **Strong On-Chain ONLY when `score ≥ 90.0`** (`r`-collision) | `2.80` | Only on exact `r`-collision; library profile is supporting | [Breitner & Heninger 2019; BlockSci 2020](../research/citations.md) |
| `dormant_awakening` | **Strong On-Chain** when `score ≥ 75.0` | `2.20` | Yes (`≤ 6` or `≤ 144` block synchronized wakes) | [Le Calvez 2020; Whale Alert 2020](../research/citations.md) |
| `crosschain_fork_reuse` | **Strong On-Chain** when `score ≥ 75.0` | `3.00` | Yes (shared BCH/BSV/XEC/CLAM/BTG post-fork co-spends/sweeps) | [Cross-Chain Fork Studies 2021; BlockSci 2020](../research/citations.md) |
| `tx_behavior` | **Supporting Habit Only** | `0.65` | **No** (hard-capped `≤ 55.0` alone / `±5.0` nudge) | [Moser 2022; Kalodner 2020; Kappos 2022](../research/citations.md) |
