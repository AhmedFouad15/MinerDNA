---
description: Master index of MinerDNA's 5-layer forensic architecture covering Layer 0 Patoshi attribution and all 18 pairwise forensic checks with research provenance.
icon: sitemap
---

# 5-Layer Forensic Architecture

Bitcoin blocks and transactions carry no hardware serial numbers, MAC addresses, or network IP tags. MinerDNA achieves high-precision attribution across every Bitcoin era by decomposing forensic evidence into **five independent layers** spanning **Layer 0 (7 per-wallet Patoshi criteria)** and **18 pairwise correlation checks** (`ALL_ANALYZERS` in `miner_forensics/analyzer.py`), backed by **30 published academic and primary research studies**.

{% include "../.gitbook/includes/analytical-disclaimer.md" %}

## Explore Every Forensic Layer

<table data-view="cards"><thead><tr><th></th><th></th><th></th><th data-hidden data-card-target data-type="content-ref"></th></tr></thead><tbody><tr><td><h3><i class="fa-fingerprint" style="color:$primary;">:fingerprint:</i></h3></td><td><strong>Layer 0 · Patoshi Attribution</strong></td><td>Per-wallet Satoshi attribution (7 criteria, hard LSB caps, BitMEX #20,000 caveats, Whale Alert spend modifiers).</td><td><a href="layer-0-patoshi-attribution.md">layer-0-patoshi-attribution.md</a></td></tr><tr><td><h3><i class="fa-microchip" style="color:$primary;">:microchip:</i></h3></td><td><strong>Layer 1 · Hardware &amp; Nonces</strong></td><td>5 checks: nonce_patterns, nonce_nibbles, hardware_generation, extranonce_continuity, and neighbor_ransac_cloud.</td><td><a href="layer-1-hardware-and-nonces.md">layer-1-hardware-and-nonces.md</a></td></tr><tr><td><h3><i class="fa-code" style="color:$primary;">:code:</i></h3></td><td><strong>Layer 2 · Software &amp; Templates</strong></td><td>4 checks: version_rolling, coinbase_structure, coinbase_outputs, and block_policy.</td><td><a href="layer-2-software-and-templates.md">layer-2-software-and-templates.md</a></td></tr><tr><td><h3><i class="fa-clock" style="color:$primary;">:clock:</i></h3></td><td><strong>Layer 3 · Timing &amp; Circadian</strong></td><td>3 checks: clock_skew_and_era, block_time_differences, and circadian_sleep.</td><td><a href="layer-3-timing-and-circadian.md">layer-3-timing-and-circadian.md</a></td></tr><tr><td><h3><i class="fa-circle-nodes" style="color:$primary;">:circle-nodes:</i></h3></td><td><strong>Layer 4 · On-Chain &amp; Forks</strong></td><td>6 checks: onchain_graph, peel_chain_2hop, ecdsa_signatures, dormant_awakening, tx_behavior, and crosschain_fork_reuse.</td><td><a href="layer-4-onchain-and-cryptography.md">layer-4-onchain-and-cryptography.md</a></td></tr></tbody></table>

## Complete 18-Check Pairwise Reference Matrix

| # | Check ID | Layer / Category | Core Forensic Signal | Score Range | Max Wt | Key Research Cited |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `nonce_patterns` | L1 · `miner_hardware` | Patoshi LSB `[0..9]∪[19..58]`, Bayesian LR & KS tests | `14–94` | `2.40` | [Lerner 2013/2019; OrganOfCorti 2014](../research/citations.md) |
| 2 | `nonce_nibbles` | L1 · `miner_hardware` | 8 LE hex nibbles (Z-Anomaly & P-Anomaly) | `20–82` | `1.40` | [Oskarsdottir & Mallett 2021](../research/citations.md) |
| 3 | `hardware_generation` | L1 · `miner_hardware` | 2009 host-LE CPU vs. 2010 ByteReverse GPU & MH/s | `16–82` | `1.35` | [2010 GPU Pioneers; Lerner 2020](../research/citations.md) |
| 4 | `extranonce_continuity` | L1 · `miner_hardware` | Pre-BIP34 linear `extraNonce` slope / Stratum slot | `16–96` | `2.60` | [Lerner 2013/2020; BitMEX 2018](../research/citations.md) |
| 5 | `neighbor_ransac_cloud` | L1 · `miner_hardware` | RANSAC slopes + Track-Level Cohort Expansion & RTC drift | `12–92` | `2.40` | [Lerner 2013/2020; OrganOfCorti 2014; BitMEX 2018](../research/citations.md) |
| 6 | `version_rolling` | L2 · `miner_software` | Legacy vs. BIP9 `nVersion`, non-BIP320 & disjoint BIP320 masks | `12–85` | `1.80` | BIP9 / BIP320 Protocol Specs |
| 7 | `coinbase_structure` | L2 · `miner_software` | 33 pool tags, AuxPoW geometry, non-minimal push & BIP141 witness | `8–88` | `2.10` | [Romiti et al. 2019](../research/citations.md) |
| 8 | `coinbase_outputs` | L2 · `miner_software` | Unspent P2PK reuse/format, output order & merged-mining `OP_RETURN` | `12–98` | `3.00` | BIP141 / Sidechain Commitments |
| 9 | `block_policy` | L2 · `miner_software` | Intra-block tx ordering, soft-caps, zero-fee & fee-forfeiture policy | `16–84` | `1.50` | Bitcoin Core Mempool Forensics |
| 10 | `clock_skew_and_era` | L3 · `miner_hardware` | `>5y` era gap, two-sided `h-1/h+1` outlier bracket & MTP U-test | `8–78` | `1.70` | [Lerner 2020; arXiv:2501.11091](../research/citations.md) |
| 11 | `block_time_differences` | L3 · `miner_hardware` | Timestamp inversions, `0–60s` bursts, `≥300s` floor | `8–80` | `1.60` | [Lerner 2020; Neudecker 2019; Li et al. 2020](../research/citations.md) |
| 12 | `circadian_sleep` | L3 · `onchain_graph` | Circular 24h Rayleigh, 6h sleep scan & MWW test | `26–72` | `0.80` | [Mardia 1972; Berens 2009; Karaivanov 2020](../research/citations.md) |
| 13 | `onchain_graph` | L4 · `onchain_graph` | Dust-filtered CIOH, sweeps, direct sends, funders | `20–98` | `3.00` | [Meiklejohn et al. 2013; Nick 2015](../research/citations.md) |
| 14 | `peel_chain_2hop` | L4 · `onchain_graph` | Hub-guarded 2–4 hop `findNext2` & bidirectional BFS | `35–88` | `2.40` | [Kappos et al. 2022; Moser & Narayanan 2022](../research/citations.md) |
| 15 | `ecdsa_signatures` | L4 · `onchain_graph` | DER `(r, s)` `r`-collisions, High-S, Low-R grinding | `20–96` | `2.80` | [Breitner & Heninger 2019; Kalodner et al. 2020](../research/citations.md) |
| 16 | `dormant_awakening` | L4 · `onchain_graph` | Synchronized first spend after `≥ 1 year` dormancy | `25–90` | `2.20` | [Le Calvez 2020; Whale Alert 2020](../research/citations.md) |
| 17 | `crosschain_fork_reuse` | L4 · `onchain_graph` | Post-fork/airdrop BCH, BSV, eCash (XEC), CLAM (2014) & BTG | `78–96` | `3.00` | [Cross-Chain Fork Studies 2021; BlockSci 2020](../research/citations.md) |
| 18 | `tx_behavior` | L4 · `onchain_graph` | Tx version, RBF, locktime, BIP69, change & pubkeys | `18–75` | `0.65` | [Moser 2022; Kalodner 2020; Kappos 2022](../research/citations.md) |
