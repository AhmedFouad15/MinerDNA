---
description: Multi-layer Bitcoin miner fingerprinting, Satoshi/Patoshi attribution, and dust-immune wallet clustering grounded in 30 peer-reviewed and primary blockchain research studies.
icon: hand-wave
---

# Welcome to MinerDNA

**MinerDNA** is an open-source, research-grounded Bitcoin miner forensics engine built to answer two core attribution questions across every Bitcoin era (from January 2009 Satoshi-era `P2PK` coinbases through modern Stratum/ASIC mining pools):

1. **Same Miner / Entity Attribution:** Do two or more Bitcoin wallets or mined blocks belong to the same physical machine, custom mining rig, or human entity?
2. **Satoshi / Patoshi Attribution:** Does a single early Bitcoin address or mined block exhibit the empirically documented **Patoshi** signature, or does it belong to another independent 2009–2010 miner?

{% include ".gitbook/includes/analytical-disclaimer.md" %}

## Start with Our Three Core Services

MinerDNA is organized into three focused workspaces. Explore any service below to understand what it is used for and dive deeper into its workflow, parameters, and underlying forensic methods.

<table data-view="cards"><thead><tr><th></th><th></th><th></th><th data-hidden data-card-target data-type="content-ref"></th></tr></thead><tbody><tr><td><h3><i class="fa-diagram-project" style="color:$primary;">:diagram-project:</i></h3></td><td><strong>Investigate Mode</strong></td><td>Compare 2 to 200 Bitcoin wallets or mined blocks across 18 independent forensic checks to uncover shared rigs, entity clusters, and interactive relationship graphs.</td><td><a href="services/investigate-mode.md">investigate-mode.md</a></td></tr><tr><td><h3><i class="fa-magnifying-glass-chart" style="color:$primary;">:magnifying-glass-chart:</i></h3></td><td><strong>Inspect Mode</strong></td><td>Audit a single wallet or coinbase height against 7 Patoshi / Satoshi attribution criteria, nonce sub-bands, ±50 neighbor RANSAC slopes, and spend discipline.</td><td><a href="services/inspect-mode.md">inspect-mode.md</a></td></tr><tr><td><h3><i class="fa-database" style="color:$primary;">:database:</i></h3></td><td><strong>Era Index Mode</strong></td><td>Build and query a local SQLite archive of immutable pre-BIP34 blocks (#0..#227,835) for offline RANSAC sibling discovery and zero-API neighbor lookups.</td><td><a href="services/era-index-mode.md">era-index-mode.md</a></td></tr></tbody></table>

## How the 5-Layer Forensic Architecture Works

Bitcoin blocks and transactions contain no hardware serial numbers, MAC addresses, or IP tags. Relying on a single heuristic leads to false merges on tribute-dusted Satoshi addresses or shared public mining pools. MinerDNA separates **mining hardware physics**, **block-template software**, **temporal/circadian rhythms**, and **on-chain cryptographic/graph flows** into five distinct layers before blending evidence under strict false-positive guardrails.

```mermaid
flowchart LR
    Targets["Wallets & block:height Targets"] --> L0["Layer 0: Patoshi Attribution (7 Criteria)"]
    Targets --> L1["Layer 1: Hardware, Nonces & RANSAC (5 Checks)"]
    Targets --> L2["Layer 2: Software & Templates (4 Checks)"]
    Targets --> L3["Layer 3: Timing, Clock & Circadian (3 Checks)"]
    Targets --> L4["Layer 4: Graph, ECDSA, Dormancy & Forks (6 Checks)"]

    L1 --> MS["Miner Score (11 Checks)"]
    L2 --> MS
    L3 --> MS
    L3 --> OS["On-Chain Score (7 Checks)"]
    L4 --> OS

    MS --> Blend["Decomposed Scorer + 5 Guardrails"]
    OS --> Blend
    L0 --> Blend
    Blend --> Out["Pairwise Verdicts, Clusters & Reports"]
```

## Explore Every Forensic Approach & Its Research

<table data-view="cards"><thead><tr><th></th><th></th><th></th><th data-hidden data-card-target data-type="content-ref"></th></tr></thead><tbody><tr><td><h3><i class="fa-fingerprint" style="color:$primary;">:fingerprint:</i></h3></td><td><strong>Layer 0: Patoshi Attribution</strong></td><td>Seven weighted Satoshi-era checks, OrganOfCorti sub-bands, Lerner clock rules, Whale Alert spend modifiers, and hard LSB caps.</td><td><a href="approaches/layer-0-patoshi-attribution.md">layer-0-patoshi-attribution.md</a></td></tr><tr><td><h3><i class="fa-microchip" style="color:$primary;">:microchip:</i></h3></td><td><strong>Layer 1: Hardware &amp; Nonces</strong></td><td>Bayesian Patoshi LSB tests, invariant nonce bitmasks, Z/P nibbles, 2009 CPU vs. 2010 GPU byte-order, extraNonce continuity, and RANSAC cohort expansion + RTC drift.</td><td><a href="approaches/layer-1-hardware-and-nonces.md">layer-1-hardware-and-nonces.md</a></td></tr><tr><td><h3><i class="fa-code" style="color:$primary;">:code:</i></h3></td><td><strong>Layer 2: Software &amp; Templates</strong></td><td>BIP9/BIP320 version rolling (disjoint mask exclusion), 33 pool signatures, AuxPoW tree geometry, non-minimal OP_PUSHDATA, unspent P2PK micro-forensics, and intra-block tx selection policy.</td><td><a href="approaches/layer-2-software-and-templates.md">layer-2-software-and-templates.md</a></td></tr><tr><td><h3><i class="fa-clock" style="color:$primary;">:clock:</i></h3></td><td><strong>Layer 3: Timing &amp; Circadian</strong></td><td>Multi-year era guards, two-sided neighbor-bracket PC clock skew (±360s NTP dead-zone), fast/slow reversals, 0–60s bursts, Rayleigh periodicity, and Mardia-Watson-Wheeler tests.</td><td><a href="approaches/layer-3-timing-and-circadian.md">layer-3-timing-and-circadian.md</a></td></tr><tr><td><h3><i class="fa-circle-nodes" style="color:$primary;">:circle-nodes:</i></h3></td><td><strong>Layer 4: On-Chain &amp; Forks</strong></td><td>Dust-filtered CIOH, 2–4 hop findNext2 peel chains, ECDSA DER r-collisions, dormant awakenings, tx habits, and 5-chain fork/airdrop reuse (BCH, BSV, XEC, CLAM, BTG).</td><td><a href="approaches/layer-4-onchain-and-cryptography.md">layer-4-onchain-and-cryptography.md</a></td></tr><tr><td><h3><i class="fa-book-open" style="color:$primary;">:book-open:</i></h3></td><td><strong>30 Research Citations</strong></td><td>Full bibliography mapping every published paper (Lerner, Meiklejohn, Kappos, Breitner, BitMEX, Oskarsdottir, Whale Alert &amp; more) to code.</td><td><a href="research/citations.md">research/citations.md</a></td></tr></tbody></table>

## Proven Live Mainnet Calibration & 77 Automated Tests

Across live Bitcoin, Bitcoin Cash, Bitcoin SV, and eCash mainnet infrastructure (`10` verified 2009–2012 wallets spanning `45` unique pairs and `7` distinct historical entities), MinerDNA achieved **10/10 accuracy** on ground-truth evaluation pairs and exact **7/7 entity cluster recovery** (`TP = 3`, `FP = 0`, `TN = 7`, `FN = 0`) while neutralizing **370+ unsolicited tribute-dust spam transactions** and blocking exchange deposit hubs automatically.

The codebase is continuously validated by **77 automated `pytest` tests** across 13 test modules (**75 fast offline unit/integration/UI tests** plus **2 live mainnet calibration tests**), covering all 18 analyzers, all 5 anti-false-positive guardrails (including the Single-Block / Zero-Tx Information Ceiling `≤ 62.0`), single-block/RTC-drift forensic paths, and the Web UI.

See [Live Mainnet Benchmarks & Case Studies](scoring-and-guardrails/mainnet-benchmarks.md) for the full empirical scorecard and test-suite breakdown.
