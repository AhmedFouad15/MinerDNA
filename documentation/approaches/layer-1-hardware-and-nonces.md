---
description: Five hardware and Proof-of-Work header forensics checks linking physical mining devices even when coins have never moved on-chain.
icon: microchip
---

# Layer 1: Hardware, Nonce & ExtraNonce Forensics

Layer 1 inspects immutable Proof-of-Work artifacts stamped directly into Bitcoin block headers and pre-BIP34 coinbase `scriptSig` fields at mining time. Because these signals originate from physical CPU/GPU nonce loops and RAM counters rather than transaction spending, they can link two wallets **even when neither wallet has ever broadcast an outgoing transaction**.

<table data-view="cards"><thead><tr><th></th><th></th><th></th><th data-hidden data-card-target data-type="content-ref"></th></tr></thead><tbody><tr><td><h3><i class="fa-wave-square" style="color:$primary;">:wave-square:</i></h3></td><td><strong>Nonce Patterns &amp; Hex Nibbles</strong></td><td>Patoshi LSB binomial tests, OrganOfCorti sub-bands, 2-sample KS uniformity, and Oskarsdottir &amp; Mallett Z/P nibble anomalies.</td><td><a href="nonce-patterns-and-nibbles.md">nonce-patterns-and-nibbles.md</a></td></tr><tr><td><h3><i class="fa-computer" style="color:$primary;">:computer:</i></h3></td><td><strong>Hardware Generation (CPU vs. GPU)</strong></td><td>Classifies 2009 host-LE CPUs (MSB &lt; 16), 2010 ByteReverse GPUs (LSB &lt; 16), reverse/split-range scans, and MH/s turnover.</td><td><a href="hardware-generation.md">hardware-generation.md</a></td></tr><tr><td><h3><i class="fa-chart-line" style="color:$primary;">:chart-line:</i></h3></td><td><strong>ExtraNonce Continuity &amp; RANSAC</strong></td><td>Interleaved pre-BIP34 linear RAM counter slopes, post-BIP34 Stratum slots, and neighboring-block RANSAC linking 1-block wallets.</td><td><a href="extranonce-and-ransac.md">extranonce-and-ransac.md</a></td></tr></tbody></table>

## Summary of Layer 1 Analyzers

| Analyzer ID | Primary Era | Max Weight | Best Used For | Core Citations |
| :--- | :--- | :--- | :--- | :--- |
| `nonce_patterns` | 2009–2010 (`< #50k`) & multi-block biased hardware | `2.40` | Bayesian Patoshi LRs, OrganOfCorti sub-bands, and invariant fixed nonce bitmasks | [Lerner 2013/2019; OrganOfCorti 2014](../research/citations.md) |
| `nonce_nibbles` | 2009–2011 (`≥ 4` blocks/wallet) | `1.40` | Detecting penultimate-zero (Z) and first-nibble (P) hardware quirks | [Oskarsdottir & Mallett 2021](../research/citations.md) |
| `hardware_generation` | 2009–2013 CPU/GPU transition & modern contrast | `1.35` | Ruling out incompatible hardware eras & endianness flips | [2010 GPU Pioneers; Lerner 2020](../research/citations.md) |
| `extranonce_continuity` | Pre-BIP34 (`< #227,836`) & Stratum slot widths | `2.60` | Proving uninterrupted single-process RAM counter runs | [Lerner 2013/2020; BitMEX 2018](../research/citations.md) |
| `neighbor_ransac_cloud` | Pre-BIP34 (`< #227,836`) via `±N` or Era Index | `2.40` | Linking 1-block early wallets onto RANSAC tracks, Track-Level Cohort Expansion (`N=1 → N=20+`), and Theil-Sen RTC crystal-drift linking across reboots | [Lerner 2013; OrganOfCorti 2014; BitMEX 2018](../research/citations.md) |
