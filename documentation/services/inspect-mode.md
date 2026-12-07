---
description: Audit a single Bitcoin wallet or mined block height against 7 Satoshi / Patoshi attribution criteria, header signatures, and sampled coinbase telemetry.
icon: magnifying-glass-chart
---

# Inspect Mode

**Inspect Mode** (`POST /api/inspect` · Web route `/inspect` · CLI `minerdna inspect`) performs a deep single-target forensic audit on one Bitcoin address or one coinbase block height (`block:<height>`). Its primary goal is to determine whether an early-era wallet or mined block matches **Satoshi Nakamoto's Patoshi miner fingerprint**—and to audit low-level block header, coinbase, and spending telemetry.

{% include "../.gitbook/includes/analytical-disclaimer.md" %}

## What Inspect Mode Evaluates

- **Layer 0 Satoshi / Patoshi Attribution (`patoshi.py`):** Evaluates 7 structured criteria (`mined_blocks_present`, `patoshi_height_window`, `patoshi_nonce_lsb`, `zero_timestamp_inversions`, `patoshi_300s_gap_rule`, `coinbase_spend_status`, and `legacy_coinbase_template`), returning `PASS`, `FAIL`, or `INFO` evidence per check plus hard disqualification caps and BitMEX `#20,000` caveats.
- **OrganOfCorti & TechMiX Sub-Band Decomposition:** Breaks every sampled nonce LSB across `B0 (0..9)`, forbidden `GAP (10..18)`, `B1 (19..28)`, `B2 (29..38)`, `B3 (39..48)`, `B4 (49..58)`, and `OUT (59..255)`.
- **Hardware & Endianness Profile:** Summarizes host little-endian CPU vs. ByteReverse GPU scan bounds, Z/P nibble rates, block header versions, and BIP320 rolling masks.
- **Deep Neighbor Context (`±50` Blocks):** When **Deep Inspection** is enabled, scans `±50` surrounding pre-BIP34 blocks (or queries your local Era Index SQLite) to check whether even a 1-block target sits on a continuous linear `extraNonce` RANSAC slope.
- **Per-Block Telemetry & Exports:** Displays a block-by-block table (`Height`, `Timestamp`, `Nonce Hex`, `LSB & Sub-band`, `ExtraNonce`, `Pool / Tags`, `Payout`) with optional Arkham OSINT attribution and exports to **PDF** or **JSON**.

## Classification Outputs

| Patoshi Score | Classification | Practical Interpretation |
| :--- | :--- | :--- |
| **`72.0 – 100.0`** | **Likely Patoshi (Satoshi)** | Consistent with Patoshi's restricted LSB set, timing invariants, active height window (`#0..#54,316`), and spend discipline. |
| **`52.0 – 71.9`** | **Possible Patoshi (Inconclusive / Noisy Window)** | Mixed indicators or single-block late-2009 target (`> #20,000`) where hobbyist overlap is non-trivial. |
| **`0.0 – 51.9`** | **Satoshi-Era Non-Patoshi Miner** | Mined during 2009–2010 but fails Patoshi LSB, timing, or post-Satoshi spend rules (e.g., Hal Finney Block `#78` or Dec 2009 Block `#30,178`). |
| **`0.0` (High)** | **Post-Satoshi Era (Not Patoshi)** | All mined blocks start after Patoshi cessation (`> #54,316`, May 2010). |
| **`N/A`** | **No Direct Mined Blocks** | Wallet has zero coinbase rewards; Patoshi header checks do not apply. |

<details>
<summary>Real-World Example: Resolving the December 2009 Block #30,178 Controversy</summary>

When 50 BTC from Block `#30,178` (`16pLdM4yWFkW4XSGJv5RT9HzL7J8bUapjM`, Dec 18, 2009) moved after 17 years of dormancy, public screenshots briefly mislabeled it as Satoshi Nakamoto because its nonce LSB happened to be `53` (inside `[19..58]`).

Inspect Mode immediately scored it **`35.0/100` (`Satoshi-Era Non-Patoshi Miner`)** by catching two disqualifying facts:
1. Its parent-block delta was **`121s`**, violating Lerner's `≥ 300s` floor (`patoshi_300s_gap_rule = FAIL`).
2. Its coinbase moved after `#54,316` (`coinbase_spend_status = spent_post_satoshi`, triggering Whale Alert's `-25.0` modifier).

</details>

## Go Deeper

<table data-view="cards"><thead><tr><th></th><th></th><th></th><th data-hidden data-card-target data-type="content-ref"></th></tr></thead><tbody><tr><td><h3><i class="fa-fingerprint" style="color:$primary;">:fingerprint:</i></h3></td><td><strong>Layer 0: All 7 Patoshi Criteria</strong></td><td>Inspect exact weights, hard LSB caps (&le; 28 / &le; 48), BitMEX #20,000 caveats, and literature references behind Inspect Mode.</td><td><a href="../approaches/layer-0-patoshi-attribution.md">layer-0-patoshi-attribution.md</a></td></tr><tr><td><h3><i class="fa-chart-line" style="color:$primary;">:chart-line:</i></h3></td><td><strong>ExtraNonce &amp; RANSAC Context</strong></td><td>Learn how ±50 surrounding blocks confirm single-block slope membership for both Patoshi and non-Patoshi miners.</td><td><a href="../approaches/extranonce-and-ransac.md">extranonce-and-ransac.md</a></td></tr></tbody></table>
