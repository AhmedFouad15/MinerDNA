---
description: Compare MinerDNA's three forensic services — Investigate Mode, Inspect Mode, and Era Index Mode — and choose where to dive deeper.
icon: layer-group
---

# Platform Services Overview

MinerDNA exposes three specialized forensic workspaces accessible through both the browser Web UI (`minerdna serve`) and the command-line interface (`minerdna`). Each service is tailored to a distinct investigative goal while sharing the same deterministic extraction, caching, and citation engine.

<table data-view="cards"><thead><tr><th></th><th></th><th></th><th data-hidden data-card-target data-type="content-ref"></th></tr></thead><tbody><tr><td><h3><i class="fa-diagram-project" style="color:$primary;">:diagram-project:</i></h3></td><td><strong>01 · Investigate Mode</strong></td><td>Multi-wallet entity attribution across 2–200 targets using all 18 pairwise forensic checks, interactive bubble clusters, and signed-off reports.</td><td><a href="investigate-mode.md">investigate-mode.md</a></td></tr><tr><td><h3><i class="fa-magnifying-glass-chart" style="color:$primary;">:magnifying-glass-chart:</i></h3></td><td><strong>02 · Inspect Mode</strong></td><td>Single-target Satoshi / Patoshi audit evaluating 7 attribution criteria, coinbase telemetry, and ±50 block RANSAC neighbor context.</td><td><a href="inspect-mode.md">inspect-mode.md</a></td></tr><tr><td><h3><i class="fa-database" style="color:$primary;">:database:</i></h3></td><td><strong>03 · Era Index Mode</strong></td><td>Local SQLite pre-BIP34 archive (#0..#227,835) for instant offline RANSAC sibling-block discovery and zero-API neighbor acceleration.</td><td><a href="era-index-mode.md">era-index-mode.md</a></td></tr></tbody></table>

## Choosing the Right Service

| Question You Want to Answer | Recommended Service | Primary Forensic Engine | Typical Input |
| :--- | :--- | :--- | :--- |
| "Were these 2 to 200 wallets mined or controlled by the **same miner or entity**?" | [**Investigate Mode**](investigate-mode.md) | 18 pairwise analyzers (`analyzer.py`) + two-track `scorer.py` + clustering | `2..200` addresses, `block:<height>`, `.xlsx` / `.json` watchlist |
| "Does this single 2009–2010 wallet or block match **Satoshi's Patoshi** signature?" | [**Inspect Mode**](inspect-mode.md) | 7 Patoshi attribution criteria (`patoshi.py`) + ±50 RANSAC context | `1` Bitcoin address or `block:<height>` |
| "What **other early blocks** were mined by the exact same CPU run, and how do I run pre-BIP34 scans offline?" | [**Era Index Mode**](era-index-mode.md) | Local SQLite store (`era_index.py`) + piecewise RANSAC (`context_cloud.py`) | Block height range `#0..#227,835` or query height |

## How the Three Services Work Together

```mermaid
flowchart TD
    Era["Era Index Mode (SQLite #0..#227,835)"] -. "Zero-API pre-BIP34 neighbor blocks" .-> Inv["Investigate Mode (2–200 Targets, 18 Checks)"]
    Era -. "Zero-API ±50 neighbor context" .-> Insp["Inspect Mode (1 Target, 7 Patoshi Criteria)"]
    Insp -- "Per-wallet Patoshi Layer 0 scores" --> Inv
    Era -- "Discovered sibling payout addresses" --> Inv
```

<details>
<summary>Quick Summary: Shared Infrastructure Across All Services</summary>

- **Address & Target Support:** Legacy P2PKH (`1...`), P2SH (`3...`), native SegWit (`bc1q...`), Taproot (`bc1p...`), raw P2PK coinbase outputs (automatically derived via RIPEMD-160), and direct coinbase height tokens (`block:<height>`).
- **Resilient Backends:** Automatic failover across public Esplora (`blockstream.info`, `mempool.space`), `blockchain.info` (oldest+newest legacy paging), Haskoin BCH, WhatsOnChain BSV, plus optional private Esplora, Electrum, or Bitcoin Core RPC nodes.
- **Persistent SQLite Cache:** `cache.sqlite` caches fetched blocks, address histories, and fork lookups so re-running analyses avoids repeated network overhead.
- **Read-Only OSINT Separation:** Optional Arkham Intelligence entity lookups label wallets and clusters with exact source-wallet provenance while never modifying mathematical correlation scores.

</details>
