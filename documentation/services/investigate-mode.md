---
description: Compare 2 to 200 Bitcoin addresses or mined blocks across 18 independent forensic checks to uncover shared miners, hardware rigs, and connected clusters.
icon: diagram-project
---

# Investigate Mode

**Investigate Mode** (`POST /api/analyze/start` · Web route `/investigate` · CLI `minerdna analyze`) is MinerDNA's flagship multi-wallet attribution workspace. Use it to determine whether multiple Bitcoin addresses or mined blocks belong to the same miner, hardware rig, or real-world entity—even when targets never co-spent funds on-chain or are buried under hundreds of unsolicited dust transactions.

{% include "../.gitbook/includes/analytical-disclaimer.md" %}

## What Investigate Mode Does

1. **Multi-Target Ingestion (`2..200` Targets):** Enter addresses or `block:<height>` tokens progressively into the collapsible entered-wallets dropdown, upload an Excel (`.xlsx`) or `.json` watchlist, or run built-in historical presets.
2. **Parallel 18-Check Pairwise Engine:** Runs all **18 pairwise forensic checks** across every unique pair (`N × (N − 1) / 2`), decomposing evidence into `miner_score` (7 hardware + 4 software checks) and `onchain_score` (7 on-chain graph, cryptographic, and behavioral checks).
3. **Interactive Relationship Graph & Clustering:** Groups pairs scoring above the cluster threshold (default `65.0/100`) into connected components rendered as a physics-driven SVG bubble network with per-entity inspection drawers and optional Arkham OSINT provenance links.
4. **Full Audit Exports:** Exports complete investigations as standalone clean **HTML**, publication-grade **PDF**, or machine-readable **JSON**.

## Step-by-Step Workflow

{% stepper %}
{% step %}
### Build or Import a Watchlist

Add `2` to `200` Bitcoin addresses (`1...`, `3...`, `bc1q...`, `bc1p...`) or direct coinbase height tokens (`block:<height>`) with optional custom labels. Previously entered entries stay neatly tucked inside the **Entered Wallets** dropdown inside the entry bar, or drag-and-drop an `.xlsx` / `.json` watchlist.
{% endstep %}

{% step %}
### Configure Depth & Guardrails

Choose whether to enable **Deep Analysis** (activates Neighbor RANSAC Cloud `±N` with Track-Level Cohort Expansion & RTC drift, 5-Chain Cross-Chain Fork/Airdrop checks across BCH/BSV/XEC/CLAM/BTG, and `2–4` hop bidirectional peel tracing), select **Trace Hops (`1..4`)**, and optionally enable **Arkham Entity Names (OSINT)** or local node endpoints under **Advanced Options**.
{% endstep %}

{% step %}
### Execute & Track Live Progress

Click **Analyze Wallets**. The async pipeline reports real-time progress across three phases (`Fetch Wallets` → `18 Forensic Checks` → `Build Report`) with elapsed time, estimated time remaining, and safe cancellation.
{% endstep %}

{% step %}
### Inspect Clusters, Pairwise Evidence & Export

Drag bubbles in the interactive relationship graph, click any bubble to open its entity dossier and Patoshi Layer 0 breakdown, click any cell in the **Pairwise Correlation Matrix** to inspect all 18 individual signal scores/weights/explanations, and export to PDF, HTML, or JSON.
{% endstep %}
{% endstepper %}

## Configurable Options & Defaults

<details>
<summary>Expand: All Investigate Mode Parameters & Advanced Node Options</summary>

| Option | Default | Range / Behavior | Forensic Impact |
| :--- | :--- | :--- | :--- |
| **Deep Analysis** | Enabled | Boolean | Enables Neighbor RANSAC Cloud (with cohort expansion & RTC drift), 5-Chain Fork/Airdrop checks (BCH/BSV/XEC/CLAM/BTG), and multi-hop tracing. |
| **Trace Hops** | `2` | `1`, `2`, `3`, `4` | Controls indirect non-hub, non-dust sweep/funding graph depth (`3–4` runs bidirectional meet-in-the-middle BFS). |
| **Neighbor Window (`±N`)** | `20` | `0..200` blocks | Surrounding pre-BIP34 blocks scanned per mined block for `neighbor_ransac_cloud`. Zero API cost if Local Era Index is populated. |
| **Max Mined Blocks** | `10` | `1..100` | Maximum coinbase blocks sampled evenly per wallet. |
| **Max Transactions** | `50` | `10..250+` | Transaction fetch window per address (oldest+newest legacy paging preserved when available). |
| **Cluster Threshold** | `65.0` | `0..100` | Minimum pairwise score required to draw a cluster edge and merge wallets into a connected component. |
| **Arkham OSINT** | Disabled | Optional API key | Labels wallets & clusters with exact source-wallet provenance; never alters correlation scores. |
| **Local Backends** | Public APIs | Era Index SQLite / Esplora / Electrum / Core RPC | Removes public rate limits and accelerates large watchlists. |

</details>

## Go Deeper Into the Forensic Methods

Explore every check that powers Investigate Mode along with its exact formulas, statistical precision, drawbacks, and academic citations:

<table data-view="cards"><thead><tr><th></th><th></th><th></th><th data-hidden data-card-target data-type="content-ref"></th></tr></thead><tbody><tr><td><h3><i class="fa-microchip" style="color:$primary;">:microchip:</i></h3></td><td><strong>Hardware &amp; Nonce Forensics (7 Checks)</strong></td><td>Nonce patterns, hex nibbles, CPU/GPU byte-order, extraNonce continuity, RANSAC clouds, clock skew, and inter-block timing.</td><td><a href="../approaches/layer-1-hardware-and-nonces.md">layer-1-hardware-and-nonces.md</a></td></tr><tr><td><h3><i class="fa-code" style="color:$primary;">:code:</i></h3></td><td><strong>Mining Software &amp; Templates (4 Checks)</strong></td><td>BIP9/BIP320 version rolling, 33 pool signatures, custom solo tags, merged-mining OP_RETURN outputs, and block policy.</td><td><a href="../approaches/layer-2-software-and-templates.md">layer-2-software-and-templates.md</a></td></tr><tr><td><h3><i class="fa-circle-nodes" style="color:$primary;">:circle-nodes:</i></h3></td><td><strong>On-Chain Graph &amp; Behavior (7 Checks)</strong></td><td>Dust-filtered CIOH, 2–4 hop peel chains, ECDSA DER signatures, dormant awakenings, 5-chain forks (BCH/BSV/XEC/CLAM/BTG), circadian sleep, and tx habits.</td><td><a href="../approaches/layer-4-onchain-and-cryptography.md">layer-4-onchain-and-cryptography.md</a></td></tr><tr><td><h3><i class="fa-shield-halved" style="color:$primary;">:shield-halved:</i></h3></td><td><strong>Composite Scoring &amp; 5 Guardrails</strong></td><td>How miner_score and onchain_score blend (55/45), habit caps, era-gap caps, Single-Block Ceiling (&le; 62.0), dust shields, and 77 automated tests.</td><td><a href="../scoring-and-guardrails/README.md">scoring-and-guardrails/README.md</a></td></tr></tbody></table>
