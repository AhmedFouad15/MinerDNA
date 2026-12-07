---
description: Build and query an offline local SQLite archive of immutable pre-BIP34 Bitcoin blocks (#0..#227,835) to discover sibling blocks and accelerate neighbor lookups.
icon: database
---

# Era Index Mode

**Era Index Mode** (`POST /api/era/index`, `POST /api/era/discover` · Web route `/era-index` · CLI `minerdna index-era`) builds and queries a thread-safe local SQLite archive (`era_index.sqlite`) of early Bitcoin blocks mined before BIP34 height encoding activated at block `#227,836` (March 2013).

Use Era Index Mode for two core workflows:
1. **Offline Sibling-Block Discovery:** Given a single block height (e.g., `#9`, `#30,178`, or any 2009–2012 coinbase), recover every neighboring block lying on the exact same continuous CPU/rig `extraNonce` RANSAC slope—revealing co-mined sibling addresses you did not even know existed.
2. **Zero-API Pipeline Acceleration:** Once a historical height range is indexed locally, **Investigate Mode** and **Inspect Mode** automatically read neighbor blocks directly from SQLite in milliseconds with zero external API requests or `HTTP 429` rate limits.

## How Era Index Works

{% stepper %}
{% step %}
### Resumable Pre-BIP34 Ingestion (`#0 .. #227,835`)

Fetches block headers and coinbase transactions in resumable batches (up to `500` blocks per Web UI click, or full multi-year ranges via CLI `minerdna index-era`), automatically skipping any heights already persisted in `era_blocks`.
{% endstep %}

{% step %}
### Native ScriptSig & P2PK Extraction

Decodes legacy coinbase push tokens (including `OP_1..OP_16` small integers) into unsigned numeric `extra_nonce_int`, computes `patoshi_lsb` flags, and natively derives standard `1...` Base58Check addresses from raw 65-byte/33-byte `P2PK` coinbase outputs via `RIPEMD160(SHA256(pubkey))`.
{% endstep %}

{% step %}
### Offline Piecewise RANSAC Sibling Discovery

Queries a configurable window (`±10 .. ±1,000` blocks) around any target height strictly from SQLite, runs `fit_ransac_extranonce_tracks`, and outputs every matching sibling block height, derived payout address, track inlier count, `R²`, and implied device hashrate (`MH/s`).
{% endstep %}
{% endstepper %}

## Technical Architecture Details

<details>
<summary>Expand: SQLite Schema (era_blocks) & Pipeline Integration</summary>

Each immutable pre-BIP34 block row in `era_index.sqlite` (`miner_forensics/era_index.py`) is keyed on `height INTEGER PRIMARY KEY` and persists:
- **Header fields:** `block_hash`, `version`, `timestamp`, `mediantime`, `prev_block_timestamp`, `next_block_timestamp` (two-sided bracket reference for PC clock skew), `nonce`, `bits`, `difficulty`, `tx_count`, `size`, `weight`, `merkle_root`, `previousblockhash`.
- **Decoded coinbase & micro-forensic fields:** `extra_nonce_int`, `extra_nonce_hex`, `extra_nonce_len`, `payout_address`, `coinbase_pubkey_hex`, `coinbase_pubkey_format` (`65B` vs. `33B`), `coinbase_tag`, `patoshi_lsb`, AuxPoW tree geometry `(merkle_size, merkle_nonce)`, non-minimal `OP_PUSHDATA` flags, BIP141 witness reserved value, and `block_template` (intra-block tx selection & ordering telemetry).
- **Full record cache:** `block_record_json` (instant deserialization into `BlockRecord` for `BitcoinFetcher`, powering offline Track-Level Cohort Expansion and Theil-Sen RTC crystal-drift extrapolation).

Because blocks `#0 .. #227,835` are deeply confirmed and permanently immutable, rows never expire or go stale. When `era_index.sqlite` exists in the project root (or a custom path is supplied under Advanced Options), `BitcoinFetcher` queries SQLite first for all neighbor-cloud requests and falls back to live APIs only for unindexed gaps.

</details>

<details>
<summary>Expand: Practical Constraints & Bulk Indexing Tips</summary>

- **Pre-BIP34 Scope Only:** Numeric `extraNonce` slopes exist only prior to BIP34 (`#227,836`); Stratum pools post-2013 use worker-partitioned binary slots.
- **Bulk Sync via CLI / Local Node:** Indexing all `227,836` early blocks over public Esplora APIs hits rate limits; pair `minerdna index-era` with a local Bitcoin Core RPC or Esplora node for high-speed ingestion (`localhost` bypasses MinerDNA's outbound token-bucket limiter automatically).
- **Short Runs (`< 4` Blocks):** Miners who rebooted their client after every 1–2 blocks cannot form a `≥ 4`-inlier linear track.

</details>

## Go Deeper

<table data-view="cards"><thead><tr><th></th><th></th><th></th><th data-hidden data-card-target data-type="content-ref"></th></tr></thead><tbody><tr><td><h3><i class="fa-chart-line" style="color:$primary;">:chart-line:</i></h3></td><td><strong>RANSAC Track Mathematics</strong></td><td>Full explanation of anchor selection, residual tolerance, reboot splitting, and R² validation in context_cloud.py.</td><td><a href="../approaches/extranonce-and-ransac.md">extranonce-and-ransac.md</a></td></tr><tr><td><h3><i class="fa-server" style="color:$primary;">:server:</i></h3></td><td><strong>Local Nodes &amp; Backends</strong></td><td>Configure Bitcoin Core RPC, Electrum, or private Esplora alongside Era Index for maximum throughput.</td><td><a href="../usage/nodes-and-osint.md">nodes-and-osint.md</a></td></tr></tbody></table>
