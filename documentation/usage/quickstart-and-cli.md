---
description: Install MinerDNA, launch the interactive browser Web UI, run CLI investigations, or automate analyses via local HTTP endpoints.
icon: terminal
---

# Installation, Web Workspace & CLI

MinerDNA runs locally on Windows, macOS, and Linux with Python `3.10+`, requiring zero external paid API keys for standard mainnet Bitcoin, Bitcoin Cash, and Bitcoin SV forensic analysis.

## Quickstart

{% stepper %}
{% step %}
### Clone & Install

```bash
git clone https://github.com/AhmedFouad15/MinerDNA.git
cd MinerDNA
pip install -e .
```
{% endstep %}

{% step %}
### Launch the Interactive Web Workspace

Start the local web application and open `http://127.0.0.1:8765` in your browser:

```bash
python -m miner_forensics serve
```

From the browser UI you can switch cleanly between **Investigate Mode**, **Inspect Mode**, and **Era Index Mode**, toggle light/dark themes, interact with the bubble relationship graph, and export PDF, HTML, or JSON dossiers.
{% endstep %}

{% step %}
### Or Run Directly from the CLI

{% tabs %}
{% tab title="Investigate (Multi-Wallet)" %}
```bash
# Deep 18-check comparison across Satoshi Block 9, Block 10, and Hal Finney Block 78
python -m miner_forensics analyze \
  12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S \
  15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy \
  1AiBYt8XbsdyPAzerw6q18v44444bArMf \
  --deep --trace-hops 2 --neighbor-window 20 \
  --html report.html --pdf report.pdf --json report.json
```
{% endtab %}

{% tab title="Inspect (Single Target)" %}
```bash
# Audit a single address or coinbase block height against Layer 0 Patoshi checks
python -m miner_forensics inspect 12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S --deep
python -m miner_forensics inspect block:30178 --deep
```
{% endtab %}

{% tab title="Era Index (Offline Pre-BIP34)" %}
```bash
# Index an early block range into local SQLite and discover sibling blocks via RANSAC
python -m miner_forensics index-era --start-height 0 --end-height 2000
python -m miner_forensics index-era --discover-height 9 --window 50
```
{% endtab %}
{% endtabs %}
{% endstep %}
{% endstepper %}

## Local Web Server HTTP Endpoints (`minerdna serve`)

| Method & Path | Purpose |
| :--- | :--- |
| `GET /` · `/services` · `/investigate` · `/inspect` · `/era-index` | SPA Web UI routes (plus `/guide/investigate`, `/guide/inspect`, `/guide/era-index`) |
| `POST /api/analyze/start` | Starts an asynchronous Investigate job (`2..200` targets) returning `job_id` |
| `GET /api/analyze/status/<job_id>` | Polls real-time progress (`fetching` → `scoring` → `finalizing`), wallet/pair counts, and final report |
| `POST /api/analyze/cancel/<job_id>` | Safely cancels an in-flight analysis job |
| `POST /api/analyze` | Synchronous multi-wallet analysis endpoint |
| `POST /api/inspect` | Single-target Layer 0 Patoshi audit + block telemetry |
| `POST /api/import-wallets` | Parses uploaded `.xlsx` or `.json` watchlists (`2..200` targets) |
| `GET /api/era/status` · `POST /api/era/index` · `POST /api/era/discover` | Local pre-BIP34 SQLite archive status, batch ingestion, and RANSAC sibling discovery |
| `POST /api/export` | Generates downloadable standalone HTML, PDF, or JSON forensic reports |
