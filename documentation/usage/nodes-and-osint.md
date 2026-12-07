---
description: Accelerate high-volume investigations with local Bitcoin Core RPC, Electrum, private Esplora, Era Index SQLite, and optional Arkham OSINT provenance.
icon: server
---

# Local Nodes, Backends & Arkham OSINT

By default, MinerDNA works out of the box over public mainnet endpoints with automatic multi-provider failover (`blockchain.info` oldest+newest legacy paging → `blockstream.info` → `mempool.space` → Haskoin BCH → WhatsOnChain BSV → live eCash/XEC Chronik protobuf API), persistent SQLite caching (`cache.sqlite`), and per-host token-bucket rate limiting (`HostRateLimiter`). Optional self-hosted endpoints (`MINERDNA_CLAM_API_URL`, `MINERDNA_BTG_API_URL`, `MINERDNA_AUXPOW_API_URL`) unlock CLAM (2014), Bitcoin Gold (2017), and AuxPoW sidechain queries when available.

For large watchlists (`10–200` targets) or bulk Era Index ingestion (`#0..#227,835`), pairing MinerDNA with local infrastructure removes external rate limits completely—`localhost` endpoints automatically bypass MinerDNA's outbound rate limiter.

## Supported Infrastructure Backends

| Backend | Configuration (Web UI / CLI) | Strengths |
| :--- | :--- | :--- |
| **Local Era Index SQLite** | `era_index.sqlite` (auto-detected or `--era-index-db`) | Instant zero-API pre-BIP34 neighbor blocks (`#0..#227,835`) for `neighbor_ransac_cloud` and Inspect Mode |
| **Private Esplora** | `--esplora-url http://127.0.0.1:3002/api` | Fast block + address tx history without public `HTTP 429` limits |
| **Electrum Server** | `--electrum-host 127.0.0.1 --electrum-port 50001` | Full scripthash transaction history (oldest + newest) without pagination caps |
| **Bitcoin Core RPC** | `--rpc-url http://user:pass@127.0.0.1:8332` | Fastest possible block-header & coinbase indexing (`minerdna index-era`) |

## Optional Arkham Intelligence Attribution (OSINT)

MinerDNA optionally integrates with Arkham Intelligence's official API (`https://api.arkm.com/intelligence/address/{address}`) whenever `ARKHAM_API_KEY` is configured in the server environment or pasted temporarily into the Web UI.

{% hint style="info" %}
**Strict Forensic Separation:** Arkham OSINT labels are **100% read-only metadata**. They NEVER alter `overall_score`, `miner_score`, `onchain_score`, `satoshi_score`, or cluster boundaries. Every entity label displays exact source-wallet provenance (showing which specific address in a cluster carried the tag) and flags a **CONFLICTING ENTITIES** warning if two distinct entity names appear within the same forensic cluster.
{% endhint %}

- Keys entered in the Web UI are used only for the current in-memory lookup and are never persisted to disk, logged, or echoed back into exported HTML/PDF/JSON reports.
- MinerDNA strictly respects API authentication and never scrapes or bypasses access controls.
