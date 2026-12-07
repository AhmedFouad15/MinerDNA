---
description: Cross-chain hard-fork key reuse analysis on Bitcoin Cash (BCH) and Bitcoin SV (BSV) exposing shared Bitcoin private-key control.
icon: code-branch
---

# Cross-Chain Fork Key Reuse (BCH & BSV)

**Analyzer:** `analyze_crosschain_fork_reuse` (`miner_forensics/analyzer.py`, `miner_forensics/fork_checker.py`)  
**Category:** `onchain_graph` *(Strong On-Chain when `score ≥ 75.0`)* · **Score Range:** `78.0–96.0` · **Weight:** `1.80–3.00` · **Confidence:** `medium` to `high`  
**Cited Research:** [Harrigan et al. / TU Wien Cross-Chain Fork Reuse Studies (2021)](../research/citations.md), [Kalodner et al. (USENIX Security 2020 / BlockSci)](../research/citations.md)

## Plain-Language Explanation

When **Bitcoin Cash (BCH)** forked at block `#478,558` (August 2017) and **Bitcoin SV (BSV)** forked at block `#556,766` (November 2018), every pre-fork Bitcoin UTXO received matching balances controlled by the **exact same secp256k1 private keys**. Many early miners and whales maintained strict UTXO hygiene on Bitcoin mainnet—never co-spending their BTC wallets together—yet later swept their lower-value BCH or BSV fork coins in a single lazy consolidation transaction to sell them, inadvertently revealing cryptographic proof of shared ownership across their BTC wallets.

## Algorithm & Scoring Tiers

Opt-in check (`--cross-chain` or Deep Analysis) applying strictly to pre-fork legacy addresses (`1...` `P2PKH`/`P2PK` and `3...` `P2SH`):

- **BCH Ledger (`Haskoin` API):** Queries balance + CashAddr mapping and fetches up to `50` full transactions, filtering to heights `≥ 478,558` and ignoring dust outputs (`< 50,000 sats`). Extracts post-fork spending txids, co-input addresses, sweep destinations, and direct recipients.
- **BSV Ledger (`WhatsOnChain` API):** Fetches post-fork history (`≥ 556,766`), inspects up to `12` most recent post-fork transactions, filters dust receipts (`< 50,000 sats` in multi-output batches), and extracts spending txids and sweep destinations (`≥ 50,000 sats`).

| Cross-Chain Finding | Score | Weight | Confidence | Evidentiary Meaning |
| :--- | :--- | :--- | :--- | :--- |
| **Shared post-fork co-spend txid on BCH or BSV** | `96.0` | `3.00` | `high` | Cryptographic proof that one signer possessed both BTC private keys |
| **Shared BCH co-input address(es) across post-fork spends** | `92.0` | `2.80` | `high` | Strong transitive key-control link on BCH |
| **Shared post-fork sweep/consolidation sink on BCH or BSV** | `86.0` | `2.40` | `high` | Both wallets swept fork balances to the same destination |
| **Direct post-fork transfer on BCH or BSV** | `78.0` | `1.80` | `medium` | Direct value transfer between targets on a fork chain |
| Disabled, post-fork address (`bc1...`), or no overlap | `N/A` | `0.00` | `low` | Never penalizes unclaimed fork balances |

## Accuracy & Drawbacks

- **Accuracy:** Cryptographic-grade precision (`96.0`, `high`) whenever a shared post-fork co-spend occurs, because spending on BCH or BSV requires valid signatures from the identical BTC private keys.
- **Drawbacks:**
  - **Pre-August 2017 legacy addresses only:** Native SegWit (`bc1q...`) and Taproot (`bc1p...`) addresses did not exist at the BCH fork and are automatically skipped.
  - **Shared exchange deposit or splitter addresses:** Sending BCH/BSV to a reused public exchange deposit or coin-splitting service address can falsely trigger `shared_sweeps` (`86.0`).
  - **Third-party API rate limits & pagination limits:** Public Haskoin (`limit = 50`) and WhatsOnChain (`[:12]` recent txs) endpoints enforce rate limits (`HTTP 429`), which can cause silent false negatives on active addresses or during transient outages.
  - **Indirect BSV input inference:** Because WhatsOnChain's history endpoint does not inline input addresses without extra requests, `_fetch_bsv` infers an outgoing spend when the target address is absent from `vout` (excluding dust receipts), providing less granular input visibility than BCH's full transaction endpoint.
  - **Silent on unclaimed forks:** Dormant holders who never moved BCH or BSV yield `N/A`.
