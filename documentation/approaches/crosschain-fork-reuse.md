---
description: Cross-chain hard-fork and airdrop key reuse analysis across BCH, BSV, eCash (XEC), May 2014 CLAM, and Bitcoin Gold (BTG) exposing shared Bitcoin private-key control.
icon: code-branch
---

# Cross-Chain Fork & Airdrop Key Reuse (BCH / BSV / XEC / CLAM / BTG)

**Analyzer:** `analyze_crosschain_fork_reuse` (`miner_forensics/analyzer.py`, `miner_forensics/fork_checker.py`)  
**Category:** `onchain_graph` *(Strong On-Chain when `score ≥ 75.0`)* · **Score Range:** `78.0–96.0` · **Weight:** `1.80–3.00` · **Confidence:** `medium` to `high`  
**Cited Research:** [Harrigan et al. / TU Wien Cross-Chain Fork Reuse Studies (2021)](../research/citations.md), [Kalodner et al. (USENIX Security 2020 / BlockSci)](../research/citations.md)

## Plain-Language Explanation

When **Bitcoin Cash (BCH)** forked at `#478,558` (Aug 2017), **Bitcoin Gold (BTG)** at `#491,407` (Oct 2017), **Bitcoin SV (BSV)** at `#556,766` (Nov 2018), **eCash (XEC)** at `#661,648` (Nov 2020), and earlier during the **May 2014 CLAM airdrop** (snapshotting all non-dust BTC UTXOs at `#300,377`), every legacy Bitcoin key received matching balances controlled by the **exact same secp256k1 private keys**. Many early 1-block miners left their Bitcoin mainnet coinbases **100% unspent**, yet consolidated their lower-value fork or CLAM coins in a single sweep—exposing cryptographic proof of shared key ownership across their BTC wallets.

## Algorithm & Scoring Tiers

Opt-in check (`--cross-chain` or Deep Analysis) applying strictly to pre-fork legacy addresses (`1...` `P2PKH`/`P2PK` and `3...` `P2SH`):

- **BCH Ledger (`Haskoin` API):** Queries balance + CashAddr mapping and fetches up to `50` full transactions (`≥ 478,558`), filtering dust (`< 50,000 sats`).
- **BSV Ledger (`WhatsOnChain` API):** Fetches post-fork history (`≥ 556,766`), inspects up to `12` recent post-fork transactions, filters dust receipts, and extracts spend txids and sweep destinations.
- **eCash / XEC Ledger (`chronik.e.cash` live protobuf):** Decodes Chronik `TxHistoryPage` wire frames in pure stdlib Python (`decode_chronik_xec_history`) for post-fork (`≥ 661,648`) co-spends, co-inputs, and sweeps (`404` responses cached cleanly with graceful fallback).
- **CLAM (2014 Airdrop) & BTG Companion Derivation + Optional Queries:** Deterministically derives each legacy key's exact CLAM (`0x89` `x...`) and BTG (`0x26` `G...` / `0x17` `A...`) companion addresses (`derived_addresses`) and queries live CLAM / BTG / AuxPoW child-chain endpoints whenever configured via `MINERDNA_CLAM_API_KEY`, `MINERDNA_CLAM_API_URL`, `MINERDNA_BTG_API_URL`, or `MINERDNA_AUXPOW_API_URL`.

| Cross-Chain Finding | Score | Weight | Confidence | Evidentiary Meaning |
| :--- | :--- | :--- | :--- | :--- |
| **Shared post-fork/airdrop co-spend txid (BCH/BSV/XEC/CLAM/BTG)** | `96.0` | `3.00` | `high` | Cryptographic proof that one signer possessed both BTC private keys |
| **Shared co-input address(es) (BCH/XEC/CLAM/BTG)** | `92.0` | `2.80` | `high` | Strong transitive key-control link across fork/airdrop spends |
| **Shared consolidation sweep sink (any of the 5 chains)** | `86.0` | `2.40` | `high` | Both wallets swept fork/airdrop balances to the same destination |
| **Direct post-fork/airdrop transfer (BCH/BSV/XEC/CLAM)** | `78.0` | `1.80` | `medium` | Direct value transfer between targets on a fork/airdrop ledger |
| Disabled, post-fork address (`bc1...`), or no overlap | `N/A` | `0.00` | `low` | Never penalizes unclaimed fork balances |

## Accuracy & Drawbacks

- **Accuracy:** Cryptographic-grade precision (`96.0`, `high`) whenever a shared post-fork or CLAM airdrop co-spend occurs, because spending requires valid signatures from the identical BTC private keys.
- **Drawbacks:**
  - **Pre-August 2017 legacy addresses only:** Native SegWit (`bc1q...`) and Taproot (`bc1p...`) addresses are automatically skipped.
  - **Shared exchange deposit or splitter addresses:** Sweeping fork coins to a reused public exchange deposit or splitter address can mimic `shared_sweeps` (`86.0`).
  - **Third-party API rate limits & optional endpoints:** Public Haskoin/WhatsOnChain/Chronik endpoints enforce rate limits (`HTTP 429`), and live CLAM/BTG queries require optional user-configured endpoints/API keys; secondary lookup failures degrade silently without breaking primary BCH/BSV checks.
  - **Silent on unclaimed forks:** Dormant holders who never claimed fork or airdrop coins yield `N/A`.
