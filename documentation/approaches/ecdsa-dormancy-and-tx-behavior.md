---
description: Cryptographic ECDSA DER signature forensics, synchronized multi-year dormant cold-vault awakening detection, and outgoing wallet software behavior fingerprinting.
icon: key
---

# ECDSA Signatures, Dormant Awakening & Wallet Habits

These three Layer 4 checks inspect cryptographic signing traits, multi-year dormancy timing, and wallet software construction defaults across outgoing transactions.

---

## 1. ECDSA DER Signatures (`ecdsa_signatures`)

**Category:** `onchain_graph` *(Strong On-Chain ONLY when `score ≥ 90.0`)* · **Score Range:** `20.0–96.0` · **Weight:** `0.35–2.80` · **Confidence:** `low` to `high`  
**Cited Research:** [Breitner & Heninger (FC 2019)](../research/citations.md), [Kalodner et al. (USENIX Security 2020 / BlockSci)](../research/citations.md)

### How It Works

`parse_der_signature` and `extract_ecdsa_fingerprint` (`extractor.py`) decode outgoing `scriptSig` DER-encoded `(r, s)` ECDSA signatures, capturing normalized 256-bit `r` values, High-S rate (`s > SECP256K1_N / 2`), High-R rate (`r_len ≥ 33` or `r ≥ 2²⁵⁵`), DER lengths, non-strict DER padding, and pubkey format (`65B` uncompressed vs. `33B` compressed). Each wallet is profiled as:
- `legacy_openssl_high_s` (any `s > N/2`, pre-BIP62 OpenSSL era)
- `modern_low_r_grinder` (`≥ 3` sigs and `0` High-R, as in Bitcoin Core `v0.17+` Low-R grinding)
- `standard_low_s_non_grinding` (Low-S with `≥ 1` High-R)
- `small_sample_low_s`

**Pairwise Scoring:**
- **Exact ECDSA `r`-value collision (`unique_r_a ∩ unique_r_b ≠ ∅`):** **`96.0`** (`wt 2.80`, `high` — cryptographic-grade link; elevates as Strong On-Chain).
- **Both `legacy_openssl_high_s`:** **`72.0`** (`wt 0.90`, `medium` — software-era clue only, NOT Strong On-Chain).
- **Incompatible signing libraries** (`legacy_openssl_high_s` vs. `modern_low_r_grinder`, or `modern_low_r_grinder` vs. `standard_low_s_non_grinding`): **`20.0`** (`wt 1.15`, `medium`).
- **Compatible generic Low-S traits:** **`56.0`** (`wt 0.35`, `low`). Skipped (`N/A`) when `0` outgoing DER signatures are parsed.

### Accuracy & Drawbacks

- Near-certain mathematical specificity (`~2⁻¹²⁸` chance collision) on genuine `r`-value reuse, and reliable era separation (`20.0`) separating legacy OpenSSL spends from modern Low-R custody sweeps.
- **Drawbacks:** Parses `scriptSig` only (returns `N/A` on native SegWit `bc1q...` witness stacks and Taproot Schnorr); a non-grinding wallet with exactly `3` signatures has a `(1/2)³ = 12.5%` chance of being mislabeled `modern_low_r_grinder`; migrating a seed to newer software across years causes divergence (`20.0`); widespread defective RNGs (e.g., 2013 Android `SecureRandom` bug) caused `r`-collisions among unrelated victims.

---

## 2. Synchronized Dormant Awakening (`dormant_awakening`)

**Category:** `onchain_graph` *(Strong On-Chain when `score ≥ 75.0`)* · **Score Range:** `25.0–90.0` · **Weight:** `0.35–2.20` · **Confidence:** `low` to `high`  
**Cited Research:** [Le Calvez / Coin Metrics (2020)](../research/citations.md), [Whale Alert (2020)](../research/citations.md)

### How It Works

`_dormancy_profile` finds each wallet's earliest confirmed non-dust (`≥ 50,000 sats` or coinbase) incoming receipt and earliest confirmed outgoing spend. Requires **both** wallets to have sat untouched for `≥ 365 days` (`≥ 1 year`) prior to first spend (otherwise `N/A`). Measures block-height delta `wake_dh = |wake_height_a − wake_height_b|` and shared destination script types:

- **Within `≤ 6 blocks` (~1 hour):** **`90.0`** (`wt 2.20`, `high`).
- **Within `≤ 144 blocks` (~24 hours):** **`84.0`** with shared destination script types, else **`80.0`** (`wt 1.80`, `medium`).
- **Within `≤ 1,008 blocks` (~1 week) & `min_dormancy ≥ 2.0 years`:** **`68.0`** (`wt 1.10`, `low`).
- **More than `52,560 blocks` (> 1 year) apart:** **`25.0`** (`wt 0.70`, `low`).
- **Intermediate (`1,009..52,560` blocks apart):** **`45.0`** (`wt 0.35`, `low`).

### Accuracy & Drawbacks

- Exceptionally high precision for multi-year vaults awakening within `≤ 6` blocks: cleanly linked both the 17-year-dormant December 2009 Awakening siblings (`0` blocks apart in `#978,871` → overall `82.0`) and the 14.3-year-dormant 2011 80,000 BTC Whale pair (`5` blocks apart → overall `85.0`) without CIOH co-spending.
- **Drawbacks:** Major macro shocks (price spikes, exchange collapses, security disclosures, hard forks) can motivate unrelated dormant holders to move on the same day or week; staggered liquidations spaced across years score `25.0`; `max_txs` truncation can distort first receipt/spend height; applies only to spent long-dormant wallets.

---

## 3. Outgoing Transaction Software Behavior (`tx_behavior`)

**Category:** `onchain_graph` *(Supporting Habit — never Strong On-Chain)* · **Score Range:** `18.0–75.0` · **Weight:** `0.65` (fixed) · **Confidence:** `low`  
**Cited Research:** [Moser & Narayanan (FC 2022)](../research/citations.md), [Kalodner et al. (USENIX Security 2020 / BlockSci)](../research/citations.md), [Kappos et al. (USENIX Security 2022)](../research/citations.md)

### How It Works

Requires `≥ 2` outgoing non-coinbase transactions per wallet (otherwise `N/A`). Averages up to `7` wallet construction sub-scores (explicitly excluding UTC hour histograms to avoid double-counting `circadian_sleep`):
1. **Tx version overlap:** `70.0` if version sets intersect, else `25.0`.
2. **RBF signaling rate (`sequence < 0xFFFFFFFE`):** `max(15, 75 − 60|Δrbf|)`.
3. **Anti-fee-sniping locktime rate (`0 ≤ height − locktime ≤ 100`):** `max(15, 75 − 60|Δafs|)`.
4. **BIP69 canonical input/output sorting rate:** `max(20, 75 − 55|Δbip69|)`.
5. **Uncompressed `65B` vs. compressed `33B` pubkey rate:** `max(15, 75 − 55|Δuncomp|)`.
6. **Zero-fee tx rate:** `max(20, 72 − 50|Δzf|)`.
7. **Guarded change-position bias** (`≥ 5` guarded detections each): `76.0` for matching `always_first` (`≥ 90%`) or `always_last` (`≤ 10%`), `64.0` for both `randomized` (`25–75%`), `24.0` for fixed vs. randomized, `48.0` for mixed.

### Accuracy & Drawbacks

- Purely a low-weight software-class corroborator capped by `scorer.py` (`≤ 55.0` alone / `±5.0` nudge with hardware).
- **Drawbacks:** Millions of independent Bitcoin Core or Electrum users share identical defaults (`~70–75`); switching wallet apps across years causes divergence; BIP69 matches `50%` by luck on single 1-input/2-output txs; `scriptSig` pubkey check omits SegWit witnesses.
