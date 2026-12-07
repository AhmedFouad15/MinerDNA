---
description: Four mining software and block-template checks covering BIP320 version rolling, 33 known pool tags, custom solo tags, AuxPoW, merged-mining OP_RETURN protocols, and block policy.
icon: code
---

# Layer 2: Mining Software & Block Templates

Layer 2 examines mining software configuration, pool infrastructure markers, merged-mining commitments, and block assembly habits (`category = "miner_software"` in `miner_forensics/analyzer.py`). Because software templates reflect pool or Stratum configuration rather than unique silicon, these checks excel at **separating distinct operations** and **identifying custom solo setups** while deliberately capping public-pool scores to avoid false positives.

---

## 1. Version Rolling (`version_rolling`)

**Score Range:** `12.0–85.0` · **Weight:** `0.30–1.80` · **Confidence:** `low` to `high` · **Spec:** BIP9 & BIP320 (Overt AsicBoost)

### How It Works

`extract_version_rolling` decomposes every mined block header `nVersion` into legacy pre-BIP9 (`< 0x20000000`) vs. BIP9+ (`≥ 0x20000000`), splitting rolled bits into standard **BIP320** (`version & 0x1FFFE000`) and rare **non-BIP320** bits (`rolled_bits & ~0x1FFFE000`), bitwise-OR'd across each wallet's blocks:

- Legacy vs. BIP9/AsicBoost mismatch → **`12.0`** (`wt 1.50`, `high`).
- Both legacy: differing version sets (e.g., `0x1` vs. `0x2`) → **`20.0`** (`wt 1.20`, `medium`); identical legacy version → **`56.0`** (`wt 0.35`, `low`).
- Both BIP9+ with non-BIP320 bits active: identical non-BIP320 mask → **`85.0`** (`wt 1.80`, `medium`); mismatched non-BIP320 bits → **`18.0`** (`wt 1.50`, `medium`).
- One rolling BIP320 vs. one static BIP9 → **`22.0`** (`wt 1.30`, `medium`); both static BIP9 → **`62.0`** (`wt 0.60`, `medium`); both standard BIP320 rolling → **`55.0`** (`wt 0.30`, `low`).

### Accuracy & Drawbacks

- Strong era and firmware regime separator; appropriately down-weighted (`0.30–0.35`) on universal defaults (`0x1` or standard BIP320).
- **Drawbacks:** BIP9 soft-fork activation bits (`bits 0..12`, e.g., SegWit/Taproot signaling) sit outside `0x1FFFE000`, so unrelated pools signaling the same soft fork can share identical `non_bip320_bits` and falsely trigger `85.0`; bitwise-OR bitmasks vary with sample size; firmware upgrades create divergence penalties.

---

## 2. Coinbase Structure & Pool Tags (`coinbase_structure`)

**Score Range:** `8.0–88.0` · **Weight:** `0.75–2.10` · **Confidence:** `medium` to `high`  
**Cited Research:** [Romiti, Judmayer, Zamyatin & Haslhofer (WEIS 2019)](../research/citations.md)

### How It Works

`parse_scriptsig` (`extractor.py`) decodes push tokens, printable ASCII runs (`≥ 3` chars), **33 known mining pool regexes** (`KNOWN_POOLS`, including Foundry USA, AntPool, ViaBTC, F2Pool, Braiins/Slush, BitMinter, DeepBit, BTC Guild, Solo CKPool, MARA, Luxor, OCEAN, etc.), AuxPoW magic (`0xfabe6d6d`), and coinbase tx defaults `(tx_version, tx_locktime, sequence)` + push-token count:

- Two different known pools → **`8.0`** (`wt 2.10`, `high`).
- Tagged public pool vs. untagged/solo wallet → **`14.0`** (`wt 1.70`, `high`).
- **Same public pool:** capped at **`66.0`** (`wt 1.20`, `medium`, if ASCII tag Jaccard `≥ 0.75` and AuxPoW matches) or **`52.0`** (`wt 1.00`, distinct worker sub-tags), and `scorer.py` automatically emits a **public-pool caveat** clarifying shared pool infrastructure ≠ unique physical device.
- **Custom non-pool ASCII tags:** Jaccard `≥ 0.60` → **`88.0`** (`wt 2.00`, `high`); disjoint custom tags → **`15.0`** (`wt 1.80`, `high`); one custom-tagged vs. untagged → **`20.0`** (`wt 1.50`, `medium`).
- **Both untagged:** Matching `(tx_version, tx_locktime, sequence)`, push-token count, and AuxPoW → **`64.0`** (`wt 0.75`, `medium`); different template → **`24.0`** (`wt 1.20`, `medium`).

### Accuracy & Drawbacks

- High precision for separating rival pools (`8.0`) and linking private/solo miners carrying rare custom ASCII tags (`88.0`).
- **Drawbacks:** Coinbase ASCII bytes are unauthenticated and spoofable; one farm splitting hashpower across two pools receives an `8.0` penalty; all untagged 2009–2010 stock `bitcoind` miners emit identical defaults (`64.0`).

---

## 3. Coinbase Outputs & Merged Mining (`coinbase_outputs`)

**Score Range:** `12.0–82.0` · **Weight:** `0.20–1.40` · **Confidence:** `low` to `high` · **Spec:** BIP141 SegWit & Sidechain Merged-Mining Commitments

### How It Works

`decode_op_returns` detects `witness_commitment` (`aa21a9ed`), `RSKBLOCK`, `syscoin`, `EXSAT`, `COREDAO`, `omni`, or raw 4-byte `OP_RETURN` prefixes alongside payout script types (`p2pk`, `p2pkh`, `p2sh`, `v0_p2wpkh`, `v0_p2wsh`, `v1_p2tr`). Strips universal `witness_commitment` first and computes Jaccard similarity over non-SegWit merged-mining protocols:

- Exact merged-mining match (`Jaccard = 1.0`) → **`82.0`** (`wt 1.40`, `medium`); partial overlap → **`48.0`** (`wt 1.00`); disjoint merged-mining stacks → **`12.0`** (`wt 1.40`, `high`).
- SegWit-only on both → neutral **`52.0`** (`wt 0.20`, `low`).
- Disjoint payout script types (`payout_a ∩ payout_b = ∅`) → **`20.0`** (`wt 1.00`, `medium`); compatible payout types → **`60.0`** (`wt 0.45`, `low`).

### Accuracy & Drawbacks

- Strong infrastructure separator across modern sidechain stacks and payout eras.
- **Drawbacks:** Pool-software level rather than ASIC-level (multiple independent pools merge-mine `RSKBLOCK` or `COREDAO`); enabling a new sidechain or upgrading payout addresses from `P2PKH` to `P2WPKH` triggers divergence; non-discriminating across 2009–2011 (all `P2PK`).

---

## 4. Block Construction Policy (`block_policy`)

**Score Range:** `28.0–62.0` · **Weight:** `0.20–0.65` · **Confidence:** `low`

### How It Works

Compares empty-block fraction (`tx_count ≤ 1`) and mean block weight utilization (`mean(min(1.0, weight / 4,000,000))`). Era gaps `> 1 year` score **`35.0`** (`wt 0.20`). Within overlapping eras (`≤ 1 year`), matching within `±15%` on both metrics scores **`62.0`** (`wt 0.50`, `low`); divergence scores **`28.0`** (`wt 0.65`, `low`).

### Accuracy & Drawbacks

- Intentionally MinerDNA's lightest software check (`low` confidence, `wt ≤ 0.65`).
- **Drawbacks:** Dominated by external network mempool demand (nearly empty blocks in 2009; `~99.8%` full blocks today), making unrelated miners match trivially; highly sensitive to a single empty block in small `2–3` block samples.
