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
- One rolling BIP320 vs. one static BIP9 → **`22.0`** (`wt 1.30`, `medium`); both static BIP9 → **`62.0`** (`wt 0.60`, `medium`); strictly disjoint BIP320 rolling masks across `≥ 4` blocks each → **`26.0`** (`wt 1.10`, `medium`); overlapping/standard BIP320 rolling → **`55.0`** (`wt 0.30`, `low`).

### Accuracy & Drawbacks

- Strong era and firmware regime separator; appropriately down-weighted (`0.30–0.35`) on universal defaults (`0x1` or standard BIP320).
- **Drawbacks:** BIP9 soft-fork activation bits (`bits 0..12`, e.g., SegWit/Taproot signaling) sit outside `0x1FFFE000`, so unrelated pools signaling the same soft fork can share identical `non_bip320_bits` and falsely trigger `85.0`; bitwise-OR bitmasks vary with sample size; firmware upgrades create divergence penalties.

---

## 2. Coinbase Structure & Pool Tags (`coinbase_structure`)

**Score Range:** `8.0–88.0` · **Weight:** `0.75–2.10` · **Confidence:** `medium` to `high`  
**Cited Research:** [Romiti, Judmayer, Zamyatin & Haslhofer (WEIS 2019)](../research/citations.md)

### How It Works

`parse_scriptsig` (`extractor.py`) decodes push tokens, printable ASCII runs (`≥ 3` chars), **33 known mining pool regexes** (`KNOWN_POOLS`, including Foundry USA, AntPool, ViaBTC, F2Pool, Braiins/Slush, BitMinter, DeepBit, BTC Guild, Solo CKPool, MARA, Luxor, OCEAN, etc.), full **AuxPoW merged-mining tree geometry** (`0xfabe6d6d` + 32B root + 4B `auxpow_merkle_size` + 4B `auxpow_merkle_nonce`), **non-minimal `OP_PUSHDATA` push encoding**, `extraNonce` byte offsets, **BIP141 SegWit non-zero witness reserved values**, and coinbase tx defaults `(tx_version, tx_locktime, sequence)` + push-token count:

- **Non-zero BIP141 witness reserved value** (deviating from standard `0x00 * 32`): identical custom marker → **`84.0`** (`wt 1.90`, `high`); distinct non-zero values → **`16.0`** (`wt 1.70`, `high`); custom non-zero vs. standard all-zero → **`20.0`** (`wt 1.40`, `medium`).
- Two different known pools → **`8.0`** (`wt 2.10`, `high`).
- Tagged public pool vs. untagged/solo wallet → **`14.0`** (`wt 1.70`, `high`).
- **Same public pool:** capped at **`66.0`** (`wt 1.20`, `medium`, if ASCII tag Jaccard `≥ 0.75` and AuxPoW matches) or **`52.0`** (`wt 1.00`, distinct worker sub-tags), and `scorer.py` automatically emits a **public-pool caveat** clarifying shared pool infrastructure ≠ unique physical device.
- **Custom non-pool ASCII tags:** Jaccard `≥ 0.60` → **`88.0`** (`wt 2.00`, `high`); disjoint custom tags → **`15.0`** (`wt 1.80`, `high`); one custom-tagged vs. untagged → **`20.0`** (`wt 1.50`, `medium`).
- **Both untagged:** Mismatched AuxPoW `(merkle_size, merkle_nonce)` geometry → **`16.0`** (`wt 1.60`, `high`); matching custom AuxPoW geometry (`merkle_size > 1` or `merkle_nonce ≠ 0`) → **`82.0`** (`wt 1.70`, `medium`); canonical vs. non-minimal `OP_PUSHDATA` mismatch → **`34.0`** (`wt 0.90`, `medium`); matching `(tx_version, tx_locktime, sequence)`, push-token count, and AuxPoW → **`64.0`** (`wt 0.75`, `medium`); different template → **`24.0`** (`wt 1.20`, `medium`).

### Accuracy & Drawbacks

- High precision for separating rival pools (`8.0`) and linking private/solo miners carrying rare custom ASCII tags (`88.0`).
- **Drawbacks:** Coinbase ASCII bytes are unauthenticated and spoofable; one farm splitting hashpower across two pools receives an `8.0` penalty; all untagged 2009–2010 stock `bitcoind` miners emit identical defaults (`64.0`).

---

## 3. Coinbase Outputs, Unspent P2PK Keys & Output Ordering (`coinbase_outputs`)

**Score Range:** `12.0–98.0` · **Weight:** `0.20–3.00` · **Confidence:** `low` to `high` · **Spec:** P2PK Key Encoding, BIP141 SegWit & Sidechain Merged-Mining Commitments

### How It Works

Inspects **unspent P2PK coinbase `scriptPubKey` outputs** directly (zero outgoing spends required!), coinbase output slot ordering (`payout>op_return:witness_commitment` vs. reversed), and `OP_RETURN` merged-mining protocols (`RSKBLOCK`, `syscoin`, `EXSAT`, `COREDAO`, `omni`, or raw 4-byte prefixes):

- **Zero-Spend Exact Unspent P2PK Public Key Reuse:** Identical raw 65B or 33B P2PK public key across two targets → **`98.0`** (`wt 3.00`, `high` cryptographic match).
- **Zero-Spend Unspent P2PK Format Mismatch:** `65B` uncompressed (`04...`) vs. `33B` compressed (`02/03...`, Bitcoin v0.6.0 boundary) → **`22.0`** (`wt 1.40`, `high`).
- Exact non-SegWit merged-mining match (`Jaccard = 1.0`) → **`82.0`** (`wt 1.40`, `medium`); partial overlap → **`48.0`** (`wt 1.00`); disjoint merged-mining stacks → **`12.0`** (`wt 1.40`, `high`).
- Divergent multi-output slot ordering (`output_order_signature`) → **`24.0`** (`wt 1.10`, `medium`); SegWit-only on both → neutral **`52.0`** (`wt 0.20`, `low`).
- Disjoint payout script types (`payout_a ∩ payout_b = ∅`) → **`20.0`** (`wt 1.00`, `medium`); compatible payout types → **`60.0`** (`wt 0.45`, `low`).

### Accuracy & Drawbacks

- Cryptographic-grade zero-spend match when custom miners reuse a hardcoded P2PK coinbase key; strong infrastructure separator across modern sidechain stacks, output orderings, and payout eras.
- **Drawbacks:** Pool-software level rather than ASIC-level for merged-mining tags; enabling a new sidechain or upgrading payout addresses from `P2PKH` to `P2WPKH` triggers divergence; standard 2009–2011 miners generated fresh uncompressed `P2PK` keys per block.

---

## 4. Intra-Block Transaction Policy & Template Ordering (`block_policy`)

**Score Range:** `16.0–84.0` · **Weight:** `0.20–1.50` · **Confidence:** `low` to `medium`

### How It Works

Era gaps `> 1 year` score **`35.0`** (`wt 0.20`). For non-empty target blocks (`tx_count ≥ 2`, `≤ 5` mined blocks per target), MinerDNA samples page 0 of block transactions (`/block/{hash}/txs`) via `extract_block_template_fingerprint` — extracting software/node fingerprints from **other users' transactions inside the block** even when the miner's wallet made **0 outgoing transactions**:

- **Transaction Ordering Rule (Spearman $\rho$ over fee-rate vs. block index):** Classifies `feerate_desc` (modern Bitcoin Core `0.13+`), legacy `priority_mixed` (`0.3.20–0.12` zero-fee priority area followed by fee-sorted tail), `non_feerate_or_permuted` (custom pool template or Covert AsicBoost Merkle permutation), or `uniform_feerate`.
- **Historical Soft-Cap Tiers & Zero-Fee Inclusion:** Classifies `cap_50kb`, `cap_250kb`, `cap_500kb`, `cap_750kb`, `cap_1mb`, `segwit_full`, and whether zero-fee transactions were admitted.
- **Rare Fee-Forfeiture Quirk (`coinbase_payout_sats < subsidy + sampled_fees`):** Matching underpaid/fee-forfeiture quirk → **`82.0`** (`wt 1.50`, `medium`); one forfeiting while the other claims normally → **`22.0`** (`wt 1.30`, `medium`).
- Matching rare ordering/soft-cap policies scores up to **`84.0`** (`wt 1.35`, `medium`), while divergent templates score down to **`16.0`**. Empty `1`-tx blocks fall back to empty-block rate and mean weight utilization (**`62.0`** / **`28.0`**, `low`).

### Accuracy & Drawbacks

- Breaks the `1-block / 0-tx` blind spot on non-empty blocks (2010–present) without requiring any wallet spends.
- **Drawbacks:** Empty 1-tx blocks (most 2009 blocks) have no intra-block transactions to sort and fall back to low-weight fullness; modern blocks overwhelmingly share standard Bitcoin Core `feerate_desc` ordering.
