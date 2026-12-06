# Research Methodology & Literature Mapping

This document records the published blockchain archaeology, mining-forensics, and transaction-graph literature integrated into **MinerDNA**, together with exact heuristics, thresholds, and known limitations.

---

## 1. Research Questions

When evaluating Satoshi-era (2009–2010) Bitcoin wallets, the engine separates two distinct questions:

1. **Same Miner / Device Correlation:** Were two or more distinct wallets mined by the same physical machine, custom miner implementation, or pool/entity?
2. **Satoshi ("Patoshi") Attribution:** Do the blocks mined by a wallet match the empirically documented **Patoshi** signature (widely attributed to Satoshi Nakamoto), or do they come from a different early hobbyist miner (e.g., Hal Finney, Martti Malmi, early GPU/CPU users)?

---

## 2. Cited Literature & Exact Signals Implemented

### 2.1 Sergio Demian Lerner (2013, 2019, 2020) — Bitslog
- **Publications:**
  - *The Well Deserved Fortune of Satoshi Nakamoto, Bitcoin creator, Visionary and Genius* (Bitslog, 2013)
  - *The Return of the Deniers and the Revenge of Patoshi* (Bitslog, April 2019)
  - *A New Mystery in Patoshi Timestamps* (Bitslog, June 2020)
  - *The Patoshi Mining Machine* (Bitslog, August 2020)
- **Empirical Findings Used:**
  1. **Restricted Nonce LSB Band (`[0..9] ∪ [19..58]`):** 50 of 256 possible byte values (`19.53%` random probability). In `nonce_patterns` (`analyzer.py`) and `patoshi_nonce_lsb` (`patoshi.py`), exact binomial tail tests compute $p = P(X \ge k \mid n, \frac{50}{256})$.
  2. **Continuous `extraNonce` Linear Slopes (`extranonce_continuity`):** Pre-BIP34 coinbase `scriptSig` values increment monotonically without resetting between blocks, yielding implied CPU speed $\hat{H} = \frac{\Delta \text{extraNonce}}{\Delta t} \times 2^{32}$.
  3. **Active Height Boundary (`0..54,316`):** Lerner's initial core boundary was `36,288`, later extended to `54,316` (May 2010).
  4. **Zero Timestamp Inversions & 300-Second Minimum Delta (`patoshi.py`, `block_time_differences`):**
     - Patoshi blocks exhibit **0 timestamp inversions** ($t_n < t_{n-1}$) against each other, pointing to a single shared PC clock.
     - After bootstrap blocks (`height >= 500`), Patoshi inter-block deltas $\Delta t = t_n - t_{n-1}$ stay $\ge 300\text{s}$.

### 2.2 OrganOfCorti & TechMiX (2014) — *Neighborhood Pool Watch*
- **Contributions:**
  - Partitioned the Patoshi nonce LSB space into 5 distinct 10-value subbands (`B0: 0..9`, `B1: 19..28`, `B2: 29..38`, `B3: 39..48`, `B4: 49..58`) separated by the forbidden gap `GAP: 10..18` (`patoshi_lsb_subband()` in `extractor.py`).
  - Documented Patoshi's staged hashrate step-downs across 2009–2010 as other miners joined the network.

### 2.3 BitMEX Research (2018) — *"Satoshi's 1 Million Bitcoin"*
- **Contribution & Guardrail:**
  - Critically audited Lerner's `extraNonce` slope methodology, finding that while early 2009 attribution is very high-confidence (`<= 20,000`), late 2009–2010 (`> 20,000`, especially `36,289..54,316`) exhibits growing slope noise and overlap with other miners, revising high-confidence holdings to ~600k–700k BTC.
  - **Implemented in `patoshi.py` & `scorer.py`:** Blocks above `#20,000` trigger explicit BitMEX sensitivity caveats rather than uncritical high-confidence claims.

### 2.4 Whale Alert (2020) — *"The Satoshi Fortune"*
- **Contribution & Guardrail:**
  - Audited 22,503 Patoshi blocks (`0..54,316`, ~1,125,150 BTC) and separated **unspent/dormant coinbases** from rare documented early 2009 test sends (such as Block 9 spent at height `170` to Hal Finney).
  - **Implemented in `patoshi.py`:** `coinbase_spend_status` classifies wallets into `unspent`, `early_2009_test_spend` (`height <= 1,000`, no penalty), `spent_2009_2010`, or `spent_post_satoshi` (`> #54,316`, strong `-25` pt penalty against core Patoshi reserve).

### 2.5 Till Neudecker & Hannes Hartenstein (2019) and Sheng-Nan Li, Carlo Campajola & Claudio J. Tessone (2020)
- **Publications:**
  - Neudecker & Hartenstein (2019): *Short Paper: An Empirical Analysis of Blockchain Forks in Bitcoin*, FC 2019.
  - Li, Campajola & Tessone (2020): *Statistical detection of selfish mining in proof-of-work blockchain systems*, Scientific Reports / IEEE ICBC.
- **Empirical Findings Used:**
  - Ultra-short intervals (`0 <= Δt <= 60s`) between strictly consecutive blocks occur disproportionately when the **same miner** finds consecutive blocks with zero P2P propagation delay (`block_time_differences` in `analyzer.py`, guarded against conflating with Patoshi's 300s cooldown).

### 2.6 arXiv:2501.11091 (2025) — *"Bitcoin: A Non-Continuous Time System"*
- **Findings Used:**
  - Models discrepancies between miner-declared header timestamps, Median Time Past (MTP), clock drift, and negative inter-block time intervals ($\Delta t < 0$, historically ~2–3% across independent clocks).

### 2.7 Matteo Romiti, Aljosha Judmayer, Alexei Zamyatin & Bernhard Haslhofer (2019) — WEIS 2019 (`arXiv:1905.05999`)
- **Findings Used:**
  - Combines coinbase `scriptSig` pool tags with payout address clustering (`coinbase_structure` and `onchain_graph` pool-payout caveats).

### 2.8 Sarah Meiklejohn et al. (2013) — *"A Fistful of Bitcoins"* (ACM IMC 2013)
- **Findings Used:**
  - Formalized Common-Input-Ownership (CIOH) co-spending and sweep clustering (`onchain_graph`, paired with CoinJoin multi-party filtering).

---

## 3. Methodological Limitations (For Honest Research Interpretation)

1. **Probabilistic, not cryptographic proof:** Nonce LSB distributions and `extraNonce` slopes identify software/hardware behavior; a single block's Patoshi LSB match has a `50/256 ≈ 19.53%` random false-positive chance.
2. **Non-Patoshi early miners are distinguishable from Patoshi, not always from each other:** Two unrelated 2009 hobbyists running unmodified stock `bitcoind` weeks apart both have uniform nonces and reset `extraNonce` counters, so they may look similar on software defaults without proving they were the same physical PC.
3. **Header timestamps can be rolled:** In modern ASIC mining, timestamp rolling alters `Δt` intentionally; thus `block_time_differences` avoids over-interpreting moderate timestamp offsets in modern blocks.
