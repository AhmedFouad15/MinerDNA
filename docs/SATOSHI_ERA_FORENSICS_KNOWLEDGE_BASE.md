# MinerDNA: Satoshi-Era Bitcoin Forensics Knowledge Base

**Scope:** Architecture and research methodology powering **MinerDNA** (`miner_forensics`), covering **6 forensic layers and 16 distinct analytical approaches** for testing two research questions on 2009–2010 Bitcoin wallets (~200-transaction histories):

1. **Same Miner / Entity Attribution:** Were two or more distinct wallets mined by the same physical machine, custom mining client, or wallet controller?
2. **Satoshi ("Patoshi") vs. Non-Patoshi Attribution:** Do the mined blocks come from **Patoshi** (widely attributed to Satoshi Nakamoto) or from a different early hobbyist/GPU miner (e.g., Hal Finney, Martti Malmi, Laszlo Hanyecz, ArtForz, or an unnamed 2009–2010 miner)?

---

## 1. Executive Overview & Hypothesis Separation

In Satoshi-era blockchain archaeology, conflating distinct forensic questions causes false conclusions. Every experiment must explicitly separate three hypotheses:

| Hypothesis | Question Being Tested | Primary Evidence Layers |
| :--- | :--- | :--- |
| **H1 — Same Physical Device** | Did the same running machine or miner process mine both wallets' blocks? | Pre-BIP34 `extraNonce` slopes, zero cross-wallet timestamp inversions, custom nonce LSB limits |
| **H2 — Same Entity / Controller** | Does one human or entity control the private keys behind both wallets? | CIOH co-spends, sweeps, synchronized dormant awakenings, ECDSA signing quirks, BCH/BSV fork reuse |
| **H3 — Satoshi ("Patoshi")** | Were blocks mined by Patoshi rather than another 2009–2010 miner? | Heights `0..54,316`, nonce LSB `[0..9] ∪ [19..58]` with `10..18` gap, zero inversions, `≥ 300s` floor |

> [!IMPORTANT]
> <strong>H2 does not imply H1, and H1 does not automatically imply H3.</strong> An early hobbyist who restarted <code>bitcoind</code> or used a second PC can still control multiple wallets linked by H2, while another miner active in February 2009 (such as Block 3,654) satisfies the 2009 era check without matching H3 (Patoshi).

---

## 2. Bitcoin v0.1.0–v0.3.x Mining & Wallet Internals (`src/main.cpp`)

Understanding why Satoshi-era fingerprints exist requires inspecting Satoshi's original C++ code (`src/main.cpp`, `BitcoinMiner()` and `CreateTransaction()`).

### 2.1 `BitcoinMiner()` Loop Mechanics (Why `bnExtraNonce` Exposes PC Speed)

In Bitcoin v0.1.0 through early v0.3.x:

```cpp
CBigNum bnExtraNonce = 0; // Initialized OUTSIDE the main while (fGenerateBitcoins) loop
while (fGenerateBitcoins)
{
    // Grab pindexPrev, nBits, assemble coinbase txNew
    txNew.vin[0].prevout.SetNull();
    txNew.vin[0].scriptSig << nBits << ++bnExtraNonce;

    unsigned int nTransactionsUpdatedLast = nTransactionsUpdated;
    int64 nStart = GetTime();
    // Inner hash loop scans 32-bit nNonce (0 .. 0xffffffff, or thread sub-ranges)
    // Restarts outer loop (incrementing bnExtraNonce) when:
    //   1) 32-bit nNonce wraps around (~4.29 billion hashes)
    //   2) nTransactionsUpdated != nTransactionsUpdatedLast (new mempool tx)
    //   3) pindexBest changes (another miner found a block)
    //   4) GetTime() - nStart > interval (periodic refresh)
}
```

Three forensic consequences follow directly from this code:

1. **`bnExtraNonce` did not reset between blocks** until the client was restarted (or rebooted). Each outer-loop restart stepped `++bnExtraNonce` by `1`, turning `extraNonce` into a monotonic counter of work templates.
2. **Every mined block generated a fresh P2PK public key** (`key.MakeNewKey()`), meaning one miner's blocks paid to **completely different addresses** (`1...` when Base58-encoded).
3. **`nBits` (`0x1d00ffff`, compact `ffff001d`) preceded `bnExtraNonce`** in coinbase `scriptSig` prior to BIP 34 activation at block `#227,836`. Thus Block 9's `scriptSig` is `04ffff001d 0134` (`extraNonce = 0x34 = 52`), whereas modern blocks begin with the BIP 34 height.

### 2.2 Early Wallet Construction (`CreateTransaction` & `SelectCoins`)

When early users spent coins, Bitcoin v0.1–v0.3 used:

- **`SelectCoins` Knapsack Solver** to pick UTXOs + **uncompressed 65-byte ECDSA public keys (`04 || x || y`)**.
- **P2PK (`<pubkey> OP_CHECKSIG`)** outputs for mining rewards, while early peer-to-peer sends often used **P2PKH** (`OP_DUP OP_HASH160 ...`). Blockstream/Esplora APIs do not index P2PK coinbase outputs under derived `1...` addresses, so `blockchain.info/rawaddr` must be queried for legacy `1...` addresses.
- **No BIP 69 sorting**, **`nLockTime = 0`**, **High-S or un-normalized ECDSA signatures**, and **no Low-R grinding** (~50% 72-byte and ~50% 71/73-byte DER signatures depending on MSB padding).

---

## 3. Deep Dive: All 6 Forensic Layers & 16 Analytical Approaches

### Layer 1 — Block Header & Nonce Forensics

#### Approach 1: Patoshi Nonce LSB Band, 5 Subranges & Forbidden `[10..18]` Gap
- **Key Researchers:** Sergio Demian Lerner (*Bitslog*, 2013, 2019, 2020); OrganOfCorti & TechMiX (*Neighborhood Pool Watch*, 2014).
- **Mechanism & Math:** Inspect the Least Significant Byte (`LSB = nonce & 0xFF`). Patoshi blocks fall inside 50 out of 256 byte values:

```text
S_Patoshi = [0..9] ∪ [19..58]     (|S_Patoshi| / 256 = 50 / 256 ≈ 19.53%)

OrganOfCorti & TechMiX subbands:
  B0: 0..9  |  GAP: 10..18 (forbidden)  |  B1: 19..28  |  B2: 29..38  |  B3: 39..48  |  B4: 49..58  |  OUT: 59..255

Exact binomial coincidence probability (k hits in n blocks):
  p_coinc = Σ_{i=k..n} C(n, i) · (50 / 256)^i · (206 / 256)^(n - i)
```

For `n = 1` block, `p ≈ 19.53%` (suggestive only); for `n = 2`, `p ≈ 3.81%`; for `n = 5`, `p ≈ 0.028%`.
- **What It Proves vs. Cannot Prove:** Strongly separates Patoshi from standard `bitcoind` miners (who hit `0..255` uniformly). A single block inside `S_Patoshi` occurs ~1 in 5 times by chance, whereas even **one confirmed block outside (`OUT` or `GAP`)** strongly disfavors Patoshi (`Lerner 2013`, `OrganOfCorti & TechMiX 2014`).
- **False-Positive Traps:** Treating a single-block sample (`n = 1`) as proof; late-2010 blocks (`> #36,288`) where other modified clients experimented with nonce partitioning.
- **Status:** **Implemented** (`is_patoshi_lsb`, `patoshi_lsb_subband` in `extractor.py`; `nonce_patterns` in `analyzer.py`; `patoshi_nonce_lsb` in `patoshi.py`).
- **Experimental Test:** Compare `patoshi_lsb_rate`, `subbands`, and `patoshi_coincidence_p` against control blocks `#9/#10/#1000/#1001` (Patoshi) vs. `#78` (`lsb = 228`, Hal Finney non-Patoshi).

#### Approach 2: Nonce Hex Nibble Anomalies (`Z-Anomaly` & `P-Anomaly`)
- **Key Researchers:** María Óskarsdóttir & Jacky Mallett (*Strangely mined bitcoins*, *PLOS ONE*, Sept 2021).
- **Mechanism & Math:** Splits the 32-bit nonce into 8 hex nibbles and tests departure from the uniform `1/16 = 6.25%` baseline:
  1. **`P-Anomaly` (Extended Patoshi First-Nibble):** Concentration in values `0..3` reflecting restricted search bounds across early blocks and sporadic 2010–2016 reappearances.
  2. **`Z-Anomaly` (Penultimate Zero):** Statistical excess of `0x0` in the penultimate hex nibble during Bitcoin's first 18 months.
- **What It Proves vs. Cannot Prove:** Reveals non-Patoshi custom software or loop quirks when `patoshi_lsb` is negative. Requires `n ≥ 8–10` blocks per cluster for stable `χ²` nibble significance.
- **False-Positive Traps:** High `χ²` variance on tiny samples (`n < 8` blocks).
- **Status:** **Implemented** (`extract_nonce_nibbles` in `extractor.py`; `nonce_nibbles` in `analyzer.py`).
- **Experimental Test:** Extract 8 nibbles `((nonce >> (4 * k)) & 0xF)` across candidate blocks and test penultimate-zero and first-nibble counts via `χ²`.

#### Approach 3: Early CPU vs. Mid-2010 GPU Nonce Traversal, Endianness & `getwork` Shifts
- **Key Researchers:** Early Bitcoin pioneers & developers (**puddinpop**, **m0mchil**, **Jeff Garzik**, **tcatm**, **Laszlo Hanyecz**, **ArtForz**, **Marek Palatinus / Slush**).
- **Mechanism & Math:**
  - **Standard CPU (`bitcoind`):** Host little-endian scan from `0` at ~1–10 MH/s resetting on mempool/chain updates (`MSB < 16` hits `78–88%` across May–July 2010 mainnet blocks; `extraNonce` advances slowly).
  - **Mid/Late-2010 SIMD & GPU (`tcatm` SSE2, `ByteReverse`, `rpcminer` by puddinpop, `poclbm` + `getwork` by m0mchil, ATI 5970 farms by ArtForz):** Counters increment inside big-endian SHA-256 words (`LSB < 16` hits `26–30%` by Oct–Dec 2010 without the `[10..18]` Patoshi gap) or exhaust `2³²` nonces in seconds (`Ĥ ≥ 350 MH/s`), driving rapid `extraNonce` turnover and split-range thread offsets.
- **What It Proves vs. Cannot Prove:** Cleanly separates 2009–Jul 2010 host-LE CPUs (`MSB < 16`) from post-May 2010 `ByteReverse`/getwork GPUs and multi-GPU farms (`> #54,316` guard + `[10..18]` gap check prevent Patoshi LSB conflation).
- **False-Positive Traps:** Confusing late-2010 `ByteReverse` `LSB < 16` with Patoshi `[0..9] ∪ [19..58]`, or computing fake turnover speeds across un-segmented multi-miner block batches.
- **Status:** **Implemented** (`extract_nonce_scan_profile` in `extractor.py`; `hardware_generation` in `analyzer.py`, plus `extranonce_continuity` & `neighbor_ransac_cloud`).
- **Experimental Test:** Cross-check block dates (pre- vs. post-May 2010) against `Ĥ` and `extraNonce` byte width.

---

### Layer 2 — Coinbase `extraNonce` & Trajectory Reconstruction

#### Approach 4: Pre-BIP34 `bnExtraNonce` Linear Slopes & Implied CPU Speed (`Ĥ`)
- **Key Researchers:** Sergio Demian Lerner (*Bitslog*, 2013, 2020); OrganOfCorti (2014); BitMEX Research (*Satoshi's 1 Million Bitcoin*, Aug 2018).
- **Mechanism & Math:** Between client restarts, `bnExtraNonce` climbs linearly with wall-clock time `t`. Given interleaved `(t_i, E_i)` points from Wallets A and B within one continuous session:

```text
slope = ΔE / Δt      ⟹      Ĥ ≈ slope × 2³²  hashes/sec  (in MH/s: slope × 2³² / 10⁶)
```

We fit OLS linear regression (`scipy.stats.linregress`), compute `R²`, and test cross-wallet monotonicity (`E_B ≥ E_A` whenever `t_B > t_A`).
- **What It Proves vs. Cannot Prove:** Strongest on-chain proxy for device hardware speed ("PC specs") in 2009–2010. Two separate P2PK wallets on the same unbroken linear slope with high `R²` strongly point to one running machine (`Lerner 2013`).
- **False-Positive Traps (BitMEX Research 2018 Critique):** (1) Client reboots reset `bnExtraNonce` to `1`, breaking continuity over multi-week gaps. (2) Above block `#20,000` in late 2009–2010, multiple stock `bitcoind` CPUs can exhibit overlapping slopes unless verified against nonce bands and strict time continuity.
- **Status:** **Implemented** (`extranonce_continuity` in `analyzer.py` + SVG plot in `report.py`).
- **Experimental Test:** Run `analyze --html` and inspect `R²`, `cross_monotonic_rate`, `estimated_hashrate_mhs`, and the **ExtraNonce vs. Time** chart.

#### Approach 5: Neighbor-Block Context Cloud + Piecewise Linear Slope Decomposition (RANSAC / Hough)
- **Key Researchers:** Geometric line-recovery extensions of Lerner (2013) & BitMEX Research (2018) using piecewise linear segmentation, RANSAC, and Hough line detection.
- **Mechanism & Math:** If Wallet A mined only 1 block at `h_A` and Wallet B mined only 1 block at `h_B` hours later, comparing A and B alone yields just 2 points. Fetching the **surrounding public blocks** `[h_A − 50 .. h_B + 50]` recovers all intermediate `(t_i, E_i)` points mined by the same running machine (even though every block paid to a fresh address). Running **RANSAC** isolates each continuous CPU trajectory as a straight inlier track; if Wallet A and Wallet B lie on the same RANSAC track, they share the same running machine — **even for non-Patoshi miners**.
- **What It Proves vs. Cannot Prove:** Unlocks device-level attribution for non-Patoshi 2009–2010 miners with 1–2 blocks per wallet. Cannot bridge across a client reboot.
- **False-Positive Traps:** Two miners rebooting concurrently near `extraNonce = 1..20`; enforce `≥ 4` neighbor inliers and tight residual bounds.
- **Status:** **Implemented** (`fit_ransac_extranonce_tracks` in `context_cloud.py`; `neighbor_ransac_cloud` in `analyzer.py` via `--neighbor-window` / `--deep`).
- **Experimental Test:** Fetch `±50` neighbor blocks around target blocks, run RANSAC line clustering on non-Patoshi points, and check whether A and B share an inlier line.

---

### Layer 3 — Block Timestamp & Inter-Block Time-Difference Forensics

#### Approach 6: Zero Timestamp Inversions (`Δt < 0`) Single-Clock Test
- **Key Researchers:** Sergio Demian Lerner (*A New Mystery in Patoshi Timestamps*, Bitslog June 2020); *Bitcoin: A Non-Continuous Time System* (`arXiv:2501.11091`, 2025).
- **Mechanism & Math:** Because nodes only enforce `timestamp > MedianTimePast(prev 11)` and `timestamp < local_time + 2h`, independent PCs with unsynchronized clocks produce **negative child-minus-parent timestamp deltas (`Δt = t_n − t_{n-1} < 0`) in ~2–3% of blocks**. We test both self-inversions against `prev_block_timestamp` and cross-wallet inversions across nearby interleaved heights (`0 < h_2 − h_1 ≤ 10` with `t_2 < t_1`).
- **What It Proves vs. Cannot Prove:** Observing cross-wallet inversions across close heights strongly disfavors a single shared PC clock (`Lerner 2020`). Zero inversions is consistent with a single clock, though NTP-synced separate PCs also rarely invert.
- **False-Positive Traps:** Checking inversions across wide height gaps (`Δh > 10`); restrict cross-wallet inversion checks to nearby heights.
- **Status:** **Implemented** (`zero_timestamp_inversions` in `patoshi.py`; cross-wallet check in `block_time_differences` in `analyzer.py`).

#### Approach 7: Patoshi 300-Second Minimum Inter-Block Floor (`#500..#54,316`)
- **Key Researchers:** Sergio Demian Lerner (*A New Mystery in Patoshi Timestamps*, June 2020); Whale Alert (*The Satoshi Fortune*, July 2020).
- **Mechanism & Math:** After bootstrap blocks (`< #500`), Patoshi inter-block deltas satisfy `Δt = t_n − t_{n-1} ≥ 300 seconds`, pointing either to a 5-minute cooldown/throttle or custom timestamp increment logic.
- **What It Proves vs. Cannot Prove:** Helps confirm Patoshi consistency and separates Patoshi from rapid non-Patoshi miners producing `0 ≤ Δt < 300s`. Must exempt heights `< #500`.
- **False-Positive Traps:** On a slow 2009 network (difficulty `1.0`), ordinary non-Patoshi blocks like Hal Finney's Block 78 (`Δt = 2,470s`) also exceed `300s`. Never treat `≥ 300s` alone as sufficient without Patoshi LSB (`patoshi.py` caps `satoshi_score ≤ 28.0` when `patoshi_lsb_rate == 0.0`).
- **Status:** **Implemented** (`patoshi_300s_gap_rule` in `patoshi.py`; `block_time_differences` in `analyzer.py`; SVG chart with `0s` and `300s` reference lines in `report.py`).

#### Approach 8: Consecutive Ultra-Short Intervals & Miner Sequence Bootstrapping
- **Key Researchers:** Till Neudecker & Hannes Hartenstein (*An Empirical Analysis of Blockchain Forks in Bitcoin*, FC 2019); Sheng-Nan Li, Carlo Campajola & Claudio J. Tessone (*Scientific Reports* 2020; *Mining blocks in a row*, IEEE ICBC).
- **Mechanism & Math:** Under Poisson arrivals, consecutive blocks at `h` and `h + 1` with `0 ≤ Δt ≤ 60s` occur disproportionately when the same miner begins mining `h + 1` immediately with zero P2P propagation delay.
- **What It Proves vs. Cannot Prove:** Supporting cue for consecutive non-Patoshi blocks; explicitly suppressed on Patoshi blocks (`≤ 54,316` with Patoshi LSB) where the 300s cooldown applies.
- **Status:** **Implemented** (`consecutive_short_bursts_sec` in `block_time_differences`, `analyzer.py`).

#### Approach 9: Circadian Rhythm / Sleep-Window & Timezone Fingerprinting (`05:00–11:00 UTC`)
- **Key Researchers:** Greenwood & Durand (1955); Mardia (1972) & Batschelet (1981); Zar (1999); Berens (2009); Stefan Thomas (2011); Androulaki et al. (FC 2013); Vinnie Monaco (SPIE 2015); Doncho Karaivanov (*The Chain Bulletin*, Nov 2020).
- **Mechanism & Math:** Separates dust-filtered outgoing human spends, pre-BIP34 `extraNonce` restart timestamps, and mined blocks onto circular 24-hour phase coordinates `θ_i ∈ [0, 2π)` (avoiding midnight `23:55–00:05` breaks). Evaluates the finite-sample Rayleigh uniformity test (distinguishing 24/7 rigs from human schedules), a permutation-calibrated sliding `6h/8h` circular sleep-gap scan (`05:00–11:00 UTC` benchmark), DST summer/winter shift, and the Mardia–Watson–Wheeler uniform-scores two-sample test (`W ~ χ²_2`), strictly capped at `weight ≤ 0.80`.
- **What It Proves vs. Cannot Prove:** Corroborates shared chronotype/timezone or rules out antipodal `24/7 vs. human` regimes when `≥ 6` spends or `≥ 8` blocks exist; shared timezones are common and never overpower on-chain proof.
- **Status:** **Implemented** (`extract_circadian_profile` & `extract_extranonce_restart_timestamps` in `extractor.py`; `circadian_sleep` in `analyzer.py`).

---

### Layer 4 — Cryptographic & Low-Level Transaction / Signer Fingerprinting

#### Approach 10: ECDSA Signature Forensics (`High-S`, `Low-R` Grinding, DER Lengths, Nonce Bias)
- **Key Researchers:** Joachim Breitner & Nadia Heninger (*Biased Nonce Sense*, FC 2019); OXT Research / **ErgoBTC**; `libsecp256k1` maintainers.
- **Mechanism & Math:** Inspect raw DER ECDSA signatures (`30 <len> 02 <r_len> <r> 02 <s_len> <s>`) inside spent input `scriptSig`s:
  1. **`High-S` vs. `Low-S` (`s > n/2` vs. `s ≤ n/2`):** Pre-2014 OpenSSL wallets frequently emitted `High-S` (~50%); modern `libsecp256k1` wallets strictly emit `Low-S`.
  2. **`Low-R` grinding vs. unground `High-R`:** Observing even one `High-R` (`r ≥ 2²⁵⁵`, 72–73 byte DER) rules out modern Bitcoin Core Low-R grinding (`OXT / ErgoBTC`).
  3. **Nonce bias or `r` collision (`Breitner & Heninger 2019`):** Repeated `r` values or biased MSB/LSB bits in `k` reveal shared buggy RNG libraries or identical key material.
- **What It Proves vs. Cannot Prove:** Separates *when* and *which signing library* spent two Satoshi-era wallets; yields zero data on unspent coinbases.
- **Status:** **Implemented** (`parse_der_signature` & `extract_ecdsa_fingerprint` in `extractor.py`; `ecdsa_signatures` in `analyzer.py`).
- **Experimental Test:** Compare `High-S` fraction, `High-R` fraction, DER byte lengths, and duplicate `r` across outgoing spends.

#### Approach 11: Wallet Construction (`nLockTime`, RBF, Guarded Change & 2-Hop Peel Chains)
- **Key Researchers:** Kalodner, Möser, Narayanan et al. (*BlockSci*, USENIX Security 2020); Malte Möser & Arvind Narayanan (*Resurrecting Address Clustering*, FC 2022); George Kappos, Haaroon Yousaf, Rainer Stütz, Sofia Rollet, Bernhard Haslhofer & Sarah Meiklejohn (*How to Peel a Million*, USENIX Security 2022); OXT / ErgoBTC.
- **Mechanism & Math:** Combines tx construction defaults (`tx.version`, RBF, anti-fee-sniping `nLockTime`, BIP 69 sorting, legacy zero-fee tiers, `65B` uncompressed vs `33B` compressed pubkeys) with a unanimous/conflict-free 5-vote precision-guarded change detector (`address_reuse_self`, `optimal_change`, `power_of_ten`, Satoshi-safe script match exempting `P2PK → P2PKH`, `fresh_address`) capturing Bitcoin Core `GetRand(2)` vs fixed-index peel bots, plus bounded `findNext2`-style 2-hop peel-chain & low-degree sweep tracing (`tx_count ≤ 10` Hop-1 hub guard, `≤ 20` Hop-2 sink guard).
- **Status:** **Implemented** (`classify_scriptpubkey_hex`, `detect_guarded_change_output`, `extract_tx_fingerprint` in `extractor.py`; `fetch_hop1_profiles` in `fetcher.py`; `peel_chain_2hop` & `tx_behavior` in `analyzer.py` via `--trace-hops 2` / `--deep`).

---

### Layer 5 — On-Chain Transaction Graph, Awakening Patterns & Dust Hygiene

#### Approach 12: Common-Input-Ownership (CIOH), 50-BTC Mega-Sweeps & Peel Chains
- **Key Researchers:** Sarah Meiklejohn et al. (ACM IMC 2013); Dorit Ron & Adi Shamir (FC 2013); Michele Spagnuolo, Federico Maggi & Stefano Zanero (*BitIodine*, FC 2014); Jonas Nick (ETH Zurich 2015); Martin Harrigan & Christoph Fretter (IEEE UIC 2016); Dmitry Ermilov et al. (IEEE ICMLA 2017); Matteo Romiti et al. (WEIS 2019).
- **Mechanism & Math:** Co-signing inputs in the same non-CoinJoin transaction (such as sweeping multiple dormant 50-BTC rewards together) strongly establishes shared key control, alongside direct transfers, 1-hop sweep destinations, and shared funding sources.
- **False-Positive Traps:** Multi-party CoinJoin/PayJoin mixes (filtered via `_is_likely_coinjoin`) and exchange/pool hot wallets.
- **Status:** **Implemented** (`onchain_graph` in `analyzer.py`; extendable to 2-hop peel-chain sweeps).

#### Approach 13: Synchronized Dormant Awakening / Co-Timed Spend Correlation
- **Key Researchers:** Antoine Le Calvez & Coin Metrics (May 2020 Block 3,654 study); Btcparser; Arkham Intelligence; Whale Alert (2020).
- **Mechanism & Math:** If Wallet A and Wallet B sat untouched for years (`> 1 year` dormancy) and then spent their 50-BTC rewards within a narrow window (`Δh ≤ 144` blocks / `≤ 24h`) into separate fresh SegWit addresses without direct CIOH, simultaneous awakening has tiny coincidence probability and strongly signals coordinated human control.
- **Status:** **Implemented** (`dormant_awakening` in `analyzer.py`).
- **Experimental Test:** Measure `(first_spend_height − coinbase_height)` and pairwise spend-time differences across dormant wallets.

#### Approach 14: Coinbase Dormancy & Spend-Epoch Profiling (`Whale Alert 2020`)
- **Key Researchers:** Whale Alert (*The Satoshi Fortune*, July 2020); BitMEX Research (2018); Antoine Le Calvez / Coin Metrics (2020).
- **Mechanism & Math:** Separates `unspent` coinbases and documented January 2009 test sends (`height ≤ 1,000`, e.g., Block 9 spent at `#170` to Hal Finney) from post-May 2010 movements (`> #54,316`), applying a strong penalty against core Patoshi reserve attribution when coins moved after Satoshi departed.
- **Status:** **Implemented** (`_inspect_coinbase_spend_status` in `patoshi.py`).

#### Approach 15: Dusting Attack & Forced Address Reuse Hygiene *(Critical for ~200-Tx Wallets)*
- **Key Researchers:** Forced address reuse & dusting privacy studies (Wasabi / Bitcoin Wiki / TU Wien).

> [!WARNING]
> <strong>Critical False-Positive Trap on ~200-Tx Satoshi Wallets:</strong> Famous 2009–2010 addresses carry hundreds of unsolicited tiny tribute/spam dust transactions (<code>546</code> to <code>10,000</code> sats) broadcast years later by strangers. If one spammer batch-sends dust to two unrelated Satoshi addresses, a naive <code>shared_funding_sources</code> check triggers a <strong>100% false positive</strong>.

- **Hygiene Guard Formula:** Exclude incoming UTXOs with `value < 50,000 satoshis` (`0.0005 BTC`) or `< 0.001 × coinbase_value` and multi-recipient spam batches (`len(outputs) > 10`) from `shared_funding_sources` (keeping CIOH active only if the target wallet explicitly *spends* those UTXOs alongside its own inputs).
- **Status:** **Implemented** (`is_dust_or_spam_tx` in `extractor.py`; integrated into `onchain_graph` in `analyzer.py`).

---

### Layer 6 — Cross-Chain Hard-Fork Forensics

#### Approach 16: Cross-Chain Hard-Fork Key Reuse (`BTC ↔ BCH / BSV / BTG`)
- **Key Researchers:** Martin Harrigan et al.; *BlockSci* multi-chain team (Kalodner et al. 2020); TU Wien cross-chain privacy studies.
- **Mechanism & Math:** Unspent pre-August 2017 BTC outputs exist identically on Bitcoin Cash (`BCH`, block `478,558`) and Bitcoin SV (`BSV`). If an owner kept BTC separate or untouched but consolidated both Wallet A and Wallet B's `BCH`/`BSV` fork coins together, CIOH on the fork chain **proves shared private-key control on BTC**.
- **Status:** **Implemented** (`CrossChainForkFetcher` in `fork_checker.py` using Haskoin BCH & WhatsOnChain BSV; `crosschain_fork_reuse` in `analyzer.py` via `--cross-chain` / `--deep`).

---

## 4. Comparison Matrix of All 16 Approaches

| # | Approach | Goal | Strength | Min Data | Main Pitfall | Status |
| :- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Patoshi LSB `[0..9] ∪ [19..58]` | H3 / H1 | High (`n ≥ 3`) | 1+ blk | `n = 1` lucky hit (19.5%) | Implemented |
| 2 | Nibble `Z` & `P` Anomalies | H1 / H3 | Medium | ≥ 4 blks | Small-sample `χ²` noise | Implemented |
| 3 | CPU (`MSB<16`) vs. 2010 GPU (`LSB<16`) | H1 / Era | Medium-High | ≥ 4 blks | Late-2010 `ByteReverse` trap | Implemented |
| 4 | `bnExtraNonce` Linear Slopes | H1 / H3 | Very High | 2+ blks | Reboots; `#20k+` noise | Implemented |
| 5 | Neighbor RANSAC Slope Cloud | H1 (All) | High | 1 blk + ctx | Low-count post-boot hits | Implemented |
| 6 | Zero Timestamp Inversions | H1 / H3 | Med-High | ≥ 2 close | Wide gaps (`Δh > 10`) | Implemented |
| 7 | Patoshi `300s` Min-Gap Floor | H3 | Medium | `#500..54k` | Slow 2009 gaps > 300s | Implemented |
| 8 | Ultra-Short Burst (`0..60s`) | H1 | Medium | Adjacent | Patoshi `≥ 300s` regime | Implemented |
| 9 | Circular Rayleigh & Sleep Gap | H2 / TZ | Weak-Med | ≥ 6–8 evts | 24/7 unattended rigs | Implemented |
| 10 | ECDSA (`High-S`, `Low-R`, `k`) | H2 / Lib | Med-High | ≥ 3 inputs | Shared OpenSSL defaults | Implemented |
| 11 | Guarded Change, `65B` PK & 2-Hop Peel | H2 / Lib | High (2-hop) | ≥ 2 txs | Exchange hubs; `P2PK→P2PKH` | Implemented |
| 12 | CIOH, Mega-Sweeps, 1-Hop | H2 | Very High | 1 co-spend | CoinJoin / pool payouts | Implemented |
| 13 | Synchronized Awakening | H2 | High | 1 wake ea | Public key leak events | Implemented |
| 14 | Spend-Epoch Dormancy | H3 | Med-High | 1 wallet | Block 9 `#170` exemption | Implemented |
| 15 | Dust / Tribute Hygiene | Hygiene | Essential | Any addr | **Spam false funders** | Implemented |
| 16 | Cross-Chain `BTC ↔ BCH/BSV` | H2 | Very High | 1 fork tx | Fork dust/replay noise | Implemented |

---

## 5. Recommended Experimental Protocol for ~200-Tx Satoshi-Era Wallets

1. **Step 1 — Full-History Fetch + Dust Hygiene:** Fetch 100% of transactions (`--max-txs 300 --max-blocks 100`) via `blockchain.info` so P2PK coinbases aren't missed; filter `< 50,000 sat` tribute dust before checking shared funders.
2. **Step 2 — Patoshi Screening (`H3`):** Run `assess_satoshi_attribution()` checking height window (`0..54,316`), `patoshi_lsb` subbands (`B0..B4` vs. `GAP`/`OUT`), zero inversions, `≥ 300s` floor (`≥ #500`), and coinbase spend epoch.
3. **Step 3 — Neighbor-Block `extraNonce` Cloud (`H1`):** Fetch `±50` surrounding blocks around each mined block and fit RANSAC slopes to detect whether non-Patoshi wallets sit on the same running CPU track.
4. **Step 4 — Time-Difference & Awakening Synchrony (`H1 + H2`):** Test cross-wallet timestamp inversions, `300s` consistency, and co-timed post-dormancy spend windows.
5. **Step 5 — ECDSA Signer & Multi-Hop Sweep Forensics (`H2`):** Parse outgoing DER `(r, s)` signatures (`High-S`, `High-R`, `r` collisions), check CIOH / 1–2 hop sweeps, and optionally verify `BCH`/`BSV` fork sweeps.
6. **Step 6 — Negative Controls:** Always evaluate targets alongside verified controls — Blocks `#9/#10/#1,000` (Patoshi), Blocks `#78/#3,654` (Non-Patoshi 2009), and Block `#900,000` (Modern ASIC pool) — so every new detector proves clean separation before interpreting unknown wallets.

---

## 6. Complete Bibliography (30 Primary Studies & Sources)

1. **Androulaki, E., Karame, G. O., Roeschlin, M., Scherer, T., & Čapkun, S. (2013).** *Evaluating User Privacy in Bitcoin.* Financial Cryptography and Data Security (FC 2013). https://eprint.iacr.org/2012/596
2. **Berens, P. (2009)** *(implementing Greenwood & Durand 1955 and Zar 1999 Eq. 27.4)*. *CircStat: A MATLAB Toolbox for Circular Statistics.* Journal of Statistical Software 31(10), 1–21. https://www.jstatsoft.org/article/view/v031i10
3. **BitMEX Research (2018).** *Satoshi's 1 Million Bitcoin.* BitMEX Research Blog. https://blog.bitmex.com/satoshis-1-million-bitcoin/
4. **Breitner, J., & Heninger, N. (2019).** *Biased Nonce Sense: Lattice Attacks against Weak ECDSA Signatures in Cryptocurrencies.* Financial Cryptography and Data Security (FC 2019). https://eprint.iacr.org/2019/023
5. **Ermilov, D., Panov, M., & Yanovich, Y. (2017).** *Automatic Bitcoin Address Clustering.* IEEE ICMLA 2017. https://arxiv.org/abs/1706.00051
6. **Hanyecz, L., ArtForz, puddinpop, m0mchil, tcatm, Garzik, J., & Palatinus, M. / Slush (2010).** *Early Bitcoin 2010 OpenCL/CUDA GPU Mining, ByteReverse/SSE2 & `getwork` Protocol Transitions.* Bitcoin Historical Source Archives & Bitcointalk.
7. **Harrigan, M., & Fretter, C. (2016).** *The Unreasonable Effectiveness of Address Clustering.* IEEE UIC 2016. https://arxiv.org/abs/1605.06369
8. **Kalodner, H., Möser, M., Lee, K., Goldfeder, S., Plattner, M., Chator, A., & Narayanan, A. (2020).** *BlockSci: Design and applications of a blockchain analysis platform.* USENIX Security 2020. https://arxiv.org/abs/1709.02489
9. **Kappos, G., Yousaf, H., Stütz, R., Rollet, S., Haslhofer, B., & Meiklejohn, S. (2022).** *How to Peel a Million: Validating and Expanding Bitcoin Clusters.* 31st USENIX Security Symposium (USENIX Security 2022). https://www.usenix.org/conference/usenixsecurity22/presentation/kappos
10. **Karaivanov, D. (2020)** *(building on Stefan Thomas, 2011)*. *Where Was Satoshi Nakamoto?* The Chain Bulletin. https://chainbulletin.com/
11. **Le Calvez, A. / Coin Metrics (2020).** *Block 3,654 / February 2009 50 BTC Coinbase Movement Analysis.* Coin Metrics. https://coinmetrics.io/
12. **Lerner, S. D. (2013).** *The Well Deserved Fortune of Satoshi Nakamoto, Bitcoin creator, Visionary and Genius.* Bitslog. https://bitslog.com/
13. **Lerner, S. D. (2019).** *The Return of the Deniers and the Revenge of Patoshi.* Bitslog. https://bitslog.com/2019/04/16/the-return-of-the-deniers-and-the-revenge-of-patoshi/
14. **Lerner, S. D. (June 2020).** *A New Mystery in Patoshi Timestamps.* Bitslog. https://bitslog.com/2020/06/22/a-new-mystery-in-patoshi-timestamps/
15. **Lerner, S. D. (August 2020).** *The Patoshi Mining Machine.* Bitslog. https://bitslog.com/
16. **Li, S.-N., Campajola, C., & Tessone, C. J. (2020).** *Statistical detection of selfish mining in proof-of-work blockchain systems.* Scientific Reports (and IEEE ICBC *Mining blocks in a row*). https://arxiv.org/abs/2007.14198
17. **Mardia, K. V., & Batschelet, E. (1972).** *Statistics of Directional Data (Mardia–Watson–Wheeler Uniform Scores Test).* Academic Press.
18. **Meiklejohn, S., Pomarole, M., Jordan, G., Levchenko, K., McCoy, D., Voelker, G. M., & Savage, S. (2013).** *A Fistful of Bitcoins: Characterizing Payments Among Men with No Names.* ACM IMC 2013. https://cseweb.ucsd.edu/~smeiklejohn/files/imc13.pdf
19. **Monaco, J. V. (2015).** *Identifying Bitcoin Users by Transaction Behavior.* SPIE Defense + Security (Proc. SPIE 9497). https://vmonaco.com/
20. **Möser, M., & Narayanan, A. (2022).** *Resurrecting Address Clustering in Bitcoin.* Financial Cryptography and Data Security (FC 2022). https://arxiv.org/abs/2107.05749
21. **Neudecker, T., & Hartenstein, H. (2019).** *Short Paper: An Empirical Analysis of Blockchain Forks in Bitcoin.* Financial Cryptography and Data Security (FC 2019). https://fc19.ifca.ai/preproceedings/185-preproceedings.pdf
22. **Nick, J. (2015).** *Data-Driven De-Anonymization in Bitcoin.* ETH Zurich Master's Thesis. https://e-collection.library.ethz.ch/
23. **OrganOfCorti & TechMiX (2014).** *Satoshi's Hashrate / Neighborhood Pool Watch (Patoshi Nonce Subrange Analyses).* https://organofcorti.blogspot.com/
24. **Óskarsdóttir, M., & Mallett, J. (2021).** *Strangely mined bitcoins: Empirical analysis of anomalies in the bitcoin blockchain transaction network.* PLOS ONE 16(9): e0258001. https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0258001
25. **Romiti, M., Judmayer, A., Zamyatin, A., & Haslhofer, B. (2019).** *A Deep Dive into Bitcoin Mining Pools: An Empirical Analysis of Mining Shares.* WEIS 2019. https://arxiv.org/abs/1905.05999
26. **Ron, D., & Shamir, A. (2013).** *Quantitative Analysis of the Full Bitcoin Transaction Graph.* Financial Cryptography and Data Security (FC 2013). https://eprint.iacr.org/2012/584
27. **Spagnuolo, M., Maggi, F., & Zanero, S. (2014).** *BitIodine: Extracting Intelligence from the Bitcoin Network.* Financial Cryptography and Data Security (FC 2014). https://fc14.ifca.ai/papers/fc14_submission_71.pdf
28. **Whale Alert (July 2020).** *The Satoshi Fortune.* Whale Alert Research. https://whale-alert.io/
29. **Cross-Chain Public-Key & Hard-Fork Clustering Literature (2018–2021).** *Reuse of Public Keys Across UTXO Cryptocurrencies* / BlockSci multi-chain BTC↔BCH/BSV studies. https://arxiv.org/
30. **arXiv:2501.11091 (2025).** *Bitcoin: A Non-Continuous Time System.* https://arxiv.org/abs/2501.11091
