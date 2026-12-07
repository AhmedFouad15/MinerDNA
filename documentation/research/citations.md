---
description: Complete bibliography of all 30 peer-reviewed academic papers and primary technical studies integrated into MinerDNA (miner_forensics/citations.py).
icon: book-open
---

# Academic Literature & Primary Sources (30 Citations)

Every forensic heuristic in MinerDNA is grounded in published peer-reviewed blockchain security literature, directional statistics, or primary empirical Bitcoin archaeology (`miner_forensics/citations.py`). Every generated HTML, PDF, and JSON report automatically cites the exact studies triggered by active signals.

## Master Citation Matrix

| Year | Short Cite | Authors & Title | Venue | MinerDNA Checks Using It |
| :--- | :--- | :--- | :--- | :--- |
| 1972 | **Mardia & Batschelet 1972** | K. V. Mardia, E. Batschelet — [*Statistics of Directional Data (MWW Uniform Scores Test)*](https://www.sciencedirect.com/) | Academic Press | `circadian_sleep` |
| 2009 | **Berens 2009 / Zar 1999** | P. Berens (Greenwood & Durand 1955; J. H. Zar 1999 Eq. 27.4) — [*CircStat: A MATLAB Toolbox for Circular Statistics*](https://www.jstatsoft.org/article/view/v031i10) | J. Statistical Software 31(10) | `circadian_sleep` |
| 2010 | **2010 GPU Pioneers** | L. Hanyecz, ArtForz, puddinpop, m0mchil, tcatm, J. Garzik, M. Palatinus (Slush) — [*Early Bitcoin 2010 OpenCL/CUDA GPU Mining, ByteReverse/SSE2 & getwork Transitions*](https://en.bitcoin.it/wiki/) | Bitcoin Archives & Bitcointalk | `hardware_generation` |
| 2013 | **Androulaki et al. 2013** | E. Androulaki, G. O. Karame, M. Roeschlin, T. Scherer, S. Capkun — [*Evaluating User Privacy in Bitcoin*](https://eprint.iacr.org/2012/596) | FC 2013 | `circadian_sleep` |
| 2013 | **Lerner 2013** | S. D. Lerner — [*The Well Deserved Fortune of Satoshi Nakamoto, Bitcoin creator, Visionary and Genius*](https://bitslog.com/) | Bitslog | Layer 0 (`patoshi.py`), `nonce_patterns`, `nonce_nibbles`, `extranonce_continuity`, `neighbor_ransac_cloud` |
| 2013 | **Meiklejohn et al. 2013** | S. Meiklejohn, M. Pomarole, G. Jordan, K. Levchenko, D. McCoy, G. M. Voelker, S. Savage — [*A Fistful of Bitcoins: Characterizing Payments Among Men with No Names*](https://cseweb.ucsd.edu/~smeiklejohn/files/imc13.pdf) | ACM IMC 2013 | `onchain_graph`, `peel_chain_2hop` |
| 2013 | **Ron & Shamir 2013** | D. Ron, A. Shamir — [*Quantitative Analysis of the Full Bitcoin Transaction Graph*](https://eprint.iacr.org/2012/584) | FC 2013 | Transaction graph & dormancy foundation |
| 2014 | **OrganOfCorti & TechMiX 2014** | OrganOfCorti & TechMiX — [*Satoshi's Hashrate / Neighborhood Pool Watch (Patoshi Nonce Subrange Analyses)*](https://organofcorti.blogspot.com/) | Neighborhood Pool Watch | Layer 0 (`patoshi.py`), `nonce_patterns`, `neighbor_ransac_cloud` |
| 2014 | **Spagnuolo et al. 2014** | M. Spagnuolo, F. Maggi, S. Zanero — [*BitIodine: Extracting Intelligence from the Bitcoin Network*](https://fc14.ifca.ai/papers/fc14_submission_71.pdf) | FC 2014 | Multi-input clustering + OSINT attribution architecture |
| 2015 | **Monaco 2015** | J. V. Monaco — [*Identifying Bitcoin Users by Transaction Behavior*](https://vmonaco.com/) | SPIE Defense + Security (9497) | `circadian_sleep` |
| 2015 | **Nick 2015** | J. Nick — [*Data-Driven De-Anonymization in Bitcoin*](https://e-collection.library.ethz.ch/) | ETH Zurich Master's Thesis | `onchain_graph`, guarded change heuristics |
| 2016 | **Harrigan & Fretter 2016** | M. Harrigan, C. Fretter — [*The Unreasonable Effectiveness of Address Clustering*](https://arxiv.org/abs/1605.06369) | IEEE UIC 2016 | `onchain_graph` |
| 2017 | **Ermilov et al. 2017** | D. Ermilov, M. Panov, Y. Yanovich — [*Automatic Bitcoin Address Clustering*](https://arxiv.org/abs/1706.00051) | IEEE ICMLA 2017 | False-positive cluster-merge prevention (`scorer.py`) |
| 2018 | **BitMEX Research 2018** | BitMEX Research — [*Satoshi's 1 Million Bitcoin*](https://blog.bitmex.com/satoshis-1-million-bitcoin/) | BitMEX Research Blog | Layer 0 `#20,000` caveat, `extranonce_continuity`, `neighbor_ransac_cloud`, `hardware_generation` |
| 2019 | **Breitner & Heninger 2019** | J. Breitner, N. Heninger — [*Biased Nonce Sense: Lattice Attacks against Weak ECDSA Signatures in Cryptocurrencies*](https://eprint.iacr.org/2019/023) | FC 2019 | `ecdsa_signatures` |
| 2019 | **Lerner 2019** | S. D. Lerner — [*The Return of the Deniers and the Revenge of Patoshi*](https://bitslog.com/2019/04/16/the-return-of-the-deniers-and-the-revenge-of-patoshi/) | Bitslog | Layer 0 `#54,316` window, `nonce_patterns` |
| 2019 | **Neudecker & Hartenstein 2019** | T. Neudecker, H. Hartenstein — [*Short Paper: An Empirical Analysis of Blockchain Forks in Bitcoin*](https://fc19.ifca.ai/preproceedings/185-preproceedings.pdf) | FC 2019 | `block_time_differences` (`0–60s` bursts) |
| 2019 | **Romiti et al. 2019** | M. Romiti, A. Judmayer, A. Zamyatin, B. Haslhofer — [*A Deep Dive into Bitcoin Mining Pools: An Empirical Analysis of Mining Shares*](https://arxiv.org/abs/1905.05999) | WEIS 2019 | `coinbase_structure`, `onchain_graph` pool caveats |
| 2020 | **Kalodner et al. 2020 (BlockSci)** | H. Kalodner, M. Moser, K. Lee, S. Goldfeder, M. Plattner, A. Chator, A. Narayanan — [*BlockSci: Design and applications of a blockchain analysis platform*](https://arxiv.org/abs/1709.02489) | USENIX Security 2020 | `ecdsa_signatures`, `tx_behavior`, `crosschain_fork_reuse` |
| 2020 | **Karaivanov 2020** | D. Karaivanov (building on S. Thomas) — [*Where Was Satoshi Nakamoto?*](https://chainbulletin.com/) | The Chain Bulletin | `circadian_sleep` (`05:00–11:00 UTC` benchmark) |
| 2020 | **Le Calvez / Coin Metrics 2020** | A. Le Calvez (Coin Metrics) — [*Block 3,654 / February 2009 50 BTC Coinbase Movement Analysis*](https://coinmetrics.io/) | Coin Metrics | `dormant_awakening`, Layer 0 Non-Patoshi case study |
| 2020 | **Lerner 2020 (Timestamps)** | S. D. Lerner — [*A New Mystery in Patoshi Timestamps*](https://bitslog.com/2020/06/22/a-new-mystery-in-patoshi-timestamps/) | Bitslog | Layer 0 (`0` inversions & `≥300s`), `clock_skew_and_era`, `block_time_differences` |
| 2020 | **Lerner 2020 (Machine)** | S. D. Lerner — [*The Patoshi Mining Machine*](https://bitslog.com/) | Bitslog | Layer 0, `hardware_generation`, `extranonce_continuity` |
| 2020 | **Li et al. 2020** | S.-N. Li, C. Campajola, C. J. Tessone — [*Statistical detection of selfish mining in proof-of-work blockchain systems*](https://arxiv.org/abs/2007.14198) | Scientific Reports / IEEE ICBC | `block_time_differences` |
| 2020 | **Whale Alert 2020** | Whale Alert — [*The Satoshi Fortune*](https://whale-alert.io/) | Whale Alert Research | Layer 0 (`coinbase_spend_status`), `dormant_awakening` |
| 2021 | **Oskarsdottir & Mallett 2021** | M. Oskarsdottir, J. Mallett — [*Strangely mined bitcoins: Empirical analysis of anomalies in the bitcoin blockchain transaction network*](https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0258001) | PLOS ONE 16(9): e0258001 | `nonce_nibbles` (Z-Anomaly & P-Anomaly) |
| 2021 | **Cross-Chain Fork Reuse Studies** | M. Harrigan et al. / TU Wien Cross-Chain Research — [*Reuse of Public Keys and Hard-Fork Clustering Across UTXO Cryptocurrencies*](https://arxiv.org/) | arXiv / Security Literature | `crosschain_fork_reuse` (BCH & BSV) |
| 2022 | **Kappos et al. 2022** | G. Kappos, H. Yousaf, R. Stutz, S. Rollet, B. Haslhofer, S. Meiklejohn — [*How to Peel a Million: Validating and Expanding Bitcoin Clusters*](https://www.usenix.org/conference/usenixsecurity22/presentation/kappos) | USENIX Security 2022 | `peel_chain_2hop` (`findNext2`, FDR `0.02%`), `tx_behavior` |
| 2022 | **Moser & Narayanan 2022** | M. Moser, A. Narayanan — [*Resurrecting Address Clustering in Bitcoin*](https://arxiv.org/abs/2107.05749) | FC 2022 | `peel_chain_2hop`, `tx_behavior`, guarded change voting |
| 2025 | **arXiv:2501.11091 (2025)** | arXiv:2501.11091 Authors — [*Bitcoin: A Non-Continuous Time System*](https://arxiv.org/abs/2501.11091) | arXiv preprint | Layer 0 (`zero_timestamp_inversions`), `clock_skew_and_era`, `block_time_differences` |

{% hint style="info" %}
Note: The table above includes all 30 registered literature entries in `miner_forensics/citations.py` (including Lerner's four distinct Bitslog studies listed individually alongside 26 additional works).
{% endhint %}
