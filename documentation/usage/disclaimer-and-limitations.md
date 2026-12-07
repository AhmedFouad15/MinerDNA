---
description: Honest probabilistic scope, key methodological constraints, and responsible interpretation guidelines for MinerDNA findings.
icon: triangle-exclamation
---

# Analytical Notice & Methodological Limitations

{% include "../.gitbook/includes/analytical-disclaimer.md" %}

Rigorous forensic research requires being just as explicit about **what a tool cannot prove** as what it detects. Keep the following six methodological principles in mind whenever interpreting MinerDNA results:

1. **Probabilistic Attribution, Not Legal Proof:** Header nonce biases, `extraNonce` slopes, circadian windows, and dormancy synchronization measure statistical compatibility between mining rigs or wallet operators. Even strong mathematical links (such as a `95.0` CIOH co-spend or `96.0` cross-chain fork sweep) prove *shared key control at signing time*—which can still reflect a shared custodian, OTC broker, or collaborative protocol (such as a 2-party PayJoin).
2. **Single-Block Random Coincidence & Information Ceiling (`19.53%` / `3.82%` / `≤ 62.0` Cap):** A single 2009–2010 block mined by a non-Patoshi hobbyist still has a `50/256 = 19.53%` random chance of hitting the Patoshi LSB band, and two unrelated 1-block wallets have a `3.82%` chance of both hitting it. When two 1-block wallets have `0` outgoing transactions and no distinguishing breakthrough signal (RANSAC track/cohort, Patoshi, fork/airdrop spend, custom coinbase/P2PK/AuxPoW/witness marker, outlier two-sided PC clock, or intra-block template match), MinerDNA enforces a **Single-Block Information Ceiling** (`≤ 62.0`, `low` confidence) so they cannot falsely merge into a cluster.
3. **Non-Patoshi Early Miners Can Look Alike on Defaults:** Two unrelated 2009–2010 users running unmodified stock `bitcoind` weeks apart share `v1` headers, untagged `P2PK` coinbases, uniform nonces, and `MSB < 16` CPU scans. Software compatibility alone does not prove identical hardware.
4. **Physical Rig vs. Human Entity & Clock-Drift Physics:** One human operator can run multiple CPUs concurrently (creating separate RANSAC tracks) or upgrade from CPUs in 2009 to ASICs in 2016 (triggering the `> 5 year` era guard). Similarly, normal NTP-synced PCs stay inside MinerDNA's `±360s` clock dead-zone because raw quartz crystal drift (`~1–9 s/day`) is buried under `±600s` Poisson block intervals unless aggregated across multi-block unsynced RANSAC tracks or paired with external P2P first-seen logs.
5. **Modern ASIC Uniformity & Pool Abstraction:** Post-2013 ASIC pools distribute uniformly pseudorandom nonces, roll header `nTime` and BIP320 `nVersion` bits, and group thousands of independent miners behind identical coinbase pool templates. Shared public-pool templates indicate shared pool infrastructure, not one owner.
6. **Transaction Window & SegWit Boundaries:** High-volume addresses exceeding `max_txs` examine a bounded transaction slice unless backed by Electrum or a local node; `ecdsa_signatures` and `tx_behavior` pubkey compression parse legacy `scriptSig` DER inputs only and return `N/A` on native SegWit (`bc1q...`) and Taproot (`bc1p...`) witness stacks.
