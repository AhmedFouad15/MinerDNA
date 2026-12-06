<p align="center">
  <img src="miner_forensics/static/minerdna-logo.png" alt="MinerDNA Logo" width="220" />
</p>

# MinerDNA

**Multi-layer Satoshi-era Bitcoin miner fingerprinting, Patoshi attribution, and wallet correlation engine.**

**MinerDNA** investigates whether multiple BTC wallets (Legacy `1...`, P2SH `3...`, Bech32 `bc1q...`, Taproot `bc1p...`, or `block:<height>` targets) were mined by the same physical device, mining firmware, pool setup, or controlled by the same on-chain entity across **16 research-backed forensic approaches (18 correlation analyzers)**.

## Repository Structure

```text
MinerDNA/
├── miner_forensics/           # Core extractors, analyzers, scorer, fetcher & PDF/HTML reporters
│   ├── analyzer.py            # 18 pairwise forensic analyzers (hardware, extraNonce, timing, graph, forks)
│   ├── arkham.py              # Optional Arkham OSINT entity naming with source-wallet provenance
│   ├── backends.py            # Electrum, Bitcoin Core RPC, script/header helpers & per-host rate limiter
│   ├── cache.py               # Thread-safe SQLite block & address cache
│   ├── citations.py           # 30 cited academic & primary forensics references
│   ├── cli.py                 # minerdna CLI (analyze, inspect, demo, index-era, serve, cache-clear)
│   ├── context_cloud.py       # Pre-BIP34 RANSAC extraNonce track recovery
│   ├── era_index.py           # Local SQLite pre-BIP34 (#0..#227,835) index & offline slope discovery
│   ├── extractor.py           # Coinbase/nonce/DER/change/circadian feature extractors
│   ├── fetcher.py             # Pluggable Bitcoin fetcher (Esplora/Electrum/RPC, era index & 4-hop BFS)
│   ├── fork_checker.py        # Bitcoin Cash (Haskoin) & Bitcoin SV (WhatsOnChain) fork key-reuse lookup
│   ├── models.py              # Core dataclasses
│   ├── patoshi.py             # Per-wallet Satoshi / Patoshi attribution scoring
│   ├── report.py              # Terminal, JSON, SVG HTML5, and Warm Alabaster PDF reports
│   ├── scorer.py              # Decomposed miner/on-chain weighting & clustering
│   ├── web.py                 # Stdlib ThreadingHTTPServer, Excel/JSON importer & export API
│   └── static/                # Pure-white & black Landing Page + Investigation Bubble-Graph UI
├── examples/                  # Downloadable import templates (sample_wallets.xlsx, sample_wallets.json)
├── tests/                     # Unit, Phase 2/3 verification, web UI & live mainnet calibration tests
├── benchmarks/                # Live 2009-2012 & 2009-2014 entity catalogs, runners & saved reports
│   ├── arkham_2009_2012_entities.json
│   ├── arkham_2009_2014_miners.json
│   ├── run_arkham_2009_2012_benchmark.py
│   ├── run_arkham_2009_2014_benchmark.py
│   └── results/               # Exported JSON, HTML, and TXT benchmark outputs
├── docs/                      # Research methodology, Knowledge Base, Approaches Guide & Benchmarks
│   ├── ARKHAM_2009_2012_BENCHMARK_RESULTS.md
│   ├── ARKHAM_2009_2014_MINER_BENCHMARK.md
│   ├── MINERDNA_FORENSIC_APPROACHES_GUIDE.md
│   ├── RESEARCH_METHODOLOGY.md
│   ├── SATOSHI_ERA_FORENSICS_KNOWLEDGE_BASE.md
│   └── PHASE3_DEEP_DIVE_APPROACHES_3_9_11.md
├── pdfs/                      # Exported Tufte Marginalia PDF monographs & sample forensic reports
│   ├── ARKHAM_2009_2012_BENCHMARK_RESULTS.pdf
│   ├── ARKHAM_2009_2014_MINER_BENCHMARK.pdf
│   ├── MINERDNA_FORENSIC_APPROACHES_GUIDE.pdf
│   ├── SATOSHI_ERA_FORENSICS_KNOWLEDGE_BASE.pdf
│   ├── PHASE3_DEEP_DIVE_APPROACHES_3_9_11.pdf
│   └── MinerDNA_Sample_Report.pdf
├── .gitignore
└── pyproject.toml
```

## Installation

```bash
git clone https://github.com/AhmedFouad15/MinerDNA.git
cd MinerDNA
pip install -e .
```

Or run directly from the repository root without installing entrypoints:

```bash
python -m miner_forensics --help
```

## Quick Start

### Minimalist Web Interface (Recommended for Sharing)

Launch the pure-white & fancy-black local web UI with one command (zero Node.js or external frontend build required):

```bash
python -m miner_forensics serve
```

Open `http://127.0.0.1:8000` (opens automatically) to view the minimalist landing page, click **Start Investigating** (`/investigate`), add wallets sequentially via **`+ Add More`** (folding prior wallets into compact rows) or import Excel (`.xlsx`) / JSON (`.json`) watchlists using the included sample templates (`examples/sample_wallets.xlsx` & `examples/sample_wallets.json`), click **Start Analyzing**, explore the **interactive draggable bubble-and-edge relationship graph**, run single **Inspect** or **Era Index** lookups, and export PDF / HTML / JSON reports. Pass `--no-browser` or `--port 8080` as needed.

### Command-Line Usage

Compare two or more wallets or blocks (with `--deep` enabling `--neighbor-window 50`, `--cross-chain`, and `--trace-hops 2`, plus `--pdf` for an explanatory Warm Alabaster PDF):

```bash
minerdna analyze <addr1> <addr2> [<addr3> ...] --deep --pdf pdfs/report.pdf --html report.html --json report.json
```

Or invoke via module mode without shell script aliases:

```bash
python -m miner_forensics analyze <addr1> <addr2> --trace-hops 2 --cross-chain --pdf pdfs/report.pdf
```

Inspect a single wallet or mined block:

```bash
python -m miner_forensics inspect 1PuJjnF476W3zXfVYmJfGnouzFDAXakkL4 --max-blocks 5 --pdf pdfs/inspect.pdf
```

Run the built-in live demonstration (comparing Block 9 Patoshi, Block 10 Patoshi, Block 78 Hal Finney non-Patoshi, and modern ViaBTC Block 900000):

```bash
python -m miner_forensics demo --deep --pdf pdfs/MinerDNA_Demo_Report.pdf
```

Default transaction window is `--max-txs 250` (capturing 100% of transactions for typical ~200-tx Satoshi-era wallets). Pass `--arkham` (with `ARKHAM_API_KEY` set) or `--arkham-api-key <key>` on `analyze`, `inspect`, or `demo` to overlay real-world Arkham entity names alongside explicit source-wallet provenance (for example, `Owen Gunden (fetched from Arkham — wallet: 12tLs9c9RsALt4ockxa1hB4iTCTSmxj2me)`), without altering any forensic cluster scores. See [ARKHAM_2009_2012_BENCHMARK_RESULTS.pdf](pdfs/ARKHAM_2009_2012_BENCHMARK_RESULTS.pdf) (`10` wallets, `10/10` ground-truth pairs) and [ARKHAM_2009_2014_MINER_BENCHMARK.pdf](pdfs/ARKHAM_2009_2014_MINER_BENCHMARK.pdf) (`18` wallets across `2009–2014` blocks `#9..#323,095`, `22` ground-truth pairs, `100%` precision / `0` false positives) for our live mainnet benchmark results, [MINERDNA_FORENSIC_APPROACHES_GUIDE.pdf](pdfs/MINERDNA_FORENSIC_APPROACHES_GUIDE.pdf) for a complete breakdown of all 16 approaches (18 analyzers) and core concepts, plus [SATOSHI_ERA_FORENSICS_KNOWLEDGE_BASE.pdf](pdfs/SATOSHI_ERA_FORENSICS_KNOWLEDGE_BASE.pdf), [PHASE3_DEEP_DIVE_APPROACHES_3_9_11.pdf](pdfs/PHASE3_DEEP_DIVE_APPROACHES_3_9_11.pdf), [MinerDNA_Sample_Report.pdf](pdfs/MinerDNA_Sample_Report.pdf), and [RESEARCH_METHODOLOGY.md](docs/RESEARCH_METHODOLOGY.md) for academic citations and specifications.

To reproduce the live 2009–2012 (`10` wallets) or expanded 2009–2014 (`18` wallets) benchmark suites against public mainnet APIs (and optional `ARKHAM_API_KEY`):

```powershell
python benchmarks/run_arkham_2009_2012_benchmark.py
python benchmarks/run_arkham_2009_2014_benchmark.py
```

To build or query a local offline pre-BIP34 (`#0..#227,835`) SQLite block index or point MinerDNA at a custom backend / deeper 4-hop bidirectional BFS:

```powershell
python -m miner_forensics index-era --start 0 --end 5000 --era-index era_index.sqlite
python -m miner_forensics index-era --find-slope 9 --window 200 --era-index era_index.sqlite
python -m miner_forensics analyze <addr1> <addr2> --trace-hops 4 --era-index era_index.sqlite
python -m miner_forensics analyze <addr1> <addr2> --electrum-url tcp://127.0.0.1:50001 --rpc-url http://user:pass@127.0.0.1:8332
```

Clear the local SQLite cache:

```bash
python -m miner_forensics cache-clear
```

## Forensic Signals & Satoshi Attribution Analyzed (16 / 16 Approaches Covered Across 18 Analyzers)

0. **Per-Wallet Satoshi / Patoshi Attribution (`patoshi.py`)**: Scores each wallet against published Patoshi criteria — active block window (`0..54,316`), OrganOfCorti/TechMiX nonce LSB subranges (`[0..9] U [19..58]`), zero timestamp inversions, 300s inter-block floor (`>= #500`), coinbase spend dormancy (Whale Alert 2020), and BitMEX Research (2018) late-window sensitivity caveats.
1. **Nonce & Patoshi LSB Distribution (`nonce_patterns`)**: Checks restricted 32-bit nonce byte patterns (such as the historical Patoshi `[0..9] U [19..58]` LSB band and subbands) and runs Kolmogorov-Smirnov distribution tests when sample sizes permit.
2. **Nonce Hex Nibbles (`nonce_nibbles`)**: Tests Oskarsdottir & Mallett (2021) Z-Anomaly (penultimate zero) and P-Anomaly (first-nibble `0..3`) distributions.
3. **CPU vs. 2010 GPU Hardware Generation (`hardware_generation`)**: Classifies 2009–mid-2010 host little-endian CPUs (`MSB < 16`) vs. late-2010 `ByteReverse`/`getwork` GPUs (`LSB < 16` outside Patoshi) and rapid multi-GPU `extraNonce` turnover.
4. **ExtraNonce Continuity & Implied Hash Rate (`extranonce_continuity`)**: In pre-BIP34 blocks, interleaves timestamps and coinbase `extraNonce` values across wallets to detect continuous linear progression and estimate implied device MH/s; post-BIP34 compares Stratum `extraNonce` slot sizes.
5. **Neighbor-Block RANSAC Slope Cloud (`neighbor_ransac_cloud`)**: Fetches `+-N` surrounding pre-BIP34 blocks (`--neighbor-window 50` / `--deep`) and decomposes continuous linear extraNonce slopes via RANSAC to match even 1-block non-Patoshi wallets.
6. **Version-Rolling / AsicBoost Bitmasks (`version_rolling`)**: Decomposes block `nVersion` into BIP320 (`0x1fffe000`) and non-standard firmware bits.
7. **Coinbase Pool & Template Structure (`coinbase_structure`)**: Parses BIP34 height, push tokens, ASCII pool/worker tags, AuxPoW commitments (`fabe6d6d`), witness data, and tx version/sequence defaults.
8. **Coinbase Output & Merged-Mining Protocols (`coinbase_outputs`)**: Identifies SegWit witness commitments, `RSKBLOCK`, `syscoin`, `EXSAT`, `COREDAO`, and payout script types.
9. **Clock Skew & Temporal Era (`clock_skew_and_era`)**: Penalizes multi-year gaps (implausible for one physical device) and compares `timestamp - mediantime` distributions.
10. **Inter-Block Time Differences (`block_time_differences`)**: Tests cross-wallet timestamp inversions (Lerner 2020), consecutive ultra-short intervals (Neudecker & Hartenstein 2019; Li et al. 2020), Patoshi `>= 300s` floor consistency, and UTC schedule cosine similarity.
11. **Block Construction Policy (`block_policy`)**: Compares empty-block rate and weight utilization within overlapping eras.
12. **On-Chain Transaction Graph + Dust Hygiene (`onchain_graph`)**: Detects Common-Input-Ownership (CIOH) co-spends (excluding CoinJoin heuristics), direct transfers, shared sweep destinations, and shared non-dust funding sources (filtering `<50,000` sat tribute/spam dust).
13. **Dust-Aware Guarded Multi-Hop & Bidirectional BFS (`peel_chain_2hop`)**: Expands up to `--trace-hops 4` (`2` forward sweep/change hops + `2` backward funding hops) via meet-in-the-middle BFS across non-hub addresses, rescuing dusted early wallets whose non-dust activity stays `<= 10` txs while blocking exchange hubs (Kappos et al. 2022 `findNext2`; Moser & Narayanan 2022).
14. **ECDSA DER Signature Forensics (`ecdsa_signatures`)**: Parses outgoing DER `(r, s)` signatures for legacy High-S, modern Low-R grinding, DER byte lengths, `65B`/`33B` pubkeys, and nonce `r`-value collisions (Breitner & Heninger 2019).
15. **Synchronized Dormant Awakening (`dormant_awakening`)**: Detects long-dormant (`>= 1y`) wallets awakening in the same block window without co-spending.
16. **Cross-Chain Hard-Fork Key Reuse (`crosschain_fork_reuse`)**: Queries Bitcoin Cash (Haskoin) and Bitcoin SV (WhatsOnChain) with `--cross-chain` / `--deep` to detect shared post-fork key sweeps.
17. **Circadian Rhythm & Sleep-Window Profiling (`circadian_sleep`)**: Applies finite-sample Rayleigh tests, circular `6h/8h` sleep-gap scans (including Karaivanov's `05:00-11:00 UTC` benchmark), and Mardia–Watson–Wheeler two-sample tests across outgoing spends, `extraNonce` restarts, and mined blocks.
18. **Wallet Construction & Pubkey-Era Habits (`tx_behavior`)**: Supporting comparison of outgoing tx versions, RBF, anti-fee-sniping locktime, BIP69 ordering, guarded change index bias (`GetRand(2)` vs. fixed index), zero/legacy fee tiers, and `65B` uncompressed vs. `33B` compressed pubkeys.

## Testing

Run the fast offline test suite (unit, branch-coverage, mocked HTTP fetcher/fork/CLI, PDF/HTML export, and ~200-tx Satoshi-era & adversarial scenario tests):

```bash
pytest -v -m "not live"
```

Run the full suite including live Bitcoin mainnet calibration smoke tests (`blockchain.info` / `blockstream.info` / `mempool.space`):

```bash
pytest -v
```

## Honest Limitations

- Bitcoin blocks contain **no explicit hardware IDs** (no CPU/GPU serial numbers, MAC addresses, or IPs).
- Modern pool mining hides individual worker hardware behind the pool's own coinbase template; two wallets paid by the same public pool share pool-level signatures, not proof of one physical device.
- Uniform random 32-bit nonces across standard ASICs are non-discriminating and are deliberately given low weight.
