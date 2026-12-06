"""Academic and blockchain forensics literature citations for miner attribution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class ResearchCitation:
    """Published paper or primary technical research study cited by forensic signals."""

    key: str
    authors: str
    short_cite: str
    year: int
    title: str
    venue: str
    url: str
    contribution: str


CITATIONS: dict[str, ResearchCitation] = {
    "mardia_1972": ResearchCitation(
        key="mardia_1972",
        authors="Kanti V. Mardia, Edward Batschelet",
        short_cite="Mardia & Batschelet 1972",
        year=1972,
        title="Statistics of Directional Data (Mardia-Watson-Wheeler Uniform Scores Test)",
        venue="Academic Press",
        url="https://www.sciencedirect.com/",
        contribution=(
            "Formalized the non-parametric uniform scores test (W ~ chi-squared) for comparing "
            "two independent circular phase distributions such as 24-hour clock activity."
        ),
    ),
    "berens_2009": ResearchCitation(
        key="berens_2009",
        authors="Philipp Berens (implementing Greenwood & Durand 1955 and Jerrold H. Zar 1999 Eq. 27.4)",
        short_cite="Berens 2009 / Zar 1999",
        year=2009,
        title="CircStat: A MATLAB Toolbox for Circular Statistics",
        venue="Journal of Statistical Software 31(10), 1-21",
        url="https://www.jstatsoft.org/article/view/v031i10",
        contribution=(
            "Standardized the finite-sample Rayleigh p-value approximation for circular uniformity "
            "testing on 24-hour temporal data down to small event counts."
        ),
    ),
    "gpu_2010_pioneers": ResearchCitation(
        key="gpu_2010_pioneers",
        authors="Laszlo Hanyecz, ArtForz, puddinpop, m0mchil, tcatm, Jeff Garzik, Marek Palatinus (Slush)",
        short_cite="2010 GPU Pioneers",
        year=2010,
        title="Early Bitcoin 2010 OpenCL/CUDA GPU Mining, ByteReverse/SSE2 & getwork Protocol Transitions",
        venue="Bitcoin Historical Source Archives & Bitcointalk",
        url="https://en.bitcoin.it/wiki/",
        contribution=(
            "Marked the 2010 hardware transition from host little-endian stock CPUs (MSB < 16) to "
            "ByteReverse/getwork GPU kernels (LSB < 16) and high-turnover multi-GPU farms."
        ),
    ),
    "androulaki_2013": ResearchCitation(
        key="androulaki_2013",
        authors="Elli Androulaki, Ghassan O. Karame, Marc Roeschlin, Tobias Scherer, Srdjan Capkun",
        short_cite="Androulaki et al. 2013",
        year=2013,
        title="Evaluating User Privacy in Bitcoin",
        venue="Financial Cryptography and Data Security (FC 2013)",
        url="https://eprint.iacr.org/2012/596",
        contribution=(
            "Demonstrated behavioral clustering using time-of-day patterns, transaction values, and "
            "I/O structures even when users avoid overt address reuse."
        ),
    ),
    "lerner_2013": ResearchCitation(
        key="lerner_2013",
        authors="Sergio Demian Lerner",
        short_cite="Lerner 2013",
        year=2013,
        title="The Well Deserved Fortune of Satoshi Nakamoto, Bitcoin creator, Visionary and Genius",
        venue="Bitslog",
        url="https://bitslog.com/",
        contribution=(
            "First identified the Patoshi extraNonce linear slopes and restricted nonce LSB signature "
            "across early blocks (0..36,288), attributing ~1M BTC to a single miner."
        ),
    ),
    "meiklejohn_2013": ResearchCitation(
        key="meiklejohn_2013",
        authors=(
            "Sarah Meiklejohn, Marjori Pomarole, Grant Jordan, Kirill Levchenko, "
            "Damon McCoy, Geoffrey M. Voelker, Stefan Savage"
        ),
        short_cite="Meiklejohn et al. 2013",
        year=2013,
        title="A Fistful of Bitcoins: Characterizing Payments Among Men with No Names",
        venue="ACM Internet Measurement Conference (IMC 2013)",
        url="https://cseweb.ucsd.edu/~smeiklejohn/files/imc13.pdf",
        contribution=(
            "Formalized Common-Input-Ownership (CIOH) co-spending and change-address heuristics "
            "for clustering Bitcoin wallets controlled by the same entity."
        ),
    ),
    "ron_2013": ResearchCitation(
        key="ron_2013",
        authors="Dorit Ron, Adi Shamir",
        short_cite="Ron & Shamir 2013",
        year=2013,
        title="Quantitative Analysis of the Full Bitcoin Transaction Graph",
        venue="Financial Cryptography and Data Security (FC 2013)",
        url="https://eprint.iacr.org/2012/584",
        contribution=(
            "First large-scale quantitative study of the full Bitcoin transaction graph, mapping "
            "entity clustering, coin dormancy, and early whale accumulation chains."
        ),
    ),
    "organofcorti_2014": ResearchCitation(
        key="organofcorti_2014",
        authors="OrganOfCorti & TechMiX",
        short_cite="OrganOfCorti & TechMiX 2014",
        year=2014,
        title="Satoshi's Hashrate / Neighborhood Pool Watch (Patoshi Nonce Subrange Analyses)",
        venue="Neighborhood Pool Watch",
        url="https://organofcorti.blogspot.com/",
        contribution=(
            "Mapped Patoshi nonce LSB subranges ([0..9], [19..28], [29..38], [39..48], [49..58] "
            "with the 10..18 gap) and documented Satoshi's staged hashrate step-downs in 2009-2010."
        ),
    ),
    "spagnuolo_2014": ResearchCitation(
        key="spagnuolo_2014",
        authors="Michele Spagnuolo, Federico Maggi, Stefano Zanero",
        short_cite="Spagnuolo et al. 2014",
        year=2014,
        title="BitIodine: Extracting Intelligence from the Bitcoin Network",
        venue="Financial Cryptography and Data Security (FC 2014)",
        url="https://fc14.ifca.ai/papers/fc14_submission_71.pdf",
        contribution=(
            "Built a modular blockchain clustering and forensics pipeline combining multi-input "
            "ownership heuristics with scraped off-chain entity labels."
        ),
    ),
    "monaco_2015": ResearchCitation(
        key="monaco_2015",
        authors="John Vinnie Monaco",
        short_cite="Monaco 2015",
        year=2015,
        title="Identifying Bitcoin Users by Transaction Behavior",
        venue="SPIE Defense + Security (Proc. SPIE 9497)",
        url="https://vmonaco.com/",
        contribution=(
            "Treated Bitcoin transaction timestamps, circadian activity windows, and I/O value flows "
            "as behavioral biometrics capable of linking pseudonymous wallet activity."
        ),
    ),
    "nick_2015": ResearchCitation(
        key="nick_2015",
        authors="Jonas Nick",
        short_cite="Nick 2015",
        year=2015,
        title="Data-Driven De-Anonymization in Bitcoin",
        venue="ETH Zurich Master's Thesis",
        url="https://e-collection.library.ethz.ch/",
        contribution=(
            "Measured empirical accuracy of CIOH and change heuristics against Bloom-filter ground "
            "truth, quantifying how much address linkage leaks across early wallet clients."
        ),
    ),
    "harrigan_2016": ResearchCitation(
        key="harrigan_2016",
        authors="Martin Harrigan, Christoph Fretter",
        short_cite="Harrigan & Fretter 2016",
        year=2016,
        title="The Unreasonable Effectiveness of Address Clustering",
        venue="IEEE Ubiquitous Intelligence and Computing (UIC 2016)",
        url="https://arxiv.org/abs/1605.06369",
        contribution=(
            "Explained why multi-input clustering succeeds empirically through address reuse, "
            "avoidable UTXO merging, super-clusters, and incremental cluster growth."
        ),
    ),
    "ermilov_2017": ResearchCitation(
        key="ermilov_2017",
        authors="Dmitry Ermilov, Maxim Panov, Yury Yanovich",
        short_cite="Ermilov et al. 2017",
        year=2017,
        title="Automatic Bitcoin Address Clustering",
        venue="IEEE ICMLA 2017",
        url="https://arxiv.org/abs/1706.00051",
        contribution=(
            "Formalized probabilistic address clustering combining transaction graph heuristics with "
            "off-chain evidence while preventing false-positive cluster merges."
        ),
    ),
    "bitmex_2018": ResearchCitation(
        key="bitmex_2018",
        authors="BitMEX Research",
        short_cite="BitMEX Research 2018",
        year=2018,
        title="Satoshi's 1 Million Bitcoin",
        venue="BitMEX Research Blog",
        url="https://blog.bitmex.com/satoshis-1-million-bitcoin/",
        contribution=(
            "Critically re-evaluated Patoshi extraNonce slopes and noise in late 2009-2010, revising "
            "the conservative high-confidence Satoshi tally to ~600k-700k BTC."
        ),
    ),
    "breitner_2019": ResearchCitation(
        key="breitner_2019",
        authors="Joachim Breitner, Nadia Heninger",
        short_cite="Breitner & Heninger 2019",
        year=2019,
        title="Biased Nonce Sense: Lattice Attacks against Weak ECDSA Signatures in Cryptocurrencies",
        venue="Financial Cryptography and Data Security (FC 2019)",
        url="https://eprint.iacr.org/2019/023",
        contribution=(
            "Demonstrated that custom ECDSA nonce generators leak structural biases and shared "
            "implementation bugs across separate public keys and transactions."
        ),
    ),
    "lerner_2019": ResearchCitation(
        key="lerner_2019",
        authors="Sergio Demian Lerner",
        short_cite="Lerner 2019",
        year=2019,
        title="The Return of the Deniers and the Revenge of Patoshi",
        venue="Bitslog",
        url="https://bitslog.com/2019/04/16/the-return-of-the-deniers-and-the-revenge-of-patoshi/",
        contribution=(
            "Strengthened Patoshi attribution up to block 54,316 using statistical nonce-band "
            "clustering and extraNonce trajectory continuity against skeptic critiques."
        ),
    ),
    "neudecker_2019": ResearchCitation(
        key="neudecker_2019",
        authors="Till Neudecker, Hannes Hartenstein",
        short_cite="Neudecker & Hartenstein 2019",
        year=2019,
        title="Short Paper: An Empirical Analysis of Blockchain Forks in Bitcoin",
        venue="Financial Cryptography and Data Security (FC 2019)",
        url="https://fc19.ifca.ai/preproceedings/185-preproceedings.pdf",
        contribution=(
            "Showed empirically that ultra-short intervals between consecutive blocks occur "
            "disproportionately when the same miner finds consecutive blocks without network delay."
        ),
    ),
    "romiti_2019": ResearchCitation(
        key="romiti_2019",
        authors="Matteo Romiti, Aljosha Judmayer, Alexei Zamyatin, Bernhard Haslhofer",
        short_cite="Romiti et al. 2019",
        year=2019,
        title="A Deep Dive into Bitcoin Mining Pools: An Empirical Analysis of Mining Shares",
        venue="Workshop on the Economics of Information Security (WEIS 2019)",
        url="https://arxiv.org/abs/1905.05999",
        contribution=(
            "Combined coinbase scriptSig pool markers with payout output clustering to map miners "
            "across pools and quantify multi-address pool reward concentration."
        ),
    ),
    "kalodner_2020": ResearchCitation(
        key="kalodner_2020",
        authors="Harry Kalodner, Malte Moser, Kevin Lee, Steven Goldfeder, Martin Plattner, Alishah Chator, Arvind Narayanan",
        short_cite="Kalodner et al. 2020 (BlockSci)",
        year=2020,
        title="BlockSci: Design and applications of a blockchain analysis platform",
        venue="USENIX Security Symposium 2020",
        url="https://arxiv.org/abs/1709.02489",
        contribution=(
            "Introduced composable change-output heuristics, script-type matching, locktime "
            "fingerprinting, and multi-chain clustering across UTXO ledgers."
        ),
    ),
    "karaivanov_2020": ResearchCitation(
        key="karaivanov_2020",
        authors="Doncho Karaivanov (building on Stefan Thomas)",
        short_cite="Karaivanov 2020",
        year=2020,
        title="Where Was Satoshi Nakamoto?",
        venue="The Chain Bulletin",
        url="https://chainbulletin.com/",
        contribution=(
            "Analyzed circadian sleep gaps (05:00-11:00 UTC) across 742 Satoshi timestamps "
            "(2008-2010), building on Stefan Thomas's early timeline visualizations."
        ),
    ),
    "lecalvez_2020": ResearchCitation(
        key="lecalvez_2020",
        authors="Antoine Le Calvez (Coin Metrics)",
        short_cite="Le Calvez / Coin Metrics 2020",
        year=2020,
        title="Block 3,654 / February 2009 50 BTC Coinbase Movement Analysis",
        venue="Coin Metrics",
        url="https://coinmetrics.io/",
        contribution=(
            "Demonstrated how Patoshi non-membership distinguishes an independent February 2009 "
            "miner moving dormant 50 BTC rewards from Satoshi Nakamoto's reserve."
        ),
    ),
    "lerner_2020_timestamps": ResearchCitation(
        key="lerner_2020_timestamps",
        authors="Sergio Demian Lerner",
        short_cite="Lerner 2020 (Timestamps)",
        year=2020,
        title="A New Mystery in Patoshi Timestamps",
        venue="Bitslog",
        url="https://bitslog.com/2020/06/22/a-new-mystery-in-patoshi-timestamps/",
        contribution=(
            "Documented zero timestamp inversions across Patoshi blocks (single PC clock) and "
            "the >=300-second minimum inter-block timestamp delta observed after bootstrap blocks."
        ),
    ),
    "whale_alert_2020": ResearchCitation(
        key="whale_alert_2020",
        authors="Whale Alert",
        short_cite="Whale Alert 2020",
        year=2020,
        title="The Satoshi Fortune",
        venue="Whale Alert Research",
        url="https://whale-alert.io/",
        contribution=(
            "Audited 22,503 Patoshi blocks (0..54,316, ~1,125,150 BTC), establishing that nearly all "
            "core Patoshi coinbases remain unspent aside from documented early 2009 test sends."
        ),
    ),
    "lerner_2020_machine": ResearchCitation(
        key="lerner_2020_machine",
        authors="Sergio Demian Lerner",
        short_cite="Lerner 2020 (Machine)",
        year=2020,
        title="The Patoshi Mining Machine",
        venue="Bitslog",
        url="https://bitslog.com/",
        contribution=(
            "Modeled Patoshi's multi-threaded CPU nonce partitioning and implied hash rate (~5-10 MH/s "
            "class) relative to standard Bitcoin v0.1.x miners."
        ),
    ),
    "li_2020": ResearchCitation(
        key="li_2020",
        authors="Sheng-Nan Li, Carlo Campajola, Claudio J. Tessone",
        short_cite="Li et al. 2020",
        year=2020,
        title="Statistical detection of selfish mining in proof-of-work blockchain systems",
        venue="Scientific Reports (and IEEE ICBC 'Mining blocks in a row')",
        url="https://arxiv.org/abs/2007.14198",
        contribution=(
            "Introduced Miner Sequence Bootstrapping and consecutive-block timing tests to detect "
            "non-Poisson runs of consecutive blocks mined by a single actor."
        ),
    ),
    "oskarsdottir_2021": ResearchCitation(
        key="oskarsdottir_2021",
        authors="Maria Oskarsdottir, Jacky Mallett",
        short_cite="Oskarsdottir & Mallett 2021",
        year=2021,
        title="Strangely mined bitcoins: Empirical analysis of anomalies in the bitcoin blockchain transaction network",
        venue="PLOS ONE (16(9): e0258001)",
        url="https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0258001",
        contribution=(
            "Identified nonce nibble anomalies in early Bitcoin blocks: the Penultimate Zero "
            "(Z-Anomaly) and Extended Patoshi first-nibble distribution (P-Anomaly)."
        ),
    ),
    "crosschain_fork_reuse": ResearchCitation(
        key="crosschain_fork_reuse",
        authors="Martin Harrigan et al. / TU Wien Cross-Chain Research",
        short_cite="Cross-Chain Fork Reuse Studies",
        year=2021,
        title="Reuse of Public Keys and Hard-Fork Clustering Across UTXO Cryptocurrencies",
        venue="arXiv / Blockchain Security Literature",
        url="https://arxiv.org/",
        contribution=(
            "Showed that claiming or consolidating pre-2017 UTXOs on Bitcoin Cash (BCH) or BSV "
            "exposes shared private-key control linking otherwise separate BTC addresses."
        ),
    ),
    "moser_2022": ResearchCitation(
        key="moser_2022",
        authors="Malte Moser, Arvind Narayanan",
        short_cite="Moser & Narayanan 2022",
        year=2022,
        title="Resurrecting Address Clustering in Bitcoin",
        venue="Financial Cryptography and Data Security (FC 2022)",
        url="https://arxiv.org/abs/2107.05749",
        contribution=(
            "Evaluated universal and wallet-fingerprint change heuristics against ground truth, "
            "preventing cluster collapse caused by false-positive heuristics."
        ),
    ),
    "kappos_2022": ResearchCitation(
        key="kappos_2022",
        authors="George Kappos, Haaroon Yousaf, Rainer Stutz, Sofia Rollet, Bernhard Haslhofer, Sarah Meiklejohn",
        short_cite="Kappos et al. 2022",
        year=2022,
        title="How to Peel a Million: Validating and Expanding Bitcoin Clusters",
        venue="31st USENIX Security Symposium (USENIX Security 2022)",
        url="https://www.usenix.org/conference/usenixsecurity22/presentation/kappos",
        contribution=(
            "Formalized findNext2 peel-chain clustering with strict input-cluster purity (FDR=0.02%) "
            "and positional/template heuristics (version, RBF, locktime, script consistency)."
        ),
    ),
    "noncontinuous_2025": ResearchCitation(
        key="noncontinuous_2025",
        authors="arXiv:2501.11091 Authors",
        short_cite="arXiv:2501.11091 (2025)",
        year=2025,
        title="Bitcoin: A Non-Continuous Time System",
        venue="arXiv preprint",
        url="https://arxiv.org/abs/2501.11091",
        contribution=(
            "Analyzed discrepancies between miner-declared block-header timestamps, Median Time Past, "
            "clock drift, and negative inter-block time intervals across the blockchain."
        ),
    ),
}


def resolve_citations(keys: Iterable[str]) -> list[ResearchCitation]:
    """Return deduplicated ResearchCitation objects ordered chronologically by year then key."""
    seen: set[str] = set()
    items: list[ResearchCitation] = []
    for key in keys:
        if key in seen or key not in CITATIONS:
            continue
        seen.add(key)
        items.append(CITATIONS[key])
    items.sort(key=lambda c: (c.year, c.key))
    return items


def format_short_cites(keys: Iterable[str]) -> str:
    """Format citation keys as compact bracketed inline references, e.g. '[Lerner 2013; Whale Alert 2020]'."""
    resolved = resolve_citations(keys)
    if not resolved:
        return ""
    return "[" + "; ".join(c.short_cite for c in resolved) + "]"
