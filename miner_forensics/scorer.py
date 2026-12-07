"""Forensic signal aggregation, verdict assignment, caveats, and wallet clustering."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime, timezone

from miner_forensics.analyzer import ALL_ANALYZERS
from miner_forensics.citations import resolve_citations
from miner_forensics.models import (
    AnalysisReport,
    ClusterEntityAttribution,
    ConfidenceLevel,
    EntityAttribution,
    PairAnalysis,
    SatoshiAssessment,
    SignalResult,
    WalletProfile,
)
from miner_forensics.patoshi import PATOSHI_MAX_HEIGHT, assess_satoshi_attribution


def _has_outgoing_tx(wallet: WalletProfile) -> bool:
    """Return True if wallet has at least one non-coinbase outgoing spend transaction."""
    for tx in wallet.txs:
        if tx.is_coinbase:
            continue
        if any(inp.address == wallet.target_id for inp in tx.inputs):
            return True
    return False


def _weighted_mean(signals: list[SignalResult]) -> float | None:
    active = [s for s in signals if s.score is not None and s.weight > 0.0]
    if not active:
        return None
    total_w = sum(s.weight for s in active)
    return sum((s.score or 0.0) * s.weight for s in active) / total_w


def _determine_verdict(score: float, has_evidence: bool) -> str:
    if not has_evidence:
        return "Insufficient / No Link Evidence"
    if score >= 80.0:
        return "Strongly Linked"
    if score >= 65.0:
        return "Probably Linked"
    if score >= 45.0:
        return "Weakly / Ambiguously Linked"
    if score >= 25.0:
        return "Unlikely Linked"
    return "Independent / Unrelated"


def _determine_confidence(
    wa: WalletProfile,
    wb: WalletProfile,
    signals: list[SignalResult],
    overall_score: float,
    has_evidence: bool,
) -> ConfidenceLevel:
    if not has_evidence:
        return "low"

    if any(
        s.name in ("onchain_graph", "peel_chain_2hop", "crosschain_fork_reuse", "ecdsa_signatures")
        and s.score is not None
        and s.score >= 85.0
        and s.confidence == "high"
        for s in signals
    ):
        return "high"

    high_sigs = sum(1 for s in signals if s.score is not None and s.confidence == "high" and s.weight >= 1.2)
    med_or_high = sum(1 for s in signals if s.score is not None and s.confidence in ("medium", "high") and s.weight >= 1.0)
    min_blocks = min(len(wa.mined_blocks), len(wb.mined_blocks))

    if high_sigs >= 2 or (min_blocks >= 4 and med_or_high >= 3):
        return "high"
    if med_or_high >= 2 or overall_score >= 70.0 or overall_score <= 20.0:
        return "medium"
    return "low"


def score_pair(
    wa: WalletProfile,
    wb: WalletProfile,
    satoshi_a: SatoshiAssessment | None = None,
    satoshi_b: SatoshiAssessment | None = None,
) -> PairAnalysis:
    """Run all forensic analyzers on a wallet pair and compute decomposed correlation scores."""
    signals = [fn(wa, wb) for fn in ALL_ANALYZERS]
    sa = satoshi_a if satoshi_a is not None else assess_satoshi_attribution(wa)
    sb = satoshi_b if satoshi_b is not None else assess_satoshi_attribution(wb)
    miner_sigs = [s for s in signals if s.category in ("miner_hardware", "miner_software")]
    onchain_sigs = [s for s in signals if s.category == "onchain_graph"]

    miner_score = _weighted_mean(miner_sigs)
    onchain_score = _weighted_mean(onchain_sigs)
    graph_sig = next((s for s in signals if s.name == "onchain_graph"), None)
    clock_sig = next((s for s in signals if s.name == "clock_skew_and_era"), None)
    cb_sig = next((s for s in signals if s.name == "coinbase_structure"), None)

    strong_onchain_sigs = [
        s
        for s in onchain_sigs
        if s.score is not None
        and (
            s.name == "onchain_graph"
            or (s.name == "peel_chain_2hop" and s.score >= 75.0)
            or (s.name == "ecdsa_signatures" and s.score >= 90.0)
            or (s.name == "dormant_awakening" and s.score >= 75.0)
            or (s.name == "crosschain_fork_reuse" and s.score >= 75.0)
        )
    ]
    has_strong_onchain = bool(strong_onchain_sigs)
    max_strong_onchain = max((s.score or 0.0) for s in strong_onchain_sigs) if strong_onchain_sigs else 0.0
    has_any_onchain = any(s.score is not None for s in onchain_sigs)
    has_evidence = (miner_score is not None) or has_any_onchain

    caveats: list[str] = []

    if miner_score is not None and has_strong_onchain and onchain_score is not None:
        overall = 0.55 * miner_score + 0.45 * onchain_score
        if max_strong_onchain >= 90.0:
            overall = max(overall, 82.0)
    elif miner_score is not None:
        overall = miner_score
        if has_any_onchain and onchain_score is not None:
            # Small +-5 point adjustment from supporting wallet/signing habits without overpowering miner hardware
            delta = max(-5.0, min(5.0, (onchain_score - 50.0) * 0.15))
            overall = max(0.0, min(100.0, overall + delta))
    elif has_strong_onchain and onchain_score is not None:
        overall = onchain_score
        if max_strong_onchain >= 90.0:
            overall = max(overall, 85.0)
    elif has_any_onchain and onchain_score is not None:
        # Weak spending/signing habits alone cannot strongly link two wallets
        overall = min(55.0, onchain_score)
        caveats.append(
            "Neither wallet shows shared mined blocks or direct on-chain graph links; score reflects weak spending/signing habits only."
        )
    else:
        overall = 0.0
        caveats.append(
            "No mined blocks on at least one wallet and no direct/1-hop on-chain graph links in the fetched tx window."
        )

    # Era-gap guard: same physical mining hardware across >5 years without on-chain CIOH/fork proof is implausible
    era_gap_years = (clock_sig.evidence.get("era_gap_years") or 0.0) if clock_sig else 0.0
    if era_gap_years > 5.0 and not (has_strong_onchain and max_strong_onchain >= 75.0):
        overall = min(overall, 35.0)
        caveats.append(
            f"Mined blocks are {era_gap_years:.1f} years apart — same physical mining device is implausible."
        )

    # Public pool caveat
    if cb_sig and cb_sig.evidence.get("pools_a") and cb_sig.evidence.get("pools_b"):
        shared = set(cb_sig.evidence["pools_a"]) & set(cb_sig.evidence["pools_b"])
        if shared:
            caveats.append(
                f"Both wallets receive blocks from public pool {sorted(shared)[0]}; pool templates indicate "
                "shared pool software/infrastructure rather than proving one unique physical device."
            )

    if len(wa.mined_blocks) == 1 or len(wb.mined_blocks) == 1:
        if miner_score is not None:
            caveats.append(
                "At least one target has only 1 mined block analyzed; statistical nonce/clock tests have limited sample size."
            )

    # Single-Block / Zero-Tx Information Ceiling Guardrail:
    # Two unspent 1-block wallets with 0 outgoing txs and no distinguishing breakthrough signal
    # cannot be reliably clustered on generic v1/empty/clock compatibility alone.
    single_unspent_ceiling_hit = False
    if (
        len(wa.mined_blocks) == 1
        and len(wb.mined_blocks) == 1
        and not _has_outgoing_tx(wa)
        and not _has_outgoing_tx(wb)
        and not has_strong_onchain
    ):
        sig_by_name = {s.name: s for s in signals}
        has_breakthrough = any(
            (sig_by_name.get(name) is not None)
            and (sig_by_name[name].score is not None)
            and (float(sig_by_name[name].score or 0.0) >= thresh)
            for name, thresh in (
                ("neighbor_ransac_cloud", 72.0),
                ("extranonce_continuity", 80.0),
                ("nonce_patterns", 80.0),
                ("coinbase_structure", 80.0),
                ("coinbase_outputs", 80.0),
                ("block_policy", 74.0),
                ("version_rolling", 80.0),
                ("clock_skew_and_era", 76.0),
            )
        )
        if not has_breakthrough and overall > 62.0:
            overall = 62.0
            single_unspent_ceiling_hit = True
            caveats.append(
                "Single-block information ceiling reached: both wallets mined only 1 unspent block with 0 outgoing "
                "transactions and no distinguishing RANSAC track, cohort expansion, fork/airdrop spend, custom "
                "coinbase/P2PK/AuxPoW marker, or intra-block template fingerprint — score capped below cluster threshold."
            )

    if wa.notes or wb.notes:
        if any("sampled" in n or "analyzed" in n for n in wa.notes + wb.notes):
            caveats.append("Partial transaction history window analyzed; deeper un-fetched txs could exist.")

    # Satoshi-era Patoshi vs non-Patoshi divergence caveat
    if sa.satoshi_score is not None and sb.satoshi_score is not None:
        both_early = (
            wa.mined_blocks
            and wb.mined_blocks
            and max(b.height for b in wa.mined_blocks) <= PATOSHI_MAX_HEIGHT
            and max(b.height for b in wb.mined_blocks) <= PATOSHI_MAX_HEIGHT
        )
        if both_early and (
            (sa.classification == "Likely Patoshi (Satoshi)" and "Non-Patoshi" in sb.classification)
            or (sb.classification == "Likely Patoshi (Satoshi)" and "Non-Patoshi" in sa.classification)
        ):
            caveats.append(
                "Both mined in the 2009-2010 era, but one exhibits the Patoshi fingerprint while the other "
                "does not (Lerner 2013/2019; OrganOfCorti & TechMiX 2014)."
            )
        elif both_early and any(
            b.height > 20_000 for b in wa.mined_blocks + wb.mined_blocks
        ):
            caveats.append(
                "Blocks above height #20,000 fall outside BitMEX Research (2018) strictest early-2009 core window."
            )

    overall = round(max(0.0, min(100.0, overall)), 1)
    verdict = _determine_verdict(overall, has_evidence)
    confidence: ConfidenceLevel = (
        "low" if single_unspent_ceiling_hit else _determine_confidence(wa, wb, signals, overall, has_evidence)
    )

    return PairAnalysis(
        wallet_a=wa.target_id,
        wallet_b=wb.target_id,
        overall_score=overall,
        miner_score=round(miner_score, 1) if miner_score is not None else None,
        onchain_score=round(onchain_score, 1) if onchain_score is not None else None,
        verdict=verdict,
        confidence=confidence,
        signals=signals,
        caveats=caveats,
    )


def cluster_wallets(
    wallets: list[WalletProfile],
    pairs: list[PairAnalysis],
    threshold: float = 65.0,
) -> list[list[str]]:
    """Group wallets into connected components based on pairwise correlation >= threshold."""
    adj: dict[str, set[str]] = defaultdict(set)
    for w in wallets:
        adj[w.target_id] = set()

    for p in pairs:
        if p.verdict != "Insufficient / No Link Evidence" and p.overall_score >= threshold:
            adj[p.wallet_a].add(p.wallet_b)
            adj[p.wallet_b].add(p.wallet_a)

    visited: set[str] = set()
    clusters: list[list[str]] = []
    for w in wallets:
        tid = w.target_id
        if tid in visited:
            continue
        comp: list[str] = []
        queue = deque([tid])
        visited.add(tid)
        while queue:
            cur = queue.popleft()
            comp.append(cur)
            for nxt in sorted(adj[cur]):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        clusters.append(comp)

    clusters.sort(key=lambda c: (-len(c), c[0]))
    return clusters


def build_cluster_attributions(
    wallets: list[WalletProfile],
    clusters: list[list[str]],
) -> list[ClusterEntityAttribution]:
    """Aggregate real-world OSINT attributions per detected cluster, preserving exact source wallets."""
    wallet_by_id = {w.target_id: w for w in wallets}
    results: list[ClusterEntityAttribution] = []

    for idx, cluster in enumerate(clusters, start=1):
        attrs: list[EntityAttribution] = []
        seen: set[tuple[str, str, str]] = set()
        for tid in cluster:
            w = wallet_by_id.get(tid)
            attr = w.entity_attribution if w is not None else None
            if attr is None:
                continue
            dedup_key = (
                attr.source or "Arkham",
                attr.entity_name.strip().lower(),
                attr.source_wallet.strip(),
            )
            if dedup_key not in seen:
                seen.add(dedup_key)
                attrs.append(attr)

        distinct_names = {a.entity_name.strip().lower() for a in attrs if a.entity_name.strip()}
        results.append(
            ClusterEntityAttribution(
                cluster_index=idx,
                wallets=list(cluster),
                attributions=attrs,
                conflict=len(distinct_names) > 1,
            )
        )

    return results


def analyze_wallets(
    wallets: list[WalletProfile],
    cluster_threshold: float = 65.0,
    progress_callback: Callable[[int, int, str], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> AnalysisReport:
    """Analyze all unique pairs across `wallets`, assess Patoshi attribution, and cite literature."""
    if cancel_check is not None and cancel_check():
        raise InterruptedError("Analysis cancelled")
    satoshi_assessments = [assess_satoshi_attribution(w) for w in wallets]
    pairs: list[PairAnalysis] = []
    total_pairs = len(wallets) * (len(wallets) - 1) // 2
    if progress_callback is not None:
        progress_callback(0, total_pairs, "scoring")

    completed_pairs = 0
    step = max(1, total_pairs // 40)
    for i in range(len(wallets)):
        for j in range(i + 1, len(wallets)):
            if cancel_check is not None and cancel_check():
                raise InterruptedError("Analysis cancelled")
            pairs.append(
                score_pair(
                    wallets[i],
                    wallets[j],
                    satoshi_a=satoshi_assessments[i],
                    satoshi_b=satoshi_assessments[j],
                )
            )
            completed_pairs += 1
            if progress_callback is not None and (
                completed_pairs % step == 0 or completed_pairs == total_pairs
            ):
                progress_callback(completed_pairs, total_pairs, "scoring")

    if cancel_check is not None and cancel_check():
        raise InterruptedError("Analysis cancelled")
    if progress_callback is not None:
        progress_callback(total_pairs, total_pairs, "finalizing")

    citation_keys: list[str] = []
    for sa in satoshi_assessments:
        citation_keys.extend(sa.citations)
        for chk in sa.checks:
            citation_keys.extend(chk.citations)
    for pair in pairs:
        for sig in pair.signals:
            citation_keys.extend(sig.citations)

    references = [asdict(c) for c in resolve_citations(citation_keys)]
    clusters = cluster_wallets(wallets, pairs, threshold=cluster_threshold)
    cluster_attributions = build_cluster_attributions(wallets, clusters)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return AnalysisReport(
        wallets=wallets,
        pairs=pairs,
        clusters=clusters,
        generated_at=generated_at,
        satoshi_assessments=satoshi_assessments,
        references=references,
        cluster_attributions=cluster_attributions,
    )
