"""Terminal, JSON, and standalone HTML5 visual reporting for Bitcoin miner forensics."""

from __future__ import annotations

import html
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from miner_forensics.arkham import format_cluster_attribution, format_entity_attribution
from miner_forensics.citations import format_short_cites, resolve_citations
from miner_forensics.extractor import extract_tx_fingerprint, extract_version_rolling, is_patoshi_lsb
from miner_forensics.models import (
    AnalysisReport,
    ClusterEntityAttribution,
    EntityAttribution,
    SatoshiAssessment,
    SignalResult,
    WalletProfile,
)
from miner_forensics.patoshi import assess_satoshi_attribution
from miner_forensics.scorer import build_cluster_attributions

PDF_GENERATOR_SCRIPT = Path.home() / ".gemini" / "config" / "skills" / "pdf-creator" / "scripts" / "generate_pdf.py"

SIGNAL_EXPLANATIONS: dict[str, str] = {
    "nonce_patterns": (
        "Tests whether 32-bit block header nonces share a hardware/firmware bias, especially "
        "the Patoshi LSB band [0..9] U [19..58] (50/256 = 19.53% random chance) and OrganOfCorti/TechMiX subbands, "
        "or matching non-uniform KS distributions on larger block sets."
    ),
    "nonce_nibbles": (
        "Inspects all 8 little-endian hex nibbles of the 32-bit nonce for Oskarsdottir & Mallett (2021) "
        "Z-Anomaly (penultimate zero nibble excess over 6.25%) and P-Anomaly (first-nibble [0..3] concentration)."
    ),
    "hardware_generation": (
        "Classifies 2009-2010 CPU host little-endian scans (MSB < 16) vs. ByteReverse/getwork GPU kernels (LSB < 16 "
        "outside Patoshi) and rapid multi-GPU extraNonce turnover rates across blocks."
    ),
    "extranonce_continuity": (
        "Interleaves pre-BIP34 coinbase extraNonce counters against block timestamps to check monotonic continuity, "
        "linear R^2 fit, and implied CPU/rig hashrate (MH/s); post-BIP34 compares Stratum extraNonce slot widths."
    ),
    "neighbor_ransac_cloud": (
        "Fetches surrounding pre-BIP34 blocks and fits piecewise linear RANSAC extraNonce tracks to link "
        "single-block wallets on the same continuous CPU/rig run, or applies Track-Level Cohort Expansion "
        "(N=1 -> N=20+) to compare implied hashrate, nonce distributions, clock skew, and circadian phase across reboots."
    ),
    "version_rolling": (
        "Compares block header nVersion regimes (legacy pre-BIP9 vs. BIP9/AsicBoost), checks identical standard "
        "or rare non-BIP320 firmware bits, and excludes disjoint BIP320 rolling bitmasks across multi-block samples."
    ),
    "coinbase_structure": (
        "Compares coinbase scriptSig pool tags, custom ASCII tags, AuxPoW merged-mining tree geometry "
        "(merkle size & nonce), non-minimal push opcodes, BIP141 witness reserved values, and tx version/sequence."
    ),
    "coinbase_outputs": (
        "Compares coinbase OP_RETURN sidechain/merged-mining protocols, unspent P2PK public key reuse and "
        "65B uncompressed vs. 33B compressed formats, output slot ordering, and payout script types."
    ),
    "clock_skew_and_era": (
        "Measures multi-year mining era gaps (penalizing >5 year gaps as implausible for one physical machine), "
        "compares two-sided neighbor-bracket residuals (h-1/h+1 spikes & reversals) to catch extreme unsynced PC "
        "clocks while staying neutral on NTP-synced clocks, and evaluates header timestamp minus Median Time Past."
    ),
    "block_time_differences": (
        "Evaluates height-ordered cross-wallet timestamp inversions (Lerner single-clock rule), "
        "Patoshi >=300-second inter-block floor consistency, consecutive 0..60s burst intervals, and UTC schedules."
    ),
    "block_policy": (
        "Compares intra-block transaction selection & ordering policy (ancestor fee-rate vs. legacy priority vs. "
        "permuted templates), historical soft-cap tiers, zero-fee inclusion, fee-forfeiture quirks, and block fullness."
    ),
    "onchain_graph": (
        "Checks Common-Input-Ownership (CIOH) co-spends (excluding CoinJoin mixes), direct transfers, "
        "shared consolidation sweep sinks, and shared non-dust funding sources (filtering <50k sat tribute dust)."
    ),
    "peel_chain_2hop": (
        "Traces dust-filtered non-hub Hop-1..4 change/sweep outputs forward and funding inputs backward "
        "(Kappos et al. 2022 findNext2 purity & bidirectional meet-in-the-middle BFS) while blocking high-degree hubs."
    ),
    "ecdsa_signatures": (
        "Parses outgoing DER ECDSA (r, s) signatures to check High-S vs. Low-S (legacy OpenSSL vs. libsecp256k1), "
        "Low-R grinding, signature byte lengths, and nonce r-value collisions."
    ),
    "dormant_awakening": (
        "Tests whether wallets that remained untouched for >=1 year awakened within the same block window "
        "or destination script format without co-spending inputs."
    ),
    "crosschain_fork_reuse": (
        "Queries post-fork Bitcoin Cash (Haskoin), Bitcoin SV (WhatsOnChain), eCash/XEC (Chronik), and optional "
        "CLAM (2014 airdrop) & BTG ledgers to catch shared private-key consolidations even when BTC never moved."
    ),
    "circadian_sleep": (
        "Applies finite-sample Rayleigh tests, circular 6h/8h sleep-window scans (plus Karaivanov 05:00-11:00 UTC "
        "benchmark), and Mardia-Watson-Wheeler two-sample tests across spends, restarts, and mined blocks."
    ),
    "tx_behavior": (
        "Supporting comparison of outgoing wallet construction traits (tx version, RBF, anti-fee-sniping locktime, "
        "BIP69 sorting, guarded change position bias, legacy zero-fee tiers, and 65B uncompressed vs 33B pubkeys)."
    ),
}

PATOSHI_CHECK_EXPLANATIONS: dict[str, str] = {
    "mined_blocks_present": "Verifies whether direct mined coinbase blocks exist on the target address.",
    "patoshi_height_window": "Checks whether mined heights fall inside Patoshi's active window (#0..#54,316) and notes BitMEX Research (#20,000+) sensitivity.",
    "patoshi_nonce_lsb": "Measures hit rate inside Patoshi's restricted LSB set [0..9] U [19..58] and checks for hits in the forbidden [10..18] gap.",
    "zero_timestamp_inversions": "Tests whether any mined block has a negative timestamp delta against its parent or among height-ordered blocks.",
    "patoshi_300s_gap_rule": "Evaluates Lerner's >=300-second minimum inter-block timestamp delta on post-bootstrap blocks (#500..#54,316).",
    "coinbase_spend_status": "Checks Whale Alert dormancy status (unspent or early 2009 test send <= #1,000 vs. post-May 2010 movement).",
    "legacy_coinbase_template": "Verifies clean v1 block headers, raw P2PK reward script, and untagged pre-BIP34 coinbases.",
}

_PALETTE = [
    "#0a0a0a",
    "#52525b",
    "#a1a1aa",
    "#27272a",
    "#71717a",
    "#3f3f46",
    "#18181b",
    "#d4d4d8",
]


def _short_id(target: str, max_len: int = 22) -> str:
    if len(target) <= max_len:
        return target
    return f"{target[:10]}...{target[-8:]}"


def _format_ts(ts: int | None) -> str:
    if ts is None:
        return "n/a"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _score_bar(score: float | None, width: int = 16) -> str:
    if score is None:
        return "[" + "." * width + "]  N/A "
    filled = max(0, min(width, round((score / 100.0) * width)))
    return "[" + ("#" * filled) + ("-" * (width - filled)) + f"] {score:5.1f}"


def _resolve_cluster_attributions(report: AnalysisReport) -> dict[int, ClusterEntityAttribution]:
    cas = report.cluster_attributions or build_cluster_attributions(report.wallets, report.clusters)
    return {ca.cluster_index: ca for ca in cas}


def _format_html_entity(attr: EntityAttribution) -> str:
    base = f"{attr.entity_name} \u2014 {attr.address_label}" if attr.address_label else attr.entity_name
    wallet_ref = attr.source_wallet or "unknown"
    return (
        f"<strong>{html.escape(base)}</strong> "
        f"<span class='muted'>(fetched from {html.escape(attr.source or 'Arkham')} &mdash; "
        f"wallet: <code>{html.escape(wallet_ref)}</code>)</span>"
    )


def _format_html_cluster_entity(ca: ClusterEntityAttribution | None) -> str:
    if ca is None or not ca.attributions:
        return ""

    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for attr in ca.attributions:
        key = (attr.source or "Arkham", attr.entity_name.strip().lower())
        grp = grouped.get(key)
        if grp is None:
            grp = {
                "display_name": attr.entity_name.strip(),
                "source": attr.source or "Arkham",
                "entries": [],
                "seen_wallets": set(),
            }
            grouped[key] = grp
        w_addr = attr.source_wallet.strip()
        if w_addr and w_addr not in grp["seen_wallets"]:
            grp["seen_wallets"].add(w_addr)
            grp["entries"].append((w_addr, (attr.address_label or "").strip() or None))

    parts: list[str] = []
    for grp in grouped.values():
        entries: list[tuple[str, str | None]] = grp["entries"]
        wallets = [w for w, _ in entries]
        labels = [lbl for _, lbl in entries if lbl]
        display = grp["display_name"]
        if labels and len(set(labels)) == 1 and all(lbl == labels[0] for _, lbl in entries):
            display = f"{display} \u2014 {labels[0]}"

        w_label = "wallet" if len(wallets) == 1 else "wallets"
        w_html = ", ".join(f"<code>{html.escape(w)}</code>" for w in wallets)
        parts.append(
            f"<strong>{html.escape(display)}</strong> "
            f"<span class='muted'>(fetched from {html.escape(grp['source'])} &mdash; {w_label}: {w_html})</span>"
        )

    if not parts:
        return ""
    body = " <span class='muted'>vs.</span> ".join(parts)
    if ca.conflict:
        body += " <span class='badge' style='background:#d97706'>CONFLICTING ENTITIES</span>"
    return body


def _wallet_summary_stats(w: WalletProfile) -> dict[str, Any]:
    blocks = w.mined_blocks
    pools = sorted({b.coinbase.detected_pool for b in blocks if b.coinbase.detected_pool})
    tags = sorted({t for b in blocks for t in b.coinbase.ascii_tags})
    pat_rate = (
        sum(1 for b in blocks if is_patoshi_lsb(b.nonce)) / len(blocks) if blocks else None
    )
    h_range = (
        f"{min(b.height for b in blocks)}..{max(b.height for b in blocks)}" if blocks else "none"
    )
    versions = sorted({hex(b.version) for b in blocks})
    rolled_mask = 0
    for b in blocks:
        rolled_mask |= extract_version_rolling(b.version)["rolled_bits"]

    return {
        "pools": pools,
        "tags": tags,
        "patoshi_rate": pat_rate,
        "height_range": h_range,
        "versions": versions,
        "rolled_mask": hex(rolled_mask) if blocks else "n/a",
    }


def render_inspect_report(profile: WalletProfile) -> str:
    """Render a detailed single-target forensic inspection summary for terminal output."""
    stats = _wallet_summary_stats(profile)
    fp = extract_tx_fingerprint(profile.txs, profile.target_id) if not profile.is_block_target else None
    lines: list[str] = []
    lines.append("=" * 84)
    lines.append(f"MINERDNA - TARGET INSPECTION: {profile.target_id}")
    lines.append("=" * 84)
    lines.append(f"Type           : {profile.address_type}")
    if profile.entity_attribution is not None:
        lines.append(f"Entity (OSINT) : {format_entity_attribution(profile.entity_attribution)}")
    lines.append(f"Total On-Chain : {profile.total_tx_count} tx(s) (fetched {len(profile.txs)})")
    lines.append(f"Mined Blocks   : {len(profile.mined_blocks)} (heights: {stats['height_range']})")
    lines.append(f"Detected Pools : {', '.join(stats['pools']) if stats['pools'] else 'None / Solo / Legacy'}")
    if stats["tags"]:
        lines.append(f"ASCII Tags     : {', '.join(stats['tags'][:6])}")
    if profile.mined_blocks:
        lines.append(f"Block Versions : {', '.join(stats['versions'][:6])} (rolled mask: {stats['rolled_mask']})")
        if stats["patoshi_rate"] is not None:
            lines.append(f"Patoshi LSB %  : {stats['patoshi_rate']:.1%}")

    if fp:
        lines.append(
            f"Spend Habits   : outgoing={fp['outgoing_count']} incoming={fp['incoming_count']} "
            f"RBF={fp['rbf_rate'] if fp['rbf_rate'] is not None else 'n/a'} "
            f"BIP69={fp['bip69_rate'] if fp['bip69_rate'] is not None else 'n/a'}"
        )

    filtered_notes = [
        n
        for n in profile.notes
        if not (profile.entity_attribution is not None and n.startswith("Real-world entity:"))
    ]
    if filtered_notes:
        lines.append("Notes:")
        for note in filtered_notes:
            lines.append(f"  * {note}")

    if profile.mined_blocks:
        lines.append("")
        lines.append("Sampled Mined Blocks:")
        lines.append(
            f"  {'Height':>8}  {'Timestamp (UTC)':<20}  {'NonceHex':<10}  {'LSB':>3}  "
            f"{'DeltaPrev':>9}  {'ExtraNonce':<12}  {'Pool/OP_RETURN'}"
        )
        lines.append("  " + "-" * 86)
        for b in profile.mined_blocks[:25]:
            en_str = (
                str(b.coinbase.extra_nonce_int)
                if b.coinbase.extra_nonce_int is not None
                else (b.coinbase.extra_nonce_hex[:10] or "-")
            )
            dt_str = (
                f"{b.timestamp - b.prev_block_timestamp:+d}s"
                if b.prev_block_timestamp is not None
                else "n/a"
            )
            tag_str = b.coinbase.detected_pool or (
                ",".join(b.coinbase.op_return_protocols) or "-"
            )
            lines.append(
                f"  {b.height:>8}  {_format_ts(b.timestamp):<20}  0x{b.nonce:08x}  "
                f"{b.nonce & 0xFF:>3}  {dt_str:>9}  {en_str:<12}  {tag_str}"
            )

    sa = assess_satoshi_attribution(profile)
    lines.append("")
    lines.append("SATOSHI / PATOSHI ATTRIBUTION:")
    s_score = f"{sa.satoshi_score:.1f}/100" if sa.satoshi_score is not None else "N/A"
    lines.append(
        f"  Classification : {sa.classification} | Score={s_score} | Confidence={sa.confidence.upper()}"
    )
    lsb_str = f"{sa.patoshi_lsb_rate:.1%}" if sa.patoshi_lsb_rate is not None else "n/a"
    dt_min_str = f"{sa.min_prev_delta_sec}s" if sa.min_prev_delta_sec is not None else "n/a"
    lines.append(
        f"  Metrics        : PatoshiLSB={lsb_str} | Subbands={sa.lsb_subbands or {}} | "
        f"MinDeltaPrev={dt_min_str} | Inversions={sa.inversion_count} | Spend={sa.coinbase_spend_status}"
    )
    for chk in sa.checks:
        flag = "PASS" if chk.passed is True else ("FAIL" if chk.passed is False else "INFO")
        cite_str = format_short_cites(chk.citations)
        lines.append(f"    [{flag}] {chk.name:<24} {chk.detail} {cite_str}".rstrip())
    for cav in sa.caveats:
        lines.append(f"    ! {cav}")

    refs = resolve_citations(sa.citations)
    if refs:
        lines.append("")
        lines.append("RESEARCH REFERENCES:")
        for idx, ref in enumerate(refs, start=1):
            lines.append(f"  [{idx}] {ref.authors} ({ref.year}). \"{ref.title}\". {ref.venue}. {ref.url}")

    lines.append("=" * 84)
    return "\n".join(lines)


def render_terminal_report(report: AnalysisReport) -> str:
    """Render a clean, Windows-safe ASCII terminal forensic correlation report."""
    assessments = report.satoshi_assessments or [
        assess_satoshi_attribution(w) for w in report.wallets
    ]
    lines: list[str] = []
    lines.append("=" * 94)
    lines.append(f"MINERDNA - BITCOIN MINER FINGERPRINT & WALLET CORRELATION REPORT   ({report.generated_at})")
    lines.append("=" * 94)
    lines.append("")
    lines.append("1. WALLET & BLOCK INVENTORY")
    lines.append("-" * 94)
    lines.append(
        f"  {'Target':<24} {'Type':<14} {'Blocks':>6} {'Heights':<15} {'Txs':>5}  {'Pool / Tags'}"
    )
    lines.append("  " + "-" * 90)

    for w in report.wallets:
        st = _wallet_summary_stats(w)
        pool_label = ", ".join(st["pools"]) if st["pools"] else (
            ", ".join(st["tags"][:2]) if st["tags"] else ("Untagged/Legacy" if w.mined_blocks else "No mined blocks")
        )
        lines.append(
            f"  {_short_id(w.target_id, 24):<24} {w.address_type:<14} {len(w.mined_blocks):>6} "
            f"{st['height_range']:<15} {len(w.txs):>5}  {pool_label[:28]}"
        )
        if w.entity_attribution is not None:
            lines.append(f"     entity: {format_entity_attribution(w.entity_attribution)}")
        for note in w.notes:
            if w.entity_attribution is not None and note.startswith("Real-world entity:"):
                continue
            lines.append(f"     note: {note}")

    lines.append("")
    lines.append("2. SATOSHI / PATOSHI ATTRIBUTION (PER WALLET)")
    lines.append("-" * 94)
    for sa in assessments:
        s_str = f"{sa.satoshi_score:5.1f}/100" if sa.satoshi_score is not None else "  N/A    "
        lsb_str = f"{sa.patoshi_lsb_rate:5.1%}" if sa.patoshi_lsb_rate is not None else " n/a "
        dt_str = f"{sa.min_prev_delta_sec}s" if sa.min_prev_delta_sec is not None else "n/a"
        cites_str = format_short_cites(sa.citations)
        lines.append(
            f"  {_short_id(sa.target_id, 24):<24} {s_str} | {sa.classification} ({sa.confidence.upper()})"
        )
        lines.append(
            f"     LSB={lsb_str} | MinDelta={dt_str} | Inversions={sa.inversion_count} | "
            f"Spend={sa.coinbase_spend_status} {cites_str}"
        )
        for cav in sa.caveats:
            lines.append(f"     ! {cav}")

    lines.append("")
    lines.append("3. PAIRWISE FORENSIC CORRELATION")
    lines.append("-" * 94)

    for idx, pair in enumerate(report.pairs, start=1):
        miner_str = f"{pair.miner_score:.1f}/100" if pair.miner_score is not None else "N/A"
        graph_str = f"{pair.onchain_score:.1f}/100" if pair.onchain_score is not None else "N/A"
        lines.append(
            f"  [Pair {idx}] {_short_id(pair.wallet_a, 28)}  <-->  {_short_id(pair.wallet_b, 28)}"
        )
        lines.append(
            f"    Overall Score : {pair.overall_score:5.1f}/100   |  Verdict: {pair.verdict} "
            f"(Confidence: {pair.confidence.upper()})"
        )
        lines.append(
            f"    Sub-Scores    : Miner Fingerprint={miner_str}   |  On-Chain Graph={graph_str}"
        )
        lines.append("    Signals:")
        for sig in pair.signals:
            bar = _score_bar(sig.score, width=12)
            cites = format_short_cites(sig.citations)
            suffix = f" {cites}" if cites else ""
            lines.append(
                f"      - {sig.name:<22} {bar} (w={sig.weight:4.2f}, {sig.confidence:<6})  {sig.summary}{suffix}"
            )
        if pair.caveats:
            lines.append("    Caveats:")
            for cav in pair.caveats:
                lines.append(f"      ! {cav}")
        lines.append("")

    lines.append("4. DETECTED CLUSTERS (Threshold >= 65.0)")
    lines.append("-" * 94)
    cluster_attr_map = _resolve_cluster_attributions(report)
    for idx, cluster in enumerate(report.clusters, start=1):
        label = "CLUSTER" if len(cluster) > 1 else "SINGLETON"
        lines.append(f"  [{label} {idx}] ({len(cluster)} target(s)): {', '.join(cluster)}")
        ca = cluster_attr_map.get(idx)
        ca_text = format_cluster_attribution(ca) if ca is not None else None
        if ca_text:
            lines.append(f"     Entity: {ca_text}")
        if ca is not None and ca.conflict:
            lines.append(
                "     ! Warning: Conflicting Arkham entity names within this cluster - inspect pairwise caveats."
            )

    all_cite_keys: list[str] = []
    for sa in assessments:
        all_cite_keys.extend(sa.citations)
        for chk in sa.checks:
            all_cite_keys.extend(chk.citations)
    for pair in report.pairs:
        for sig in pair.signals:
            all_cite_keys.extend(sig.citations)
    resolved_refs = resolve_citations(all_cite_keys)

    if resolved_refs:
        lines.append("")
        lines.append("5. RESEARCH REFERENCES")
        lines.append("-" * 94)
        for idx, ref in enumerate(resolved_refs, start=1):
            lines.append(
                f"  [{idx}] {ref.authors} ({ref.year}). \"{ref.title}\". {ref.venue}. ({ref.url})"
            )
            lines.append(f"      -> {ref.contribution}")

    lines.append("=" * 94)
    lines.append(
        "Disclaimer: Block-header & coinbase fingerprints are probabilistic behavioral cues "
        "(hardware class / firmware / pool template / extraNonce counters), not cryptographic proof."
    )
    return "\n".join(lines)


def export_json(report: AnalysisReport, path: str | Path) -> Path:
    """Write full structured AnalysisReport to JSON."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return out_path


def _build_nonce_lsb_svg(wallets: list[WalletProfile]) -> str:
    """Render an inline SVG histogram comparing nonce LSB distributions with Patoshi bands highlighted."""
    mining_wallets = [w for w in wallets if w.mined_blocks]
    if not mining_wallets:
        return "<p class='muted'>No mined blocks available for nonce LSB visualization.</p>"

    width, height = 760, 260
    pad_l, pad_r, pad_t, pad_b = 52, 20, 28, 42
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    # Group 0..255 into 32 bins of width 8
    n_bins = 32
    bin_counts: list[list[int]] = []
    max_count = 1
    for w in mining_wallets:
        counts = [0] * n_bins
        for b in w.mined_blocks:
            counts[(b.nonce & 0xFF) // 8] += 1
        bin_counts.append(counts)
        max_count = max(max_count, max(counts))

    # Patoshi LSB zones: [0..9] and [19..58] mapped onto 0..255
    p1_x = pad_l + (0.0 / 256.0) * plot_w
    p1_w = (10.0 / 256.0) * plot_w
    p2_x = pad_l + (19.0 / 256.0) * plot_w
    p2_w = (40.0 / 256.0) * plot_w

    svg_parts = [
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" aria-label="Nonce LSB Distribution">',
        f'<rect x="{p1_x:.1f}" y="{pad_t}" width="{p1_w:.1f}" height="{plot_h}" fill="rgba(10,10,10,0.08)" />',
        f'<rect x="{p2_x:.1f}" y="{pad_t}" width="{p2_w:.1f}" height="{plot_h}" fill="rgba(10,10,10,0.08)" />',
        f'<text x="{p2_x + 4:.1f}" y="{pad_t + 14}" fill="#0a0a0a" font-weight="600" font-size="11">Patoshi LSB Bands [0..9] &amp; [19..58]</text>',
        f'<line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{width - pad_r}" y2="{pad_t + plot_h}" stroke="#d4d4d8" />',
        f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + plot_h}" stroke="#d4d4d8" />',
    ]

    group_w = plot_w / n_bins
    n_series = len(mining_wallets)
    bar_w = max(2.0, (group_w - 2.0) / max(1, n_series))

    for b_idx in range(n_bins):
        gx = pad_l + b_idx * group_w
        for s_idx, counts in enumerate(bin_counts):
            cnt = counts[b_idx]
            if cnt <= 0:
                continue
            bh = (cnt / max_count) * (plot_h - 16)
            bx = gx + s_idx * bar_w
            by = pad_t + plot_h - bh
            color = _PALETTE[s_idx % len(_PALETTE)]
            svg_parts.append(
                f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w - 0.5:.1f}" height="{bh:.1f}" '
                f'fill="{color}" opacity="0.88"><title>{html.escape(_short_id(mining_wallets[s_idx].target_id))}: '
                f'LSB {b_idx*8}..{b_idx*8+7} = {cnt}</title></rect>'
            )

    for tick in (0, 64, 128, 192, 255):
        tx = pad_l + (tick / 255.0) * plot_w
        svg_parts.append(
            f'<text x="{tx:.1f}" y="{pad_t + plot_h + 16}" text-anchor="middle" fill="#52525b" font-size="11">{tick}</text>'
        )
    svg_parts.append(
        f'<text x="{pad_l + plot_w / 2:.1f}" y="{height - 6}" text-anchor="middle" fill="#0a0a0a" font-size="12">'
        "Nonce Least-Significant Byte (0..255)</text>"
    )
    svg_parts.append("</svg>")
    return "\n".join(svg_parts)


def _build_extranonce_svg(wallets: list[WalletProfile]) -> str:
    """Render an inline SVG scatter plot of pre-BIP34 numeric extraNonce vs block timestamp."""
    series: list[tuple[WalletProfile, list[tuple[int, int, int]]]] = []
    all_pts: list[tuple[int, int]] = []
    for w in wallets:
        pts = [
            (b.timestamp, b.coinbase.extra_nonce_int, b.height)
            for b in w.mined_blocks
            if b.height < 227_836 and b.coinbase.extra_nonce_int is not None
        ]
        if pts:
            series.append((w, pts))
            all_pts.extend((t, en) for t, en, _ in pts)

    if len(all_pts) < 2:
        return "<p class='muted'>No pre-BIP34 numeric extraNonce points available to plot.</p>"

    min_t = min(t for t, _ in all_pts)
    max_t = max(t for t, _ in all_pts)
    min_en = min(en for _, en in all_pts)
    max_en = max(en for _, en in all_pts)
    span_t = max(1, max_t - min_t)
    span_en = max(1, max_en - min_en)

    width, height = 760, 240
    pad_l, pad_r, pad_t, pad_b = 62, 24, 24, 40
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    parts = [
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" aria-label="ExtraNonce Trajectory">',
        f'<line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{width - pad_r}" y2="{pad_t + plot_h}" stroke="#d4d4d8" />',
        f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + plot_h}" stroke="#d4d4d8" />',
    ]

    for s_idx, (w, pts) in enumerate(series):
        color = _PALETTE[s_idx % len(_PALETTE)]
        pts_sorted = sorted(pts, key=lambda x: x[0])
        coords: list[tuple[float, float, int, int]] = []
        for t, en, bh in pts_sorted:
            cx = pad_l + ((t - min_t) / span_t) * plot_w
            cy = pad_t + plot_h - ((en - min_en) / span_en) * (plot_h - 14) - 6
            coords.append((cx, cy, en, bh))
        if len(coords) >= 2:
            poly = " ".join(f"{cx:.1f},{cy:.1f}" for cx, cy, _, _ in coords)
            parts.append(f'<polyline fill="none" stroke="{color}" stroke-width="2" points="{poly}" opacity="0.75" />')
        for cx, cy, en, bh in coords:
            parts.append(
                f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="5" fill="{color}" stroke="#ffffff" stroke-width="1.5">'
                f"<title>{html.escape(_short_id(w.target_id))} | Block #{bh} | extraNonce={en}</title></circle>"
            )

    parts.append(
        f'<text x="{pad_l - 8}" y="{pad_t + 10}" text-anchor="end" fill="#52525b" font-size="11">{max_en}</text>'
    )
    parts.append(
        f'<text x="{pad_l - 8}" y="{pad_t + plot_h}" text-anchor="end" fill="#52525b" font-size="11">{min_en}</text>'
    )
    parts.append(
        f'<text x="{pad_l}" y="{pad_t + plot_h + 18}" fill="#52525b" font-size="11">{_format_ts(min_t)}</text>'
    )
    parts.append(
        f'<text x="{width - pad_r}" y="{pad_t + plot_h + 18}" text-anchor="end" fill="#52525b" font-size="11">{_format_ts(max_t)}</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def _build_time_delta_svg(wallets: list[WalletProfile]) -> str:
    """Render an inline SVG scatter plot of block timestamp differences (t[n] - t[n-1]) with 0s & 300s markers."""
    pts: list[tuple[int, int, int, str]] = []
    for w_idx, w in enumerate(wallets):
        color = _PALETTE[w_idx % len(_PALETTE)]
        for b in w.mined_blocks:
            if b.prev_block_timestamp is not None:
                pts.append((b.height, b.timestamp - b.prev_block_timestamp, w_idx, color))

    if not pts:
        return "<p class='muted'>No previous-block timestamp deltas available to plot.</p>"

    pts.sort(key=lambda p: p[0])
    raw_dts = [p[1] for p in pts]
    y_min = min(-200, min(raw_dts) - 60)
    y_max = max(900, min(3600, max(raw_dts) + 120))
    span_y = max(1, y_max - y_min)

    width, height = 760, 240
    pad_l, pad_r, pad_t, pad_b = 62, 24, 24, 40
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    def y_px(val: float) -> float:
        clamped = max(y_min, min(y_max, val))
        return pad_t + plot_h - ((clamped - y_min) / span_y) * (plot_h - 14) - 6

    y_zero = y_px(0)
    y_300 = y_px(300)

    parts = [
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" aria-label="Block Time Differences">',
        f'<line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{width - pad_r}" y2="{pad_t + plot_h}" stroke="#d4d4d8" />',
        f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + plot_h}" stroke="#d4d4d8" />',
        f'<line x1="{pad_l}" y1="{y_zero:.1f}" x2="{width - pad_r}" y2="{y_zero:.1f}" stroke="#0a0a0a" stroke-dasharray="4 4" />',
        f'<text x="{width - pad_r}" y="{y_zero - 4:.1f}" text-anchor="end" fill="#0a0a0a" font-size="10">0s (Timestamp Inversion &lt; 0 — Lerner 2020)</text>',
        f'<line x1="{pad_l}" y1="{y_300:.1f}" x2="{width - pad_r}" y2="{y_300:.1f}" stroke="#71717a" stroke-dasharray="4 4" />',
        f'<text x="{width - pad_r}" y="{y_300 - 4:.1f}" text-anchor="end" fill="#52525b" font-size="10">300s (Patoshi Floor — Lerner 2020)</text>',
    ]

    n_pts = len(pts)
    for idx, (bh, dt, w_idx, color) in enumerate(pts):
        cx = pad_l + (0.5 if n_pts == 1 else idx / (n_pts - 1)) * plot_w
        cy = y_px(dt)
        parts.append(
            f'<line x1="{cx:.1f}" y1="{y_zero:.1f}" x2="{cx:.1f}" y2="{cy:.1f}" stroke="{color}" opacity="0.45" />'
        )
        parts.append(
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="5" fill="{color}" stroke="#ffffff" stroke-width="1.5">'
            f'<title>{html.escape(_short_id(wallets[w_idx].target_id))} | Block #{bh} | dt = {dt}s</title></circle>'
        )

    parts.append(
        f'<text x="{pad_l - 8}" y="{pad_t + 10}" text-anchor="end" fill="#52525b" font-size="11">{y_max}s</text>'
    )
    parts.append(
        f'<text x="{pad_l - 8}" y="{pad_t + plot_h}" text-anchor="end" fill="#52525b" font-size="11">{y_min}s</text>'
    )
    parts.append(
        f'<text x="{pad_l + plot_w / 2:.1f}" y="{height - 6}" text-anchor="middle" fill="#0a0a0a" font-size="12">'
        f'Sampled Mined Blocks Ordered by Height (#{pts[0][0]:,} .. #{pts[-1][0]:,})</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def _score_color(score: float | None) -> str:
    if score is None:
        return "#71717a"
    if score >= 80:
        return "#0a0a0a"
    if score >= 65:
        return "#27272a"
    if score >= 45:
        return "#52525b"
    return "#71717a"


def _score_badge_class(score: float | None) -> str:
    if score is None:
        return "badge badge-muted"
    if score >= 75:
        return "badge badge-solid"
    if score >= 45:
        return "badge badge-outline"
    return "badge badge-muted"


def export_html(report: AnalysisReport, path: str | Path) -> Path:
    """Generate a self-contained minimalist pure-white & obsidian-black HTML5 forensic report with inline SVG charts."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    pair_lookup: dict[tuple[str, str], float] = {}
    for p in report.pairs:
        pair_lookup[(p.wallet_a, p.wallet_b)] = p.overall_score
        pair_lookup[(p.wallet_b, p.wallet_a)] = p.overall_score

    # Matrix headers & monochrome luminance heatmap rows
    matrix_headers = "".join(
        f"<th>{html.escape(_short_id(w.target_id, 16))}</th>" for w in report.wallets
    )
    matrix_rows: list[str] = []
    for wa in report.wallets:
        cells = [f"<th>{html.escape(_short_id(wa.target_id, 18))}</th>"]
        for wb in report.wallets:
            if wa.target_id == wb.target_id:
                cells.append('<td class="diag">100</td>')
            else:
                val = float(pair_lookup.get((wa.target_id, wb.target_id), 0.0))
                ratio = max(0.0, min(1.0, val / 100.0))
                lum = round(255 - ratio * 235)
                fg = "#ffffff" if val >= 52 else "#0a0a0a"
                cells.append(
                    f'<td style="background:rgb({lum},{lum},{lum});color:{fg};font-weight:700;">{val:.1f}</td>'
                )
        matrix_rows.append("<tr>" + "".join(cells) + "</tr>")

    inventory_rows: list[str] = []
    for idx, w in enumerate(report.wallets):
        st = _wallet_summary_stats(w)
        color = _PALETTE[idx % len(_PALETTE)]
        pool_text = ", ".join(st["pools"]) if st["pools"] else (", ".join(st["tags"][:2]) or "-")
        entity_cell = _format_html_entity(w.entity_attribution) if w.entity_attribution is not None else "-"
        inventory_rows.append(
            "<tr>"
            f'<td><span class="dot" style="background:{color}"></span><code>{html.escape(w.target_id)}</code></td>'
            f"<td>{entity_cell}</td>"
            f"<td>{html.escape(w.address_type)}</td>"
            f"<td>{len(w.mined_blocks)}</td>"
            f"<td>{html.escape(st['height_range'])}</td>"
            f"<td>{len(w.txs)} / {w.total_tx_count}</td>"
            f"<td>{html.escape(pool_text)}</td>"
            "</tr>"
        )

    cluster_attr_map = _resolve_cluster_attributions(report)
    cluster_box_parts: list[str] = []
    for i, c in enumerate(report.clusters, start=1):
        ca = cluster_attr_map.get(i)
        entity_html = _format_html_cluster_entity(ca)
        entity_block = f'<div class="entity-row"><strong>Entity:</strong> {entity_html}</div>' if entity_html else ""
        conflict_block = (
            '<div class="caveats" style="margin-top:6px;"><strong>Warning:</strong> '
            "Conflicting Arkham entity names detected within this cluster; inspect pairwise evidence.</div>"
            if (ca is not None and ca.conflict)
            else ""
        )
        cluster_box_parts.append(
            f'<div class="cluster-box">'
            f'<div class="cluster-box-head"><strong>Cluster {i}</strong><span class="badge {"badge-solid" if len(c) > 1 else "badge-muted"}">{len(c)} wallet(s)</span></div>'
            + '<div class="chip-list">'
            + "".join(f"<code>{html.escape(t)}</code>" for t in c)
            + "</div>"
            + entity_block
            + conflict_block
            + "</div>"
        )
    cluster_badges = "".join(cluster_box_parts)

    assessments = report.satoshi_assessments or [
        assess_satoshi_attribution(w) for w in report.wallets
    ]
    satoshi_rows: list[str] = []
    for sa in assessments:
        s_badge = (
            f'<span class="{_score_badge_class(sa.satoshi_score)}">{sa.satoshi_score:.1f}/100</span>'
            if sa.satoshi_score is not None
            else '<span class="badge badge-muted">N/A</span>'
        )
        lsb_txt = f"{sa.patoshi_lsb_rate:.1%}" if sa.patoshi_lsb_rate is not None else "n/a"
        dt_txt = f"{sa.min_prev_delta_sec}s" if sa.min_prev_delta_sec is not None else "n/a"
        sub_txt = ", ".join(f"{k}:{v}" for k, v in sorted(sa.lsb_subbands.items())) or "-"
        satoshi_rows.append(
            "<tr>"
            f"<td><code>{html.escape(_short_id(sa.target_id, 26))}</code></td>"
            f"<td>{s_badge}</td>"
            f"<td><strong>{html.escape(sa.classification)}</strong> ({html.escape(sa.confidence)})</td>"
            f"<td>{html.escape(lsb_txt)} ({html.escape(sub_txt)})</td>"
            f"<td>{html.escape(dt_txt)} / {sa.inversion_count} inv</td>"
            f"<td>{html.escape(sa.coinbase_spend_status)}</td>"
            "</tr>"
        )

    pair_cards: list[str] = []
    for p in report.pairs:
        sig_rows_list: list[str] = []
        for s in p.signals:
            if s.score is None:
                sc_cell = '<span class="muted">N/A</span>'
            else:
                pct_w = max(0.0, min(100.0, float(s.score)))
                sc_cell = (
                    f'<span class="bar-track"><span class="bar-fill" style="width:{pct_w:.1f}%"></span></span>'
                    f"{s.score:.1f}"
                )
            sig_rows_list.append(
                "<tr>"
                f"<td><code>{html.escape(s.name)}</code></td>"
                f"<td>{html.escape(s.category)}</td>"
                f"<td>{sc_cell}</td>"
                f"<td>{s.weight:.2f}</td>"
                f"<td>{html.escape(s.confidence)}</td>"
                f"<td>{html.escape(s.summary)} "
                f"<span class='muted'>{html.escape(format_short_cites(s.citations))}</span></td>"
                "</tr>"
            )
        sig_rows = "".join(sig_rows_list)
        cav_html = (
            "<ul>" + "".join(f"<li>{html.escape(c)}</li>" for c in p.caveats) + "</ul>"
            if p.caveats
            else "<p class='muted'>No additional caveats.</p>"
        )
        badge_cls = _score_badge_class(p.overall_score)
        m_str = "N/A" if p.miner_score is None else f"{p.miner_score:.1f}"
        g_str = "N/A" if p.onchain_score is None else f"{p.onchain_score:.1f}"
        pair_cards.append(
            f"""
            <details class="card pair-card" open>
              <summary>
                <span class="pair-title">{html.escape(_short_id(p.wallet_a, 24))} &harr; {html.escape(_short_id(p.wallet_b, 24))}</span>
                <span class="{badge_cls}">{p.overall_score:.1f}/100 &bull; {html.escape(p.verdict)} ({html.escape(p.confidence)})</span>
              </summary>
              <div class="submetrics">
                <span><strong>Miner Fingerprint Score:</strong> {m_str}</span>
                <span><strong>On-Chain Graph Score:</strong> {g_str}</span>
              </div>
              <div class="table-wrap">
                <table>
                  <thead><tr><th>Signal</th><th>Category</th><th>Score</th><th>Weight</th><th>Conf</th><th>Evidence Summary</th></tr></thead>
                  <tbody>{sig_rows}</tbody>
                </table>
              </div>
              <div class="caveats"><strong>Caveats:</strong>{cav_html}</div>
            </details>
            """
        )

    nonce_svg = _build_nonce_lsb_svg(report.wallets)
    extranonce_svg = _build_extranonce_svg(report.wallets)
    timedelta_svg = _build_time_delta_svg(report.wallets)

    top_pair_score = (
        f"{max(float(p.overall_score) for p in report.pairs):.1f}/100" if report.pairs else "N/A"
    )
    arkham_matches = sum(1 for w in report.wallets if w.entity_attribution is not None)

    all_cite_keys: list[str] = []
    for sa in assessments:
        all_cite_keys.extend(sa.citations)
        for chk in sa.checks:
            all_cite_keys.extend(chk.citations)
    for pair in report.pairs:
        for sig in pair.signals:
            all_cite_keys.extend(sig.citations)
    resolved_refs = resolve_citations(all_cite_keys)
    ref_items = "".join(
        "<li>"
        f"<strong>{html.escape(r.authors)} ({r.year})</strong>. "
        f"<em>&ldquo;{html.escape(r.title)}&rdquo;</em>. {html.escape(r.venue)}. "
        f"<a href=\"{html.escape(r.url)}\" target=\"_blank\" rel=\"noopener\">{html.escape(r.url)}</a><br/>"
        f"<span class=\"muted\">{html.escape(r.contribution)}</span>"
        "</li>"
        for r in resolved_refs
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>MinerDNA — Bitcoin Miner Forensics &amp; Wallet Correlation Report</title>
  <style>
    :root {{
      --bg: #ffffff;
      --surface: #fafafa;
      --border: #e5e5e5;
      --border-strong: #0a0a0a;
      --ink: #0a0a0a;
      --ink-secondary: #3f3f46;
      --ink-muted: #71717a;
      --font-sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --font-mono: "JetBrains Mono", ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 36px 24px 64px;
      font-family: var(--font-sans);
      background: var(--bg);
      color: var(--ink);
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }}
    .container {{ max-width: 1080px; margin: 0 auto; }}
    .report-header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-end;
      gap: 12px;
      padding-bottom: 18px;
      border-bottom: 2px solid var(--ink);
      margin-bottom: 22px;
    }}
    .eyebrow {{
      display: inline-block;
      font-family: var(--font-mono);
      font-size: 0.7rem;
      font-weight: 600;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--ink-secondary);
      padding: 3px 9px;
      border: 1px solid var(--border);
      border-radius: 999px;
      background: var(--surface);
      margin-bottom: 8px;
    }}
    h1 {{
      margin: 0;
      font-size: 1.55rem;
      font-weight: 750;
      letter-spacing: -0.03em;
      color: var(--ink);
    }}
    h2 {{
      margin: 0 0 12px;
      font-size: 1.08rem;
      font-weight: 700;
      letter-spacing: -0.015em;
      color: var(--ink);
    }}
    .section-heading {{
      margin: 26px 0 12px;
      font-size: 1.12rem;
    }}
    .muted {{ color: var(--ink-muted); font-size: 0.85rem; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .kpi-tile {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
    }}
    .kpi-label {{
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--ink-muted);
      font-weight: 600;
      margin-bottom: 4px;
    }}
    .kpi-value {{
      font-size: 1.3rem;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      color: var(--ink);
    }}
    .card {{
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px 22px;
      margin-bottom: 18px;
    }}
    .table-wrap {{ width: 100%; overflow-x: auto; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.84rem;
      font-variant-numeric: tabular-nums;
      margin-top: 6px;
    }}
    th, td {{
      padding: 9px 11px;
      border-bottom: 1px solid var(--border);
      text-align: left;
      vertical-align: top;
    }}
    th {{
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--ink-muted);
      font-weight: 600;
      background: var(--surface);
    }}
    code {{
      font-family: var(--font-mono);
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 1px 5px;
      border-radius: 4px;
      font-size: 0.79em;
      color: var(--ink);
    }}
    .dot {{
      display: inline-block;
      width: 9px;
      height: 9px;
      border-radius: 50%;
      margin-right: 8px;
      vertical-align: middle;
    }}
    .matrix th, .matrix td {{
      text-align: center;
      font-family: var(--font-mono);
      font-size: 0.8rem;
      border: 1px solid var(--border);
    }}
    .matrix td.diag {{ background: var(--surface); color: var(--ink-muted); font-weight: 600; }}
    .badge {{
      display: inline-block;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 600;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }}
    .badge-solid {{ background: var(--ink); color: #ffffff; border: 1px solid var(--ink); }}
    .badge-outline {{ background: var(--bg); color: var(--ink); border: 1px solid var(--ink); }}
    .badge-muted {{ background: #f4f4f5; color: var(--ink-secondary); border: 1px solid var(--border); }}
    .pair-card {{ padding: 0; overflow: hidden; }}
    summary {{
      cursor: pointer;
      padding: 14px 20px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      font-weight: 600;
      font-size: 0.92rem;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }}
    .pair-card:not([open]) summary {{ border-bottom: none; background: var(--bg); }}
    .pair-card .submetrics,
    .pair-card .table-wrap,
    .pair-card .caveats {{ padding-left: 20px; padding-right: 20px; }}
    .submetrics {{
      display: flex;
      flex-wrap: wrap;
      gap: 20px;
      margin: 14px 0 8px;
      font-size: 0.84rem;
      color: var(--ink-secondary);
    }}
    .bar-track {{
      display: inline-block;
      width: 78px;
      height: 6px;
      background: #ececec;
      border-radius: 999px;
      overflow: hidden;
      vertical-align: middle;
      margin-right: 8px;
    }}
    .bar-fill {{ display: block; height: 100%; background: var(--ink); border-radius: 999px; }}
    .cluster-box {{
      padding: 12px 14px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 3px solid var(--ink);
      border-radius: 8px;
      margin-bottom: 10px;
    }}
    .cluster-box-head {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 8px;
    }}
    .chip-list {{ display: flex; flex-wrap: wrap; gap: 6px; }}
    .entity-row {{ margin-top: 8px; font-size: 0.84rem; color: var(--ink-secondary); }}
    .chart-svg {{ width: 100%; max-width: 820px; height: auto; display: block; margin-top: 8px; }}
    .caveats {{
      margin: 14px 0 18px;
      padding-top: 10px;
      padding-bottom: 10px;
      font-size: 0.83rem;
      color: var(--ink-secondary);
      border-left: 3px solid var(--ink);
      background: var(--surface);
    }}
    .caveats ul {{ margin: 4px 0 0 18px; }}
    .refs {{ margin: 0; padding-left: 20px; }}
    .refs li {{ margin-bottom: 10px; font-size: 0.85rem; color: var(--ink-secondary); }}
    a {{ color: var(--ink); text-decoration: underline; text-underline-offset: 2px; }}
    .footer-note {{
      margin-top: 28px;
      padding-top: 16px;
      border-top: 1px solid var(--border);
      font-size: 0.8rem;
      color: var(--ink-muted);
    }}
    @media print {{
      body {{ padding: 0; }}
      .card {{ break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <header class="report-header">
      <div>
        <div class="eyebrow">MinerDNA &middot; Forensic Dossier</div>
        <h1>MinerDNA — Bitcoin Miner Forensics &amp; Wallet Correlation Report</h1>
      </div>
      <div class="muted">Generated {html.escape(report.generated_at)} &bull; {len(report.wallets)} targets &bull; {len(report.pairs)} pairs</div>
    </header>

    <div class="kpi-grid">
      <div class="kpi-tile"><div class="kpi-label">Wallets Analyzed</div><div class="kpi-value">{len(report.wallets)}</div></div>
      <div class="kpi-tile"><div class="kpi-label">Clusters Found</div><div class="kpi-value">{len(report.clusters)}</div></div>
      <div class="kpi-tile"><div class="kpi-label">Top Pair Score</div><div class="kpi-value">{html.escape(top_pair_score)}</div></div>
      <div class="kpi-tile"><div class="kpi-label">Arkham Matches</div><div class="kpi-value">{arkham_matches}</div></div>
    </div>

    <div class="card">
      <h2>Detected Clusters</h2>
      {cluster_badges}
    </div>

    <div class="card">
      <h2>Wallet &amp; Block Inventory</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Target</th><th>Entity (OSINT)</th><th>Type</th><th>Mined Blocks</th><th>Heights</th><th>Fetched / Total Txs</th><th>Pool / Tags</th></tr></thead>
          <tbody>{"".join(inventory_rows)}</tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2>Satoshi / Patoshi Attribution (Per Wallet)</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Target</th><th>Patoshi Score</th><th>Classification</th><th>LSB Band &amp; Subranges</th><th>Min &Delta;t / Inv</th><th>Spend Status</th></tr></thead>
          <tbody>{"".join(satoshi_rows)}</tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2>Pairwise Correlation Matrix (0 - 100)</h2>
      <div class="table-wrap">
        <table class="matrix">
          <thead><tr><th>Target</th>{matrix_headers}</tr></thead>
          <tbody>{"".join(matrix_rows)}</tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2>Hardware Fingerprint: Nonce LSB Distribution</h2>
      {nonce_svg}
    </div>

    <div class="card">
      <h2>Hardware Fingerprint: Pre-BIP34 ExtraNonce vs Time</h2>
      {extranonce_svg}
    </div>

    <div class="card">
      <h2>Temporal Fingerprint: Inter-Block Time Differences (&Delta;t = t[n] - t[n-1])</h2>
      {timedelta_svg}
    </div>

    <h2 class="section-heading">Pairwise Forensic Evidence</h2>
    {"".join(pair_cards)}

    <div class="card">
      <h2>Research References &amp; Cited Literature</h2>
      <ol class="refs">{ref_items}</ol>
    </div>

    <footer class="footer-note">
      Disclaimer: MinerDNA is an analytical tool whose probabilistic findings are not 100% confirmed — use these results with caution and do not base financial decisions upon them.
    </footer>
  </div>
</body>
</html>
"""
    out_path.write_text(html_doc, encoding="utf-8")
    return out_path


def _format_evidence_highlights(sig: SignalResult) -> str:
    ev = sig.evidence or {}
    if not ev:
        return ""
    picks: list[str] = []
    ordered_keys = [
        ("patoshi_coincidence_p", "coincidence_p"),
        ("subbands_a", "subbands_A"),
        ("subbands_b", "subbands_B"),
        ("z_anomaly_rate_a", "Z_rate_A"),
        ("z_anomaly_rate_b", "Z_rate_B"),
        ("p_anomaly_rate_a", "P_rate_A"),
        ("p_anomaly_rate_b", "P_rate_B"),
        ("r2", "R^2"),
        ("estimated_hashrate_mhs", "implied_MH/s"),
        ("cross_monotonic_rate", "cross_mono"),
        ("tracks_recovered", "RANSAC_tracks"),
        ("cross_wallet_inversions", "cross_inversions"),
        ("patoshi_300s_rate_a", "300s_rate_A"),
        ("patoshi_300s_rate_b", "300s_rate_B"),
        ("era_gap_years", "era_gap_yrs"),
        ("filtered_dust_txs_a", "dust_filtered_A"),
        ("filtered_dust_txs_b", "dust_filtered_B"),
        ("shared_r_collisions", "r_collisions"),
        ("wake_delta_blocks", "wake_delta_blks"),
        ("shared_bch_sweeps", "BCH_sweeps"),
        ("shared_bsv_sweeps", "BSV_sweeps"),
        ("hardware_tier_a", "tier_A"),
        ("hardware_tier_b", "tier_B"),
        ("mww_p", "MWW_p"),
        ("sleep_gap_a_utc", "sleep_A"),
        ("sleep_gap_b_utc", "sleep_B"),
        ("shared_2hop_sinks", "2hop_sinks"),
        ("cioh_2hop_matches", "2hop_CIOH"),
        ("multihop_paths", "multihop_paths"),
        ("multihop_forward_convergence", "fwd_conv"),
        ("multihop_shared_ancestors", "bwd_ancestors"),
        ("dust_rescued_hubs", "dust_rescued"),
    ]
    for key, label in ordered_keys:
        if key in ev and ev[key] is not None and ev[key] != [] and ev[key] != {}:
            picks.append(f"{label}={ev[key]}")
    return "; ".join(picks[:5])


def render_markdown_report(report: AnalysisReport) -> str:
    """Render an explanatory zero-LaTeX Markdown forensic report detailing what every test scored."""
    assessments = report.satoshi_assessments or [
        assess_satoshi_attribution(w) for w in report.wallets
    ]
    lines: list[str] = []
    lines.append("# MinerDNA — Bitcoin Miner Forensics & Wallet Correlation Report")
    lines.append("")
    lines.append(
        f"**Generated:** {report.generated_at} | **Targets Analyzed:** {len(report.wallets)} | "
        f"**Pairwise Comparisons:** {len(report.pairs)} | **Clusters Found:** {len(report.clusters)}"
    )
    lines.append("")
    lines.append(
        "This report decomposes every wallet comparison into independent hardware, software, temporal, "
        "cryptographic, on-chain graph, and cross-chain tests, explaining **what each test measures**, "
        "**what it scored**, and **why**."
    )
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 1. Wallet & Block Inventory")
    lines.append("")
    lines.append("| Target | Entity (OSINT) | Type | Mined Blocks | Heights | Fetched / Total Txs | Pool / Tags |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
    for w in report.wallets:
        st = _wallet_summary_stats(w)
        pool_label = ", ".join(st["pools"]) if st["pools"] else (
            ", ".join(st["tags"][:2]) if st["tags"] else ("Untagged / Legacy" if w.mined_blocks else "No mined blocks")
        )
        entity_cell = (
            html.escape(format_entity_attribution(w.entity_attribution), quote=False).replace("|", "\\|")
            if w.entity_attribution is not None
            else "-"
        )
        lines.append(
            f"| `{w.target_id}` | {entity_cell} | {w.address_type} | {len(w.mined_blocks)} | "
            f"`{st['height_range']}` | {len(w.txs)} / {w.total_tx_count} | {pool_label} |"
        )
    lines.append("")
    for w in report.wallets:
        for note in w.notes:
            if w.entity_attribution is not None and note.startswith("Real-world entity:"):
                continue
            lines.append(f"- **`{_short_id(w.target_id, 24)}` note:** {html.escape(note, quote=False)}")
    lines.append("")
    lines.append("## 2. Per-Wallet Satoshi / Patoshi Attribution (Test-by-Test)")
    lines.append("")
    lines.append("| Target | Score | Classification | Conf | Patoshi LSB | Min Delta / Inv | Spend Status |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
    for sa in assessments:
        s_str = f"{sa.satoshi_score:.1f}/100" if sa.satoshi_score is not None else "N/A"
        lsb_str = f"{sa.patoshi_lsb_rate:.1%}" if sa.patoshi_lsb_rate is not None else "n/a"
        dt_str = f"{sa.min_prev_delta_sec}s" if sa.min_prev_delta_sec is not None else "n/a"
        lines.append(
            f"| `{_short_id(sa.target_id, 24)}` | {s_str} | {sa.classification} | "
            f"{sa.confidence.upper()} | {lsb_str} | {dt_str} / {sa.inversion_count} | `{sa.coinbase_spend_status}` |"
        )
    lines.append("")
    for sa in assessments:
        s_str = f"{sa.satoshi_score:.1f}/100" if sa.satoshi_score is not None else "N/A"
        lines.append(f"### Target `{sa.target_id}` — {sa.classification} ({s_str}, {sa.confidence.upper()})")
        lines.append("")
        for chk in sa.checks:
            status_lbl = "PASS" if chk.passed is True else ("FAIL" if chk.passed is False else "INFO")
            what_tests = PATOSHI_CHECK_EXPLANATIONS.get(chk.name, "Evaluates Patoshi attribution indicator.")
            cites = format_short_cites(chk.citations)
            lines.append(f"- **`{chk.name}` [{status_lbl}]:** {chk.detail} {cites}".rstrip())
            lines.append(f"  - *What this check tests:* {what_tests}")
        if sa.caveats:
            lines.append("")
            lines.append("> [!WARNING]")
            for cav in sa.caveats:
                lines.append(f"> - {cav}")
        lines.append("")

    lines.append("## 3. Pairwise Correlation Matrix & Test-by-Test Explanations")
    lines.append("")
    lines.append("| Pair | Overall | Miner Score | On-Chain Score | Verdict | Confidence |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
    for p in report.pairs:
        m_str = f"{p.miner_score:.1f}/100" if p.miner_score is not None else "N/A"
        o_str = f"{p.onchain_score:.1f}/100" if p.onchain_score is not None else "N/A"
        lines.append(
            f"| `{_short_id(p.wallet_a, 18)}` vs `{_short_id(p.wallet_b, 18)}` | "
            f"**{p.overall_score:.1f}/100** | {m_str} | {o_str} | {p.verdict} | {p.confidence.upper()} |"
        )
    lines.append("")

    for idx, pair in enumerate(report.pairs, start=1):
        m_str = f"{pair.miner_score:.1f}/100" if pair.miner_score is not None else "N/A"
        o_str = f"{pair.onchain_score:.1f}/100" if pair.onchain_score is not None else "N/A"
        lines.append(f"### Pair {idx}: `{pair.wallet_a}` vs `{pair.wallet_b}`")
        lines.append("")
        lines.append("> [!IMPORTANT]")
        lines.append(
            f"> <strong>Overall Score: {pair.overall_score:.1f}/100 — {pair.verdict} (Confidence: {pair.confidence.upper()})</strong><br>"
        )
        lines.append(f"> Miner Fingerprint Sub-Score: <code>{m_str}</code> | On-Chain Graph Sub-Score: <code>{o_str}</code>")
        lines.append("")
        lines.append("| Forensic Test | Category | Score | Weight | Confidence |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for sig in pair.signals:
            sc_str = "N/A (Skipped)" if sig.score is None else f"{sig.score:.1f}/100"
            lines.append(
                f"| `{sig.name}` | {sig.category} | {sc_str} | {sig.weight:.2f} | {sig.confidence.upper()} |"
            )
        lines.append("")
        lines.append("#### Detailed Score Explanations")
        lines.append("")
        for sig in pair.signals:
            sc_str = "N/A (Skipped)" if sig.score is None else f"{sig.score:.1f}/100"
            what_it_tests = SIGNAL_EXPLANATIONS.get(sig.name, "Evaluates forensic correlation signal.")
            cites = format_short_cites(sig.citations)
            ev_str = _format_evidence_highlights(sig)
            lines.append(f"- **`{sig.name}` — {sc_str}** (weight `{sig.weight:.2f}`, {sig.confidence})")
            lines.append(f"  - *What it tests:* {what_it_tests}")
            lines.append(f"  - *Why it scored this way:* {sig.summary} {cites}".rstrip())
            if ev_str:
                lines.append(f"  - *Key metrics:* `{ev_str}`")
        lines.append("")
        if pair.caveats:
            lines.append("> [!WARNING]")
            for cav in pair.caveats:
                lines.append(f"> - {cav}")
            lines.append("")

    lines.append("## 4. Detected Wallet Clusters")
    lines.append("")
    cluster_attr_map = _resolve_cluster_attributions(report)
    conflict_warnings: list[str] = []
    for idx, cluster in enumerate(report.clusters, start=1):
        kind_lbl = "Cluster" if len(cluster) > 1 else "Singleton"
        joined = ", ".join(f"`{t}`" for t in cluster)
        ca = cluster_attr_map.get(idx)
        ca_text = format_cluster_attribution(ca) if ca is not None else None
        if ca_text:
            lines.append(
                f"- **{kind_lbl} {idx}** ({len(cluster)} target(s)): {joined} — **Entity:** {html.escape(ca_text, quote=False)}"
            )
        else:
            lines.append(f"- **{kind_lbl} {idx}** ({len(cluster)} target(s)): {joined}")
        if ca is not None and ca.conflict and ca_text:
            conflict_warnings.append(
                f"<strong>Conflicting Arkham Entity Attribution (Cluster {idx}):</strong> {html.escape(ca_text)}"
            )
    if conflict_warnings:
        lines.append("")
        lines.append("> [!WARNING]")
        for cw in conflict_warnings:
            lines.append(f"> - {cw}")
    lines.append("")

    all_cite_keys: list[str] = []
    for sa in assessments:
        all_cite_keys.extend(sa.citations)
        for chk in sa.checks:
            all_cite_keys.extend(chk.citations)
    for pair in report.pairs:
        for sig in pair.signals:
            all_cite_keys.extend(sig.citations)
    resolved_refs = resolve_citations(all_cite_keys)
    if resolved_refs:
        lines.append("## 5. Research References")
        lines.append("")
        for idx, ref in enumerate(resolved_refs, start=1):
            lines.append(
                f"{idx}. **{ref.authors} ({ref.year}).** *{ref.title}.* {ref.venue}. {ref.url} — {ref.contribution}"
            )
        lines.append("")

    lines.append("> [!NOTE]")
    lines.append(
        "> Miner fingerprints are probabilistic behavioral and hardware-class indicators "
        "(nonce patterns, extraNonce counters, timestamps, and pool templates), not cryptographic serial numbers."
    )
    return "\n".join(lines)


def render_inspect_markdown(profile: WalletProfile) -> str:
    """Render a detailed single-target Markdown report with test-by-test Patoshi explanations for PDF export."""
    sa = assess_satoshi_attribution(profile)
    st = _wallet_summary_stats(profile)
    s_str = f"{sa.satoshi_score:.1f}/100" if sa.satoshi_score is not None else "N/A"
    lines: list[str] = [
        f"# Target Inspection Report: {profile.target_id}",
        "",
        f"**Type:** {profile.address_type} | **Total Txs:** {profile.total_tx_count} (fetched {len(profile.txs)}) | "
        f"**Mined Blocks:** {len(profile.mined_blocks)} (`{st['height_range']}`)",
        "",
    ]
    if profile.entity_attribution is not None:
        lines.append(
            f"**Real-World Entity (OSINT):** {html.escape(format_entity_attribution(profile.entity_attribution), quote=False)}"
        )
        lines.append("")
    lines.extend([
        "> [!IMPORTANT]",
        f"> <strong>Satoshi / Patoshi Attribution: {s_str} — {sa.classification} (Confidence: {sa.confidence.upper()})</strong>",
        "",
        "## Check-by-Check Forensic Explanations",
        "",
    ])
    for chk in sa.checks:
        flag = "PASS" if chk.passed is True else ("FAIL" if chk.passed is False else "INFO")
        what_tests = PATOSHI_CHECK_EXPLANATIONS.get(chk.name, "Evaluates Patoshi attribution criterion.")
        cites = format_short_cites(chk.citations)
        lines.append(f"- **`{chk.name}` [{flag}]:** {chk.detail} {cites}".rstrip())
        lines.append(f"  - *What this check tests:* {what_tests}")
    lines.append("")
    if profile.mined_blocks:
        lines.append("## Sampled Mined Blocks")
        lines.append("")
        lines.append("| Height | Timestamp (UTC) | Nonce Hex | LSB | DeltaPrev | ExtraNonce |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for b in profile.mined_blocks[:25]:
            dt_str = f"{b.timestamp - b.prev_block_timestamp:+d}s" if b.prev_block_timestamp is not None else "n/a"
            en_str = str(b.coinbase.extra_nonce_int) if b.coinbase.extra_nonce_int is not None else (b.coinbase.extra_nonce_hex[:10] or "-")
            lines.append(
                f"| {b.height} | {_format_ts(b.timestamp)} | `0x{b.nonce:08x}` | {b.nonce & 0xFF} | {dt_str} | `{en_str}` |"
            )
        lines.append("")
    filtered_notes = [
        n
        for n in profile.notes
        if not (profile.entity_attribution is not None and n.startswith("Real-world entity:"))
    ]
    if sa.caveats or filtered_notes:
        lines.append("> [!WARNING]")
        for item in sa.caveats + filtered_notes:
            lines.append(f"> - {html.escape(item)}")
        lines.append("")
    refs = resolve_citations(sa.citations)
    if refs:
        lines.append("## Research References")
        lines.append("")
        for idx, ref in enumerate(refs, start=1):
            lines.append(f"{idx}. **{ref.authors} ({ref.year}).** *{ref.title}.* {ref.venue}. {ref.url}")
    return "\n".join(lines)


def _run_pdf_generator(
    markdown_text: str,
    output_path: str | Path,
    title: str,
    subtitle: str,
    palette: str = "forest-alabaster",
    layout: str = "marginalia",
) -> Path:
    if not PDF_GENERATOR_SCRIPT.exists():
        raise FileNotFoundError(f"Pre-built PDF generator script not found at {PDF_GENERATOR_SCRIPT}")
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".md", delete=False, mode="w", encoding="utf-8") as tmp:
        tmp.write(markdown_text)
        tmp_md_path = tmp.name
    try:
        cmd = [
            sys.executable,
            str(PDF_GENERATOR_SCRIPT),
            tmp_md_path,
            "-o",
            str(out_path),
            "-l",
            layout,
            "-p",
            palette,
            "--no-preview",
            "--title",
            title,
            "--subtitle",
            subtitle,
            "--author",
            "MinerDNA Forensics Engine",
        ]
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    finally:
        try:
            os.remove(tmp_md_path)
        except OSError:
            pass
    return out_path


def export_pdf(
    report: AnalysisReport,
    path: str | Path,
    palette: str = "forest-alabaster",
    layout: str = "marginalia",
) -> Path:
    """Export an explanatory Tufte Marginalia PDF detailing what every forensic test scored and why."""
    md_text = render_markdown_report(report)
    return _run_pdf_generator(
        md_text,
        path,
        title="MinerDNA Forensics Report",
        subtitle=f"{len(report.wallets)} Targets & Test-by-Test Correlation Breakdown",
        palette=palette,
        layout=layout,
    )


def export_inspect_pdf(
    profile: WalletProfile,
    path: str | Path,
    palette: str = "forest-alabaster",
    layout: str = "marginalia",
) -> Path:
    """Export an explanatory Tufte Marginalia PDF for a single inspected wallet or block."""
    md_text = render_inspect_markdown(profile)
    return _run_pdf_generator(
        md_text,
        path,
        title=f"MinerDNA Target Inspection: {_short_id(profile.target_id, 24)}",
        subtitle="Satoshi / Patoshi Attribution & Block Fingerprint Breakdown",
        palette=palette,
        layout=layout,
    )
