"""Live mainnet benchmark against 18 verified 2009-2014 wallets across 10 historical mining entities."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from miner_forensics.arkham import enrich_profiles_with_arkham
from miner_forensics.cache import ForensicCache
from miner_forensics.fetcher import BitcoinFetcher
from miner_forensics.report import export_html, render_terminal_report
from miner_forensics.scorer import analyze_wallets

BENCH_DIR = Path(__file__).resolve().parent
REGISTRY_PATH = BENCH_DIR / "arkham_2009_2014_miners.json"
RESULTS_DIR = BENCH_DIR / "results"
MAX_2014_HEIGHT = 336_860  # Last Bitcoin block mined in 2014 (Dec 31, 2014 UTC)


def _era_audit(profiles: list[Any], meta_by_addr: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    rows: list[dict[str, Any]] = []
    all_within_era = True
    for prof in profiles:
        meta = meta_by_addr[prof.target_id]
        heights = [b.height for b in prof.mined_blocks]
        years = sorted({time.gmtime(b.timestamp).tm_year for b in prof.mined_blocks})
        post_2014 = [h for h in heights if h > MAX_2014_HEIGHT]
        if post_2014:
            all_within_era = False
        rows.append(
            {
                "address": prof.target_id,
                "label": meta["label"],
                "entity_name": meta["entity_name"],
                "expected_era_year": meta["era_year"],
                "sampled_mined_heights": heights,
                "mined_years": years,
                "post_2014_heights": post_2014,
                "within_2009_2014": len(post_2014) == 0,
            }
        )
    return rows, all_within_era


def _compact_report_dict(report_dict: dict[str, Any]) -> dict[str, Any]:
    """Strip raw tx/neighbor/BFS hex payloads from archived benchmark JSON while keeping all scores & clusters."""
    compact_wallets: list[dict[str, Any]] = []
    for w in report_dict.get("wallets") or []:
        compact_wallets.append(
            {
                "target_id": w.get("target_id"),
                "address_type": w.get("address_type"),
                "total_tx_count": w.get("total_tx_count"),
                "fetched_tx_count": len(w.get("txs") or []),
                "mined_block_heights": [b.get("height") for b in (w.get("mined_blocks") or [])],
                "neighbor_block_count": len(w.get("neighbor_blocks") or []),
                "hop1_count": len(w.get("hop1_profiles") or {}),
                "notes": w.get("notes") or [],
                "entity_attribution": w.get("entity_attribution"),
            }
        )
    out = dict(report_dict)
    out["wallets"] = compact_wallets
    return out


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    registry = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    wallet_entries = registry["wallets"]
    gt_pairs = registry["ground_truth_pairs"]
    meta_by_addr = {w["address"]: w for w in wallet_entries}

    print(
        f"Loaded {len(wallet_entries)} verified 2009-2014 wallets across "
        f"{len({w['entity_id'] for w in wallet_entries})} historical/Arkham entities."
    )

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    cache_path = ROOT / "cache.sqlite"

    t_start = time.time()
    profiles = []
    with ForensicCache(cache_path) as cache:
        fetcher = BitcoinFetcher(cache=cache, max_blocks=4, max_txs=250, timeout=18, max_workers=4)
        try:
            for entry in wallet_entries:
                addr = entry["address"]
                t0 = time.time()
                print(f"  Fetching {entry['label']} ({addr}) ...", flush=True)
                prof = fetcher.fetch_target(
                    addr,
                    neighbor_window=20,
                    check_forks=True,
                    trace_hops=2,
                )
                dt = time.time() - t0
                hs = [b.height for b in prof.mined_blocks]
                print(
                    f"    -> blocks={hs}, {len(prof.txs)}/{prof.total_tx_count} txs, "
                    f"{len(prof.neighbor_blocks)} neighbor blks, {len(prof.hop1_profiles)} hop1 ({dt:.1f}s)",
                    flush=True,
                )
                profiles.append(prof)
        finally:
            fetcher.close()

        arkham_res = enrich_profiles_with_arkham(profiles, cache=cache)
        print(
            f"Arkham API status: {arkham_res['status']} "
            f"(matched={arkham_res['matched']}/{arkham_res['queried']})"
        )

    era_audit_rows, all_within_era = _era_audit(profiles, meta_by_addr)
    report = analyze_wallets(profiles, cluster_threshold=65.0)
    elapsed = time.time() - t_start

    pair_map: dict[tuple[str, str], Any] = {}
    for p in report.pairs:
        pair_map[(p.wallet_a, p.wallet_b)] = p
        pair_map[(p.wallet_b, p.wallet_a)] = p

    scorecard: list[dict[str, Any]] = []
    tp = fp = tn = fn = 0
    for gt in gt_pairs:
        p = pair_map[(gt["a"], gt["b"])]
        predicted_same = (p.verdict != "Insufficient / No Link Evidence") and (p.overall_score >= 65.0)
        expected_same = bool(gt["expected_same_entity"])
        if expected_same and predicted_same:
            tp += 1
        elif expected_same and not predicted_same:
            fn += 1
        elif not expected_same and predicted_same:
            fp += 1
        else:
            tn += 1

        active_sigs = [
            {
                "name": s.name,
                "score": s.score,
                "weight": s.weight,
                "confidence": s.confidence,
                "summary": s.summary,
            }
            for s in p.signals
            if s.score is not None
        ]
        scorecard.append(
            {
                "description": gt["description"],
                "wallet_a": gt["a"],
                "wallet_b": gt["b"],
                "expected_same_entity": expected_same,
                "predicted_same_entity": predicted_same,
                "passed": (predicted_same == expected_same),
                "overall_score": p.overall_score,
                "miner_score": p.miner_score,
                "onchain_score": p.onchain_score,
                "verdict": p.verdict,
                "confidence": p.confidence,
                "caveats": p.caveats,
                "active_signals": active_sigs,
            }
        )

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    specificity = tn / (tn + fp) if (tn + fp) else 0.0
    accuracy = (tp + tn) / len(gt_pairs) if gt_pairs else 0.0

    sa_summary = []
    for sa in report.satoshi_assessments:
        m = meta_by_addr[sa.target_id]
        sa_summary.append(
            {
                "address": sa.target_id,
                "label": m["label"],
                "entity_name": m["entity_name"],
                "satoshi_score": sa.satoshi_score,
                "classification": sa.classification,
                "confidence": sa.confidence,
                "patoshi_lsb_rate": sa.patoshi_lsb_rate,
                "lsb_subbands": sa.lsb_subbands,
                "min_prev_delta_sec": sa.min_prev_delta_sec,
                "inversion_count": sa.inversion_count,
                "coinbase_spend_status": sa.coinbase_spend_status,
                "caveats": sa.caveats,
            }
        )

    payload = {
        "benchmark_meta": {
            "name": registry["benchmark_name"],
            "era_max_height": MAX_2014_HEIGHT,
            "all_mined_blocks_within_2009_2014": all_within_era,
            "elapsed_seconds": round(elapsed, 2),
            "arkham_api": arkham_res,
            "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
            "metrics": {
                "accuracy": round(accuracy, 4),
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "specificity": round(specificity, 4),
            },
            "wallets": wallet_entries,
        },
        "era_audit": era_audit_rows,
        "satoshi_summary": sa_summary,
        "ground_truth_scorecard": scorecard,
        "report": _compact_report_dict(report.to_dict()),
    }

    json_path = RESULTS_DIR / "arkham_2009_2014_report.json"
    html_path = RESULTS_DIR / "arkham_2009_2014_report.html"
    txt_path = RESULTS_DIR / "arkham_2009_2014_summary.txt"

    json_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    export_html(report, html_path)

    term_txt = render_terminal_report(report)
    lines = [
        term_txt,
        "",
        "=" * 98,
        f"2009-2014 ERA AUDIT (max block <= #{MAX_2014_HEIGHT}): ALL_WITHIN_ERA={all_within_era}",
        "=" * 98,
    ]
    for er in era_audit_rows:
        lines.append(
            f"  {er['label']:<24} {er['address']} blocks={er['sampled_mined_heights']} "
            f"years={er['mined_years']} post2014={er['post_2014_heights']}"
        )
    lines.extend(
        [
            "",
            "=" * 98,
            "GROUND-TRUTH ENTITY BENCHMARK SCORECARD (Threshold >= 65.0)",
            "=" * 98,
        ]
    )
    for item in scorecard:
        status = "PASS" if item["passed"] else "MISS"
        m_s = "N/A" if item["miner_score"] is None else f"{item['miner_score']:.1f}"
        o_s = "N/A" if item["onchain_score"] is None else f"{item['onchain_score']:.1f}"
        lines.append(
            f"[{status}] {item['description']:<60} "
            f"exp={str(item['expected_same_entity']):<5} score={item['overall_score']:5.1f} "
            f"(miner={m_s}, onchain={o_s}) | {item['verdict']}"
        )
    lines.append(
        f"\nConfusion Matrix: TP={tp}, FP={fp}, TN={tn}, FN={fn} | "
        f"Precision={precision:.1%}, Recall={recall:.1%}, Specificity={specificity:.1%}, Accuracy={(tp + tn)}/{len(gt_pairs)}"
    )
    summary_full = "\n".join(lines)
    txt_path.write_text(summary_full, encoding="utf-8")

    print("\n" + summary_full)
    print(f"\nSaved JSON -> {json_path}")
    print(f"Saved HTML -> {html_path}")
    print(f"Saved Summary -> {txt_path}")
    return 0 if all_within_era else 2


if __name__ == "__main__":
    raise SystemExit(main())
