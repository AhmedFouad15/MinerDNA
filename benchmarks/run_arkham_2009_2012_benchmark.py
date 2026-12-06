"""Live mainnet benchmark against 10 verified 2009-2012 wallets across 7 historical entities."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import requests

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from miner_forensics.cache import ForensicCache
from miner_forensics.fetcher import BitcoinFetcher
from miner_forensics.report import export_html, render_terminal_report
from miner_forensics.scorer import analyze_wallets

BENCH_DIR = Path(__file__).resolve().parent
REGISTRY_PATH = BENCH_DIR / "arkham_2009_2012_entities.json"
RESULTS_DIR = BENCH_DIR / "results"


def _query_arkham_labels(addresses: list[str]) -> dict[str, Any]:
    """Query official api.arkm.com intelligence endpoint when ARKHAM_API_KEY is configured."""
    api_key = os.environ.get("ARKHAM_API_KEY", "").strip()
    if not api_key:
        return {
            "arkham_api_status": "skipped_no_api_key",
            "note": (
                "ARKHAM_API_KEY not set in environment; using verified public Arkham entity catalog "
                "and live BTC/BCH/BSV blockchain APIs."
            ),
            "labels": {},
        }

    labels: dict[str, Any] = {}
    session = requests.Session()
    session.headers.update({"API-Key": api_key, "User-Agent": "MinerDNA-Benchmark/0.2"})
    try:
        for addr in addresses:
            try:
                resp = session.get(f"https://api.arkm.com/intelligence/address/{addr}", timeout=12)
                if resp.status_code == 200:
                    labels[addr] = resp.json()
                else:
                    labels[addr] = {"error": f"HTTP {resp.status_code}"}
            except Exception as exc:
                labels[addr] = {"error": str(exc)}
    finally:
        session.close()
    return {"arkham_api_status": "queried", "labels": labels}


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    registry = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    wallet_entries = registry["wallets"]
    gt_pairs = registry["ground_truth_pairs"]
    addresses = [w["address"] for w in wallet_entries]
    meta_by_addr = {w["address"]: w for w in wallet_entries}

    print(f"Loaded {len(addresses)} verified 2009-2012 wallets across 7 entities.")
    arkham_res = _query_arkham_labels(addresses)
    print(f"Arkham API status: {arkham_res['arkham_api_status']}")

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
                print(
                    f"    -> {len(prof.mined_blocks)} blocks, {len(prof.txs)}/{prof.total_tx_count} txs, "
                    f"{len(prof.neighbor_blocks)} neighbor blks, {len(prof.hop1_profiles)} hop1 ({dt:.1f}s)",
                    flush=True,
                )
                profiles.append(prof)
        finally:
            fetcher.close()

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
            "elapsed_seconds": round(elapsed, 2),
            "arkham_api": arkham_res,
            "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
            "accuracy": round((tp + tn) / len(gt_pairs), 4),
            "wallets": wallet_entries,
        },
        "satoshi_summary": sa_summary,
        "ground_truth_scorecard": scorecard,
        "report": report.to_dict(),
    }

    json_path = RESULTS_DIR / "arkham_2009_2012_report.json"
    html_path = RESULTS_DIR / "arkham_2009_2012_report.html"
    txt_path = RESULTS_DIR / "arkham_2009_2012_summary.txt"

    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    export_html(report, html_path)

    term_txt = render_terminal_report(report)
    lines = [
        term_txt,
        "",
        "=" * 94,
        "GROUND-TRUTH ENTITY BENCHMARK SCORECARD (Threshold >= 65.0)",
        "=" * 94,
    ]
    for item in scorecard:
        status = "PASS" if item["passed"] else "MISS"
        m_s = "N/A" if item["miner_score"] is None else f"{item['miner_score']:.1f}"
        o_s = "N/A" if item["onchain_score"] is None else f"{item['onchain_score']:.1f}"
        lines.append(
            f"[{status}] {item['description']:<58} "
            f"exp={str(item['expected_same_entity']):<5} score={item['overall_score']:5.1f} "
            f"(miner={m_s}, onchain={o_s}) | {item['verdict']}"
        )
    lines.append(
        f"\nConfusion Matrix: TP={tp}, FP={fp}, TN={tn}, FN={fn} | Accuracy={(tp + tn)}/{len(gt_pairs)}"
    )
    summary_full = "\n".join(lines)
    txt_path.write_text(summary_full, encoding="utf-8")

    print("\n" + summary_full)
    print(f"\nSaved JSON -> {json_path}")
    print(f"Saved HTML -> {html_path}")
    print(f"Saved Summary -> {txt_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
