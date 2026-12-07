"""Command-line interface for BTC Miner Fingerprint & Wallet Correlation Engine."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from miner_forensics.arkham import enrich_profiles_with_arkham
from miner_forensics.cache import DEFAULT_CACHE_PATH, ForensicCache
from miner_forensics.era_index import DEFAULT_ERA_INDEX_PATH, EraIndex
from miner_forensics.fetcher import BitcoinFetcher, validate_target
from miner_forensics.report import (
    export_html,
    export_inspect_pdf,
    export_json,
    export_pdf,
    render_inspect_report,
    render_terminal_report,
)
from miner_forensics.scorer import analyze_wallets
from miner_forensics.web import serve_web

DEMO_TARGETS = [
    "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S",  # Satoshi-era Block 9 (Patoshi)
    "block:10",                              # Patoshi-era Block 10
    "block:78",                              # Hal Finney Block 78 (Satoshi-era Non-Patoshi)
    "block:900000",                          # Modern ViaBTC Block 900000
]


def _configure_stdio() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="minerdna",
        description="MinerDNA - Probabilistic Bitcoin miner fingerprinting & wallet correlation engine.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common_fetch_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument("--max-blocks", type=int, default=25, help="Max mined blocks sampled per wallet (default: 25)")
        p.add_argument("--max-txs", type=int, default=250, help="Max transactions fetched per wallet (default: 250)")
        p.add_argument("--neighbor-window", type=int, default=0, help="Pre-BIP34 +-N neighbor block cloud for RANSAC slopes (default: 0)")
        p.add_argument("--cross-chain", action="store_true", help="Check BCH/BSV post-fork key reuse on 1.../3... addresses")
        p.add_argument(
            "--trace-hops",
            type=int,
            choices=[1, 2, 3, 4],
            default=1,
            help="On-chain sweep/funding hop depth (1-4; >=3 uses bidirectional BFS; default: 1)",
        )
        p.add_argument("--deep", action="store_true", help="Preset enabling --neighbor-window 50, --cross-chain, and >=2 hop tracing")
        p.add_argument("--esplora-url", type=str, default=None, help="Custom Esplora/Mempool REST base URL (overrides public endpoints)")
        p.add_argument("--electrum-url", type=str, default=None, help="Electrs/Fulcrum server URL (tcp://host:port or ssl://host:port)")
        p.add_argument("--rpc-url", type=str, default=None, help="Bitcoin Core JSON-RPC URL (http://user:pass@host:port)")
        p.add_argument("--era-index", type=str, default=None, help="Path to local pre-BIP34 SQLite era index")
        p.add_argument("--arkham", action="store_true", help="Fetch optional real-world entity names from Arkham API (uses ARKHAM_API_KEY or --arkham-api-key)")
        p.add_argument("--arkham-api-key", type=str, default=None, help="Arkham API key for entity naming (implies --arkham)")
        p.add_argument("--cache", type=str, default=str(DEFAULT_CACHE_PATH), help="SQLite cache path")
        p.add_argument("--no-cache", action="store_true", help="Disable SQLite cache (use in-memory only)")

    p_analyze = sub.add_parser("analyze", help="Compare 2 or more wallets / block:<height> targets")
    p_analyze.add_argument("targets", nargs="+", help="2+ Bitcoin addresses or block:<height> specifiers")
    add_common_fetch_flags(p_analyze)
    p_analyze.add_argument("--threshold", type=float, default=65.0, help="Cluster score threshold (default: 65.0)")
    p_analyze.add_argument("--html", type=str, help="Write standalone HTML5 visual dashboard to path")
    p_analyze.add_argument("--json", type=str, help="Write full JSON report to path")
    p_analyze.add_argument("--pdf", type=str, help="Write explanatory Warm Alabaster Tufte Marginalia PDF report to path")

    p_inspect = sub.add_parser("inspect", help="Inspect miner/wallet fingerprints for a single target")
    p_inspect.add_argument("target", help="Bitcoin address or block:<height>")
    add_common_fetch_flags(p_inspect)
    p_inspect.add_argument("--json", type=str, help="Optional JSON export path")
    p_inspect.add_argument("--pdf", type=str, help="Optional explanatory PDF export path")

    p_demo = sub.add_parser(
        "demo",
        help="Run live demo comparing Block 9 (Patoshi), block:10, block:78 (Hal Finney), and block:900000",
    )
    p_demo.add_argument("--max-blocks", type=int, default=5, help="Max blocks per demo wallet (default: 5)")
    p_demo.add_argument("--neighbor-window", type=int, default=0, help="Pre-BIP34 +-N neighbor block cloud for RANSAC slopes")
    p_demo.add_argument("--cross-chain", action="store_true", help="Check BCH/BSV post-fork key reuse")
    p_demo.add_argument("--trace-hops", type=int, choices=[1, 2, 3, 4], default=1, help="On-chain sweep/funding hop depth (1-4; default: 1)")
    p_demo.add_argument("--deep", action="store_true", help="Preset enabling --neighbor-window 50, --cross-chain, and >=2 hop tracing")
    p_demo.add_argument("--esplora-url", type=str, default=None, help="Custom Esplora/Mempool REST base URL")
    p_demo.add_argument("--electrum-url", type=str, default=None, help="Electrs/Fulcrum server URL (tcp://host:port or ssl://host:port)")
    p_demo.add_argument("--rpc-url", type=str, default=None, help="Bitcoin Core JSON-RPC URL (http://user:pass@host:port)")
    p_demo.add_argument("--era-index", type=str, default=None, help="Path to local pre-BIP34 SQLite era index")
    p_demo.add_argument("--arkham", action="store_true", help="Fetch optional real-world entity names from Arkham API (uses ARKHAM_API_KEY or --arkham-api-key)")
    p_demo.add_argument("--arkham-api-key", type=str, default=None, help="Arkham API key for entity naming (implies --arkham)")
    p_demo.add_argument("--cache", type=str, default=str(DEFAULT_CACHE_PATH), help="SQLite cache path")
    p_demo.add_argument("--no-cache", action="store_true", help="Disable persistent SQLite cache")
    p_demo.add_argument("--html", type=str, help="Optional HTML output path")
    p_demo.add_argument("--json", type=str, help="Optional JSON output path")
    p_demo.add_argument("--pdf", type=str, help="Optional explanatory PDF output path")

    p_idx = sub.add_parser("index-era", help="Build or query local pre-BIP34 (#0..#227,835) era SQLite index")
    p_idx.add_argument("--era-index", type=str, default=str(DEFAULT_ERA_INDEX_PATH), help="Path to pre-BIP34 SQLite index")
    p_idx.add_argument("--start", type=int, default=None, help="Start block height (default: 0 when --end is set)")
    p_idx.add_argument("--end", type=int, default=None, help="End block height (max 227835)")
    p_idx.add_argument("--status", action="store_true", help="Print local era index coverage statistics")
    p_idx.add_argument("--find-slope", type=int, default=None, help="Run offline RANSAC slope discovery around block height")
    p_idx.add_argument("--window", type=int, default=200, help="Height window around --find-slope target (default: 200)")
    p_idx.add_argument("--workers", type=int, default=4, help="Parallel worker threads for indexing (default: 4)")
    p_idx.add_argument("--batch-size", type=int, default=50, help="SQLite commit batch size (default: 50)")
    p_idx.add_argument("--esplora-url", type=str, default=None, help="Custom Esplora/Mempool REST base URL")
    p_idx.add_argument("--electrum-url", type=str, default=None, help="Electrs/Fulcrum server URL")
    p_idx.add_argument("--rpc-url", type=str, default=None, help="Bitcoin Core JSON-RPC URL")
    p_idx.add_argument("--cache", type=str, default=str(DEFAULT_CACHE_PATH), help="SQLite cache path")
    p_idx.add_argument("--no-cache", action="store_true", help="Disable persistent SQLite cache")

    p_serve = sub.add_parser("serve", help="Launch minimalist local white & black MinerDNA Web UI")
    p_serve.add_argument("--host", type=str, default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8000, help="Listen port (default: 8000)")
    p_serve.add_argument("--cache", type=str, default=str(DEFAULT_CACHE_PATH), help="SQLite cache path")
    p_serve.add_argument("--era-index", type=str, default=None, help="Optional pre-BIP34 SQLite era index path")
    p_serve.add_argument("--no-browser", action="store_true", help="Do not auto-open the web browser")
    p_serve.add_argument(
        "--gitbook-url",
        type=str,
        default=None,
        help="Live GitBook site or proxy URL served under /docs (overrides MINERDNA_GITBOOK_URL; pass 'offline' for local docs)",
    )

    p_clear = sub.add_parser("cache-clear", help="Clear cached Bitcoin blocks and address responses")
    p_clear.add_argument("--cache", type=str, default=str(DEFAULT_CACHE_PATH), help="SQLite cache path")

    return parser


def _open_era_index(era_index_path: str | None, no_cache: bool) -> EraIndex | None:
    if era_index_path:
        return EraIndex(era_index_path)
    if (not no_cache) and DEFAULT_ERA_INDEX_PATH.exists():
        return EraIndex(DEFAULT_ERA_INDEX_PATH)
    return None


def _run_analyze(
    targets: list[str],
    max_blocks: int,
    max_txs: int,
    neighbor_window: int,
    check_forks: bool,
    trace_hops: int,
    cache_path: str,
    no_cache: bool,
    threshold: float,
    html_out: str | None,
    json_out: str | None,
    pdf_out: str | None,
    use_arkham: bool = False,
    arkham_api_key: str | None = None,
    esplora_url: str | None = None,
    electrum_url: str | None = None,
    rpc_url: str | None = None,
    era_index_path: str | None = None,
) -> int:
    if len(targets) < 2:
        print("Error: 'analyze' requires at least 2 targets (addresses or block:<height>).", file=sys.stderr)
        return 2

    for t in targets:
        try:
            validate_target(t)
        except ValueError as exc:
            print(f"Validation error: {exc}", file=sys.stderr)
            return 2

    db_target = ":memory:" if no_cache else cache_path
    era_idx = _open_era_index(era_index_path, no_cache)
    try:
        with ForensicCache(db_target) as cache:
            fetcher = BitcoinFetcher(
                cache=cache,
                max_blocks=max_blocks,
                max_txs=max_txs,
                esplora_url=esplora_url,
                electrum_url=electrum_url,
                rpc_url=rpc_url,
                era_index=era_idx,
            )
            try:
                profiles = [
                    fetcher.fetch_target(
                        t,
                        neighbor_window=neighbor_window,
                        check_forks=check_forks,
                        trace_hops=trace_hops,
                    )
                    for t in targets
                ]
            finally:
                fetcher.close()

            if use_arkham:
                arkham_meta = enrich_profiles_with_arkham(profiles, cache=cache, api_key=arkham_api_key)
                if arkham_meta.get("status") == "skipped_no_api_key":
                    print(
                        "Note: --arkham requested but ARKHAM_API_KEY is not set; continuing without Arkham labels.",
                        file=sys.stderr,
                    )
                elif arkham_meta.get("errors"):
                    for err in arkham_meta["errors"]:
                        print(f"Arkham lookup note: {err}", file=sys.stderr)
    finally:
        if era_idx is not None:
            era_idx.close()

    report = analyze_wallets(profiles, cluster_threshold=threshold)
    print(render_terminal_report(report))

    if json_out:
        p = export_json(report, json_out)
        print(f"\nSaved JSON report -> {p}")
    if html_out:
        p = export_html(report, html_out)
        print(f"Saved HTML visual report -> {p}")
    if pdf_out:
        p = export_pdf(report, pdf_out)
        print(f"Saved PDF report -> {p}")
    return 0


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        serve_kwargs: dict[str, object] = {
            "host": args.host,
            "port": args.port,
            "cache_path": args.cache,
            "era_index_path": args.era_index,
            "open_browser": not args.no_browser,
        }
        if args.gitbook_url is not None:
            serve_kwargs["gitbook_url"] = args.gitbook_url
        return serve_web(**serve_kwargs)  # type: ignore[arg-type]

    if args.command == "cache-clear":
        p = Path(args.cache)
        with ForensicCache(p) as cache:
            before = cache.stats()
            cache.clear()
        print(f"Cleared cache at {p} (removed {before}).")
        return 0

    if args.command == "index-era":
        import json

        if not args.status and args.find_slope is None and args.end is None:
            print(
                "Error: 'index-era' requires --status, --find-slope <height>, or --end <height>.",
                file=sys.stderr,
            )
            return 2

        with EraIndex(args.era_index) as era_idx:
            if args.status:
                print(json.dumps(era_idx.stats(), indent=2))
                if args.find_slope is None and args.end is None:
                    return 0

            if args.find_slope is not None:
                res = era_idx.discover_same_slope_blocks(args.find_slope, window=args.window)
                print(json.dumps(res, indent=2))
                if args.end is None:
                    return 0

            if args.end is not None:
                start_h = 0 if args.start is None else args.start
                if args.end < start_h or start_h < 0:
                    print(f"Validation error: invalid range {start_h}..{args.end}", file=sys.stderr)
                    return 2
                db_target = ":memory:" if args.no_cache else args.cache
                with ForensicCache(db_target) as cache:
                    fetcher = BitcoinFetcher(
                        cache=cache,
                        max_workers=args.workers,
                        esplora_url=args.esplora_url,
                        electrum_url=args.electrum_url,
                        rpc_url=args.rpc_url,
                        era_index=era_idx,
                    )
                    try:
                        summary = era_idx.index_height_range(
                            fetcher,
                            start_h,
                            args.end,
                            batch_size=args.batch_size,
                        )
                    finally:
                        fetcher.close()
                print(json.dumps({"index_result": summary, "stats": era_idx.stats()}, indent=2))
        return 0

    if args.command == "inspect":
        try:
            validate_target(args.target)
        except ValueError as exc:
            print(f"Validation error: {exc}", file=sys.stderr)
            return 2
        nw = args.neighbor_window if args.neighbor_window > 0 else (50 if args.deep else 0)
        cf = bool(args.cross_chain or args.deep)
        th = max(2, args.trace_hops) if args.deep else args.trace_hops
        use_arkham = bool(args.arkham or args.arkham_api_key)
        db_target = ":memory:" if args.no_cache else args.cache
        era_idx = _open_era_index(args.era_index, args.no_cache)
        try:
            with ForensicCache(db_target) as cache:
                fetcher = BitcoinFetcher(
                    cache=cache,
                    max_blocks=args.max_blocks,
                    max_txs=args.max_txs,
                    esplora_url=args.esplora_url,
                    electrum_url=args.electrum_url,
                    rpc_url=args.rpc_url,
                    era_index=era_idx,
                )
                try:
                    profile = fetcher.fetch_target(args.target, neighbor_window=nw, check_forks=cf, trace_hops=th)
                finally:
                    fetcher.close()
                if use_arkham:
                    arkham_meta = enrich_profiles_with_arkham([profile], cache=cache, api_key=args.arkham_api_key)
                    if arkham_meta.get("status") == "skipped_no_api_key":
                        print(
                            "Note: --arkham requested but ARKHAM_API_KEY is not set; continuing without Arkham labels.",
                            file=sys.stderr,
                        )
                    elif arkham_meta.get("errors"):
                        for err in arkham_meta["errors"]:
                            print(f"Arkham lookup note: {err}", file=sys.stderr)
        finally:
            if era_idx is not None:
                era_idx.close()
        print(render_inspect_report(profile))
        if args.json:
            import json
            from dataclasses import asdict
            out = Path(args.json)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(asdict(profile), indent=2), encoding="utf-8")
            print(f"\nSaved JSON profile -> {out}")
        if args.pdf:
            out_pdf = export_inspect_pdf(profile, args.pdf)
            print(f"Saved PDF inspection report -> {out_pdf}")
        return 0

    if args.command == "demo":
        nw = args.neighbor_window if args.neighbor_window > 0 else (50 if args.deep else 0)
        cf = bool(args.cross_chain or args.deep)
        th = max(2, args.trace_hops) if args.deep else args.trace_hops
        return _run_analyze(
            targets=DEMO_TARGETS,
            max_blocks=args.max_blocks,
            max_txs=250,
            neighbor_window=nw,
            check_forks=cf,
            trace_hops=th,
            cache_path=args.cache,
            no_cache=args.no_cache,
            threshold=65.0,
            html_out=args.html,
            json_out=args.json,
            pdf_out=args.pdf,
            use_arkham=bool(args.arkham or args.arkham_api_key),
            arkham_api_key=args.arkham_api_key,
            esplora_url=args.esplora_url,
            electrum_url=args.electrum_url,
            rpc_url=args.rpc_url,
            era_index_path=args.era_index,
        )

    if args.command == "analyze":
        nw = args.neighbor_window if args.neighbor_window > 0 else (50 if args.deep else 0)
        cf = bool(args.cross_chain or args.deep)
        th = max(2, args.trace_hops) if args.deep else args.trace_hops
        return _run_analyze(
            targets=args.targets,
            max_blocks=args.max_blocks,
            max_txs=args.max_txs,
            neighbor_window=nw,
            check_forks=cf,
            trace_hops=th,
            cache_path=args.cache,
            no_cache=args.no_cache,
            threshold=args.threshold,
            html_out=args.html,
            json_out=args.json,
            pdf_out=args.pdf,
            use_arkham=bool(args.arkham or args.arkham_api_key),
            arkham_api_key=args.arkham_api_key,
            esplora_url=args.esplora_url,
            electrum_url=args.electrum_url,
            rpc_url=args.rpc_url,
            era_index_path=args.era_index,
        )

    parser.print_help()
    return 1
