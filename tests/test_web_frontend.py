"""Offline integration tests for the MinerDNA minimalist Web UI & HTTP API (`minerdna serve`)."""

from __future__ import annotations

import base64
import io
import json
import threading
import time
import zipfile
from pathlib import Path
from typing import Any

import pymupdf
import pytest
import requests
from PIL import Image

from miner_forensics import cli
from miner_forensics.era_index import EraIndex
from miner_forensics.extractor import build_coinbase_info
from miner_forensics.fetcher import BitcoinFetcher
from miner_forensics.models import BlockRecord, WalletProfile
from miner_forensics.web import PRESETS, create_server


class _FakeHttpResponse:
    def __init__(self, status_code: int = 200, json_data: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._json_data = json_data
        self.text = text
        self.headers: dict[str, str] = {}

    def json(self) -> Any:
        return self._json_data


def _sample_block(height: int, ts: int, nonce: int, extra_nonce: int, payout: str) -> BlockRecord:
    en_b = max(1, extra_nonce).to_bytes((max(1, extra_nonce).bit_length() + 7) // 8, "little")
    ss = "04ffff001d" + bytes([len(en_b)]).hex() + en_b.hex()
    cb = build_coinbase_info(
        {
            "txid": f"mrk_{height}",
            "version": 1,
            "locktime": 0,
            "vin": [{"is_coinbase": True, "scriptsig": ss, "sequence": 0xFFFFFFFF, "witness": []}],
            "vout": [
                {
                    "scriptpubkey_type": "p2pk",
                    "scriptpubkey_address": payout,
                    "value": 5_000_000_000,
                    "scriptpubkey": "41" + "04" * 64 + "ac",
                }
            ],
        },
        height,
    )
    return BlockRecord(
        block_hash=f"bhash_{height}",
        height=height,
        version=1,
        timestamp=ts,
        mediantime=ts - 900,
        prev_block_timestamp=ts - 600,
        nonce=nonce,
        bits=0x1D00FFFF,
        difficulty=1.0,
        tx_count=1,
        size=215,
        weight=860,
        merkle_root=f"mrk_{height}",
        previousblockhash=f"bhash_{height - 1}",
        coinbase=cb,
        payout_addresses=[payout],
    )


def test_web_frontend_routes_analyze_inspect_era_and_exports(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("ARKHAM_API_KEY", raising=False)
    monkeypatch.setattr("miner_forensics.arkham.time.sleep", lambda _: None)

    era_db = tmp_path / "web_era.sqlite"
    base_ts = 1_231_470_000
    with EraIndex(era_db) as idx:
        idx.put_blocks(
            [
                _sample_block(h, base_ts + h * 600, 25, 10 + (h - 2) * 2, f"1Pat_{h}")
                for h in range(2, 14)
            ]
        )

    def fake_fetch_target(
        self: Any,
        target: str,
        neighbor_window: int = 0,
        check_forks: bool = False,
        trace_hops: int = 1,
    ) -> WalletProfile:
        if target == "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S":
            return WalletProfile(
                target_id=target,
                address_type="p2pkh_or_p2pk",
                total_tx_count=1,
                mined_blocks=[_sample_block(9, base_ts + 9 * 600, 40, 52, target)],
                txs=[],
            )
        return WalletProfile(
            target_id=target,
            address_type="p2pkh_or_p2pk",
            total_tx_count=1,
            mined_blocks=[_sample_block(10, base_ts + 10 * 600, 30, 54, target)],
            txs=[],
        )

    orig_session_get = requests.Session.get

    def fake_session_get(self: Any, url: str, *args: Any, **kwargs: Any) -> Any:
        # Allow localhost HTTP test calls through to our live local server, mock only external Arkham calls
        if url.startswith("http://127.0.0.1:") or url.startswith("http://localhost:"):
            return orig_session_get(self, url, *args, **kwargs)
        if url.endswith("/12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"):
            return _FakeHttpResponse(200, {"arkhamEntity": {"name": "Satoshi Nakamoto"}})
        if "/intelligence/address/" in url:
            return _FakeHttpResponse(404, None, "unlabeled")
        return _FakeHttpResponse(404, None, "not found")

    monkeypatch.setattr(BitcoinFetcher, "fetch_target", fake_fetch_target)
    monkeypatch.setattr(requests.Session, "get", fake_session_get)

    server = create_server(host="127.0.0.1", port=0, cache_path=":memory:", era_index_path=era_db)
    port = int(server.server_address[1])
    base_url = f"http://127.0.0.1:{port}"
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        # 1. Landing, SPA subpages, static files & path traversal protection
        r_idx = requests.get(f"{base_url}/", timeout=5)
        assert (
            r_idx.status_code == 200
            and "MinerDNA" in r_idx.text
            and "Start Investigating" in r_idx.text
            and "data:image/png;base64," in r_idx.text
            and "brand-logo-dark" in r_idx.text
            and "theme-toggle-btn" in r_idx.text
            and "minerdna-theme" in r_idx.text
            and "How it works" in r_idx.text
            and "cta-learn-more-services" in r_idx.text
            and "landing-hero-svg" in r_idx.text
            and ">RELATIONSHIP GRAPH<" in r_idx.text
            and "DRAG BUBBLES" not in r_idx.text
            and "hero-win-min" in r_idx.text
            and "hero-win-max" in r_idx.text
            and "hero-win-close" in r_idx.text
            and "hero-window-hud" in r_idx.text
            and "Open Workspace" not in r_idx.text
        )
        r_mark = requests.get(f"{base_url}/static/minerdna-mark.png", timeout=5)
        assert r_mark.status_code == 200 and r_mark.content.startswith(b"\x89PNG")
        r_logo = requests.get(f"{base_url}/static/minerdna-logo.png", timeout=5)
        assert r_logo.status_code == 200 and r_logo.content.startswith(b"\x89PNG")
        r_mark_dk = requests.get(f"{base_url}/static/minerdna-mark-dark.png", timeout=5)
        assert r_mark_dk.status_code == 200 and r_mark_dk.content.startswith(b"\x89PNG")
        r_logo_dk = requests.get(f"{base_url}/static/minerdna-logo-dark.png", timeout=5)
        assert r_logo_dk.status_code == 200 and r_logo_dk.content.startswith(b"\x89PNG")
        for mask_name in ("venom-tendrils.webp", "venom-droplets.webp"):
            r_msk = requests.get(f"{base_url}/static/{mask_name}", timeout=5)
            assert (
                r_msk.status_code == 200
                and r_msk.headers.get("Content-Type", "").startswith("image/webp")
                and r_msk.content[:4] == b"RIFF"
                and r_msk.content[8:12] == b"WEBP"
            )
            msk_im = Image.open(io.BytesIO(r_msk.content))
            assert msk_im.size == (1024, 1024) and msk_im.mode == "RGBA"
        r_fav = requests.get(f"{base_url}/favicon.ico", timeout=5)
        assert r_fav.status_code == 200 and r_fav.content.startswith(b"\x89PNG")
        r_inv = requests.get(f"{base_url}/investigate", timeout=5)
        assert (
            r_inv.status_code == 200
            and "wallet-stack" in r_inv.text
            and "Quick Tests on Scenarios" in r_inv.text
            and "scenarios-toggle-btn" in r_inv.text
            and "up to 200 wallets" in r_inv.text
            and "wallet-scale-warning" in r_inv.text
            and "Disclaimer:" in r_inv.text
            and "not 100% confirmed" in r_inv.text
            and "financial decisions" in r_inv.text
            and "Confidentiality &amp; Non-Disclosure Notice" not in r_inv.text
            and ">Ready<" not in r_inv.text
            and "analyze-progress-modal" in r_inv.text
            and "analyze-progress-fill" in r_inv.text
            and "analyze-progress-pct" in r_inv.text
            and "analyze-progress-eta" in r_inv.text
            and 'role="progressbar"' in r_inv.text
            and "mode-intro-modal" in r_inv.text
            and "brand-logo-dark" in r_inv.text
            and "theme-toggle-btn" in r_inv.text
            and "Thanks, Got it" in r_inv.text
            and "Learn More" in r_inv.text
            and "panel-guide" in r_inv.text
            and "panel-services" in r_inv.text
            and r_inv.text.count('class="help-tooltip"') == 11
        )
        r_svc = requests.get(f"{base_url}/services", timeout=5)
        assert r_svc.status_code == 200 and "panel-services" in r_svc.text
        for guide_path in ("/guide/investigate", "/guide/inspect", "/guide/era-index"):
            r_guide = requests.get(f"{base_url}{guide_path}", timeout=5)
            assert (
                r_guide.status_code == 200
                and "panel-guide" in r_guide.text
                and "mode-intro-modal" in r_guide.text
            )
        r_css = requests.get(f"{base_url}/static/styles.css", timeout=5)
        assert (
            r_css.status_code == 200
            and "--bg: #ffffff" in r_css.text
            and ".progress-modal-backdrop" in r_css.text
            and ".progress-fill" in r_css.text
            and ".progress-modal-eta" in r_css.text
            and ".more-details-card" in r_css.text
            and ".details-category-bar" in r_css.text
            and ".arkham-profile-link" in r_css.text
            and ".graph-layout.inspector-closed" in r_css.text
            and ".graph-layout.inspector-closed .graph-canvas-wrap" in r_css.text
            and ".hero-bubble-node" in r_css.text
            and ".hero-window-portal" in r_css.text
            and ".window-hud-toast" in r_css.text
            and "@keyframes crtShutOff" in r_css.text
            and "@keyframes crtTurnOn" in r_css.text
            and ".inspector-close-btn" in r_css.text
            and ".mode-modal-backdrop" in r_css.text
            and ".guide-grid" in r_css.text
            and ".services-grid" in r_css.text
            and ".guide-dropdown" in r_css.text
            and ".wallet-saved-dropdown" in r_css.text
            and ".pillars-cta-wrap" in r_css.text
            and ".advanced-grid .field-label-row .field-label" in r_css.text
            and "html.dark" in r_css.text
            and "html.venom-transition::view-transition-new(root)" in r_css.text
            and "mask-composite: add, add" in r_css.text
            and "-webkit-mask-composite: source-over, source-over" in r_css.text
        )
        r_js = requests.get(f"{base_url}/static/app.js", timeout=5)
        assert (
            r_js.status_code == 200
            and "/api/analyze" in r_js.text
            and "/api/analyze/start" in r_js.text
            and "/api/analyze/status/" in r_js.text
            and "estimateAnalysisSeconds" in r_js.text
            and "It's taking longer than expected, please be patient." in r_js.text
            and "initLandingHeroGraph" in r_js.text
            and "initHeroAppWindow" in r_js.text
            and "RELATIONSHIP GRAPH" in r_js.text
            and "[FULLSCREEN]" in r_js.text
            and "Minimized Window" in r_js.text
            and "Fullscreen Mode" in r_js.text
            and "Restored Normal Size" in r_js.text
            and "System Rebooted" in r_js.text
            and "playHeroWindowAudio" in r_js.text
            and "startViewTransition" in r_js.text
            and "venom-tendrils.webp" in r_js.text
            and "venom-droplets.webp" in r_js.text
            and "preloadMask" in r_js.text
            and "toggleTheme" in r_js.text
            and "2400" in r_js.text
            and "syncCanvasBounds" in r_js.text
            and "closeInspector" in r_js.text
            and "ResizeObserver" in r_js.text
            and "openModeIntroModal" in r_js.text
            and "belong to the same miner" in r_js.text
            and "renderModeGuide" in r_js.text
            and "renderServicesOverview" in r_js.text
            and "Back to Services" in r_js.text
            and "from=services" in r_js.text
            and "wallet-saved-toggle" in r_js.text
            and "guide-dropdown" in r_js.text
            and "Expand All" in r_js.text
            and "/services" in r_js.text
            and "/guide/investigate" in r_js.text
            and "/guide/inspect" in r_js.text
            and "/guide/era-index" in r_js.text
            and "more-details-drawer" in r_js.text
            and "https://intel.arkm.com/explorer/entity/" in r_js.text
            and "requestAnimationFrame" in r_js.text
            and "buildArkhamEntityUrl" in r_js.text
            and "renderBubbleGraph" in r_js.text
            and "createElementNS" in r_js.text
            and "commitActiveBoxAndAddMore" in r_js.text
        )
        r_trav = requests.get(f"{base_url}/static/../web.py", timeout=5)
        assert r_trav.status_code == 404

        # 1b. Sample Excel (.xlsx) & JSON (.json) template downloads + POST /api/import-wallets roundtrip
        r_sjson = requests.get(f"{base_url}/api/sample-import?format=json", timeout=5)
        assert r_sjson.status_code == 200
        sjson_data = r_sjson.json()
        assert len(sjson_data["wallets"]) == 6

        r_sxlsx = requests.get(f"{base_url}/api/sample-import?format=xlsx", timeout=5)
        assert r_sxlsx.status_code == 200 and r_sxlsx.content[:2] == b"PK"
        with zipfile.ZipFile(io.BytesIO(r_sxlsx.content)) as zf:
            assert "xl/worksheets/sheet1.xml" in zf.namelist()

        root_dir = Path(__file__).resolve().parent.parent
        ex_xlsx = root_dir / "examples" / "sample_wallets.xlsx"
        ex_json = root_dir / "examples" / "sample_wallets.json"
        assert ex_xlsx.is_file() and ex_json.is_file()

        r_imp_xlsx = requests.post(
            f"{base_url}/api/import-wallets",
            json={
                "filename": "sample_wallets.xlsx",
                "content_base64": base64.b64encode(ex_xlsx.read_bytes()).decode("ascii"),
            },
            timeout=5,
        )
        assert r_imp_xlsx.status_code == 200
        imp_xlsx_data = r_imp_xlsx.json()
        assert imp_xlsx_data["format"] == "xlsx" and len(imp_xlsx_data["wallets"]) == 6
        assert imp_xlsx_data["wallets"][0]["address"] == "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"
        assert imp_xlsx_data["wallets"][0]["label"] == "Satoshi Block 9"

        r_imp_json = requests.post(
            f"{base_url}/api/import-wallets",
            json={
                "filename": "sample_wallets.json",
                "content_base64": base64.b64encode(ex_json.read_bytes()).decode("ascii"),
            },
            timeout=5,
        )
        assert r_imp_json.status_code == 200
        imp_json_data = r_imp_json.json()
        assert imp_json_data["format"] == "json" and len(imp_json_data["wallets"]) == 6
        assert imp_json_data["wallets"][0]["label"] == "Satoshi Block 9"

        # Invalid/duplicate JSON rows skipped safely; invalid archive rejected with 400
        r_imp_mix = requests.post(
            f"{base_url}/api/import-wallets",
            json={
                "filename": "mixed.json",
                "text": json.dumps([
                    "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S",
                    "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S",
                    "not_a_btc_addr",
                    "block:10",
                ]),
            },
            timeout=5,
        )
        assert r_imp_mix.status_code == 200
        assert [w["address"] for w in r_imp_mix.json()["wallets"]] == ["12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", "block:10"]
        assert len(r_imp_mix.json()["skipped"]) == 2

        r_imp_bad = requests.post(
            f"{base_url}/api/import-wallets",
            json={"filename": "notes.txt", "text": "plain text"},
            timeout=5,
        )
        assert r_imp_bad.status_code == 400

        # Import supports >20 targets (up to 200 limit)
        r_imp_25 = requests.post(
            f"{base_url}/api/import-wallets",
            json={
                "filename": "batch25.json",
                "text": json.dumps([f"block:{i}" for i in range(1, 26)]),
            },
            timeout=5,
        )
        assert r_imp_25.status_code == 200 and len(r_imp_25.json()["wallets"]) == 25

        # 2. Health & Presets
        r_health = requests.get(f"{base_url}/api/health", timeout=5)
        assert r_health.status_code == 200 and r_health.json()["status"] == "ok"
        r_pre = requests.get(f"{base_url}/api/presets", timeout=5)
        assert r_pre.status_code == 200 and len(r_pre.json()["presets"]) == len(PRESETS)

        # 3. Validation error on bad target -> 400
        r_bad = requests.post(f"{base_url}/api/analyze", json={"targets": ["bad_addr", "block:10"]}, timeout=5)
        assert r_bad.status_code == 400 and "error" in r_bad.json()

        # 4. POST /api/analyze with Arkham key -> verifies provenance & ensures API key never echoed
        secret_tok = "arkham-super-secret-xyz"
        r_an = requests.post(
            f"{base_url}/api/analyze",
            json={
                "targets": ["12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", "15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy"],
                "deep": True,
                "use_arkham": True,
                "arkham_api_key": secret_tok,
            },
            timeout=15,
        )
        assert r_an.status_code == 200
        assert secret_tok not in r_an.text
        data = r_an.json()
        rid = data["report_id"]
        assert data["arkham_status"]["matched"] == 1
        ca = data["report"]["cluster_attributions"][0]
        assert ca["attributions"][0]["entity_name"] == "Satoshi Nakamoto"
        assert ca["attributions"][0]["source_wallet"] == "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"

        # 5. Export JSON, HTML, PDF from stored report
        r_json = requests.get(f"{base_url}/api/export/{rid}?format=json", timeout=10)
        assert r_json.status_code == 200 and r_json.json()["clusters"]
        r_html = requests.get(f"{base_url}/api/export/{rid}?format=html", timeout=10)
        assert (
            r_html.status_code == 200
            and "MinerDNA" in r_html.text
            and "fetched from Arkham" in r_html.text
            and "--bg: #ffffff" in r_html.text
            and "--ink: #0a0a0a" in r_html.text
            and "#0b1120" not in r_html.text
            and "<script>" not in r_html.text
            and "Disclaimer:" in r_html.text
        )
        r_pdf = requests.get(f"{base_url}/api/export/{rid}?format=pdf", timeout=30)
        assert r_pdf.status_code == 200 and r_pdf.content.startswith(b"%PDF")
        doc = pymupdf.open(stream=r_pdf.content, filetype="pdf")
        pdf_txt = "\n".join(pg.get_text("text") for pg in doc)
        doc.close()
        assert "Satoshi Nakamoto" in pdf_txt and "fetched from Arkham" in pdf_txt

        # 6. POST /api/inspect + PDF/JSON export
        r_insp = requests.post(
            f"{base_url}/api/inspect",
            json={"target": "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", "use_arkham": True, "arkham_api_key": secret_tok},
            timeout=15,
        )
        assert r_insp.status_code == 200 and secret_tok not in r_insp.text
        iid = r_insp.json()["inspect_id"]
        r_ipdf = requests.get(f"{base_url}/api/export/{iid}?format=pdf", timeout=30)
        assert r_ipdf.status_code == 200 and r_ipdf.content.startswith(b"%PDF")

        # 7. Era Index status (existing + nonexistent non-creating) and find-slope
        r_st = requests.get(f"{base_url}/api/era-index/status", timeout=5)
        assert r_st.status_code == 200 and r_st.json()["total_blocks"] == 12

        missing_db = tmp_path / "does_not_exist_yet.sqlite"
        r_missing = requests.get(f"{base_url}/api/era-index/status", params={"path": str(missing_db)}, timeout=5)
        assert r_missing.status_code == 200 and r_missing.json()["exists"] is False
        assert not missing_db.exists()

        r_slope = requests.post(f"{base_url}/api/era-index/find-slope", json={"height": 9, "window": 20}, timeout=5)
        assert r_slope.status_code == 200
        assert r_slope.json()["matched_track"]["heights"] == list(range(2, 14))
    finally:
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)


def test_cli_serve_subcommand_invokes_web_server(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    called: dict[str, Any] = {}

    def fake_serve_web(
        host: str = "127.0.0.1",
        port: int = 8000,
        cache_path: str | Path = "",
        era_index_path: str | Path | None = None,
        open_browser: bool = True,
        gitbook_url: str | None = None,
    ) -> int:
        called.update(
            {
                "host": host,
                "port": port,
                "cache_path": str(cache_path),
                "era_index_path": era_index_path,
                "open_browser": open_browser,
                "gitbook_url": gitbook_url,
            }
        )
        return 0

    monkeypatch.setattr("miner_forensics.cli.serve_web", fake_serve_web)
    rc = cli.main([
        "serve",
        "--host",
        "127.0.0.1",
        "--port",
        "8123",
        "--cache",
        str(tmp_path / "web_cache.sqlite"),
        "--era-index",
        str(tmp_path / "era.sqlite"),
        "--no-browser",
    ])
    assert rc == 0
    assert called["host"] == "127.0.0.1"
    assert called["port"] == 8123
    assert called["open_browser"] is False
    assert called["era_index_path"].endswith("era.sqlite")


def test_web_frontend_async_analyze_progress_and_cancel(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("ARKHAM_API_KEY", raising=False)
    monkeypatch.setattr("miner_forensics.arkham.time.sleep", lambda _: None)

    base_ts = 1_231_470_000
    cache_db = tmp_path / "async_cache.sqlite"
    era_db = tmp_path / "async_era.sqlite"
    with EraIndex(era_db) as idx:
        idx.put_blocks(
            [
                _sample_block(h, base_ts + h * 600, 25, 10 + (h - 2) * 2, f"1Pat_{h}")
                for h in range(2, 14)
            ]
        )

    fetched_targets: list[str] = []
    gate_first = threading.Event()
    entered_first = threading.Event()
    allow_first_finish = threading.Event()

    def fake_fetch_target(
        self: Any,
        target: str,
        neighbor_window: int = 0,
        check_forks: bool = False,
        trace_hops: int = 1,
    ) -> WalletProfile:
        fetched_targets.append(target)
        if gate_first.is_set() and target == "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S":
            entered_first.set()
            assert allow_first_finish.wait(timeout=5.0)
        if target == "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S":
            return WalletProfile(
                target_id=target,
                address_type="p2pkh_or_p2pk",
                total_tx_count=1,
                mined_blocks=[_sample_block(9, base_ts + 9 * 600, 40, 52, target)],
                txs=[],
            )
        return WalletProfile(
            target_id=target,
            address_type="p2pkh_or_p2pk",
            total_tx_count=1,
            mined_blocks=[_sample_block(10, base_ts + 10 * 600, 30, 54, target)],
            txs=[],
        )

    orig_session_get = requests.Session.get

    def fake_session_get(self: Any, url: str, *args: Any, **kwargs: Any) -> Any:
        if url.startswith("http://127.0.0.1:") or url.startswith("http://localhost:"):
            return orig_session_get(self, url, *args, **kwargs)
        if url.endswith("/12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"):
            return _FakeHttpResponse(200, {"arkhamEntity": {"name": "Satoshi Nakamoto"}})
        if "/intelligence/address/" in url:
            return _FakeHttpResponse(404, None, "unlabeled")
        return _FakeHttpResponse(404, None, "not found")

    monkeypatch.setattr(BitcoinFetcher, "fetch_target", fake_fetch_target)
    monkeypatch.setattr(requests.Session, "get", fake_session_get)

    server = create_server(host="127.0.0.1", port=0, cache_path=cache_db, era_index_path=era_db)
    port = int(server.server_address[1])
    base_url = f"http://127.0.0.1:{port}"
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        # 1. Invalid inputs / unknown job IDs
        r_bad = requests.post(
            f"{base_url}/api/analyze/start",
            json={"targets": ["bad_addr", "block:10"]},
            timeout=5,
        )
        assert r_bad.status_code == 400 and "error" in r_bad.json()

        r_miss = requests.get(f"{base_url}/api/analyze/status/unknown-job-id", timeout=5)
        assert r_miss.status_code == 404

        r_cmiss = requests.post(f"{base_url}/api/analyze/cancel/unknown-job-id", timeout=5)
        assert r_cmiss.status_code == 404

        # 2. Full async start -> poll -> complete lifecycle (with Arkham provenance & secret protection)
        secret_tok = "arkham-async-secret-xyz"
        r_start = requests.post(
            f"{base_url}/api/analyze/start",
            json={
                "targets": ["12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", "15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy"],
                "deep": True,
                "use_arkham": True,
                "arkham_api_key": secret_tok,
            },
            timeout=5,
        )
        assert r_start.status_code == 202
        assert secret_tok not in r_start.text
        job_id = r_start.json()["job_id"]

        snap: dict[str, Any] = r_start.json()
        prev_pct = int(snap.get("progress", 0))
        deadline = time.monotonic() + 5.0
        while snap.get("status") == "running" and time.monotonic() < deadline:
            time.sleep(0.05)
            r_poll = requests.get(f"{base_url}/api/analyze/status/{job_id}", timeout=5)
            assert r_poll.status_code == 200
            assert secret_tok not in r_poll.text
            snap = r_poll.json()
            cur_pct = int(snap["progress"])
            assert prev_pct <= cur_pct <= 100
            prev_pct = cur_pct

        assert snap["status"] == "completed"
        assert snap["progress"] == 100
        assert snap["wallets_done"] == 2 and snap["wallets_total"] == 2
        assert snap["pairs_done"] == 1 and snap["pairs_total"] == 1
        result = snap["result"]
        assert result is not None
        assert result["arkham_status"]["matched"] == 1
        ca = result["report"]["cluster_attributions"][0]
        assert ca["attributions"][0]["entity_name"] == "Satoshi Nakamoto"
        assert ca["attributions"][0]["source_wallet"] == "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"

        rid = result["report_id"]
        r_exp = requests.get(f"{base_url}/api/export/{rid}?format=json", timeout=5)
        assert r_exp.status_code == 200 and r_exp.json()["clusters"]

        # 3. Cancellation stops before fetching second target
        fetched_targets.clear()
        gate_first.set()
        r_cstart = requests.post(
            f"{base_url}/api/analyze/start",
            json={
                "targets": ["12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", "block:10"],
            },
            timeout=5,
        )
        assert r_cstart.status_code == 202
        c_job_id = r_cstart.json()["job_id"]
        assert entered_first.wait(timeout=5.0)

        r_mid = requests.get(f"{base_url}/api/analyze/status/{c_job_id}", timeout=5)
        assert (
            r_mid.status_code == 200
            and r_mid.json()["stage"] == "fetching"
            and r_mid.json()["progress"] < 40
        )

        r_cancel = requests.post(f"{base_url}/api/analyze/cancel/{c_job_id}", timeout=5)
        assert r_cancel.status_code == 200
        assert r_cancel.json()["status"] == "cancelled"

        allow_first_finish.set()
        time.sleep(0.1)
        r_after = requests.get(f"{base_url}/api/analyze/status/{c_job_id}", timeout=5)
        assert r_after.status_code == 200 and r_after.json()["status"] == "cancelled"
        assert fetched_targets == ["12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"]
    finally:
        allow_first_finish.set()
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)


def test_gitbook_docs_proxy_and_local_fallback(tmp_path: Path) -> None:
    """Verify /docs reverse-proxies live GitBook (preserving Powered by GitBook) and falls back cleanly."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    received_post_paths: list[str] = []

    # 1. Start a local mock GitBook upstream server
    class _MockGitBookHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_HEAD(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            if self.path == "/sites/site_ENbDl":
                html = (
                    "<!doctype html><html><head>"
                    '<script src="/~gitbook/static/app.js"></script>'
                    "</head><body>"
                    "<h1>Welcome to MinerDNA</h1>"
                    '<a href="/services/investigate-mode">Investigate</a>'
                    '<a href="/docs/research/citations">Citations</a>'
                    '<a href="/static/styles.css">App CSS</a>'
                    "<footer>Powered by GitBook</footer>"
                    "</body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.send_header("X-Frame-Options", "DENY")
                self.end_headers()
                self.wfile.write(html)
                return

            if self.path == "/sites/site_ENbDl/services/investigate-mode":
                body = b"<html><body><h1>Investigate Mode</h1><span>Powered by GitBook</span></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/sites/site_ENbDl/old-link":
                self.send_response(302)
                self.send_header("Location", "/services/investigate-mode")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if self.path == "/sites/site_ENbDl/~gitbook/static/app.js":
                js = b"console.log('gitbook-live-bundle');"
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(js)))
                self.end_headers()
                self.wfile.write(js)
                return

            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "9")
            self.end_headers()
            self.wfile.write(b"Not Found")

        def do_POST(self) -> None:
            received_post_paths.append(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            payload = self.rfile.read(length) if length else b""
            out = json.dumps({"echo": payload.decode("utf-8"), "path": self.path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    mock_gb = ThreadingHTTPServer(("127.0.0.1", 0), _MockGitBookHandler)
    gb_port = int(mock_gb.server_address[1])
    gb_thread = threading.Thread(target=mock_gb.serve_forever, daemon=True)
    gb_thread.start()
    upstream_url = f"http://127.0.0.1:{gb_port}/sites/site_ENbDl"

    server = create_server(host="127.0.0.1", port=0, cache_path=":memory:", gitbook_url=upstream_url)
    port = int(server.server_address[1])
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        # Landing page exposes /docs navigation link
        r_home = requests.get(f"{base_url}/", timeout=5)
        assert r_home.status_code == 200
        assert 'href="/docs"' in r_home.text

        # Health endpoint advertises /docs and configured GitBook upstream
        r_health = requests.get(f"{base_url}/api/health", timeout=5)
        assert r_health.status_code == 200
        assert r_health.json()["docs_path"] == "/docs"
        assert r_health.json()["gitbook_upstream"] == upstream_url

        # Live proxy at /docs keeps Powered by GitBook and rewrites links without double-prefixing
        r_docs = requests.get(f"{base_url}/docs", timeout=5)
        assert r_docs.status_code == 200
        assert r_docs.headers.get("X-MinerDNA-Docs-Source") == "gitbook-live"
        assert "X-Frame-Options" not in r_docs.headers
        assert "Powered by GitBook" in r_docs.text
        assert 'href="/docs/services/investigate-mode"' in r_docs.text
        assert 'href="/docs/research/citations"' in r_docs.text
        assert 'href="/docs/docs/' not in r_docs.text
        assert 'src="/docs/~gitbook/static/app.js"' in r_docs.text
        assert 'href="/static/styles.css"' in r_docs.text
        assert 'id="minerdna-docs-bridge-js"' in r_docs.text
        assert "minerdna-docs-back-btn" in r_docs.text

        # HEAD /docs succeeds cleanly
        r_head = requests.head(f"{base_url}/docs", timeout=5)
        assert r_head.status_code == 200

        # Nested route & redirect stay under /docs
        r_sub = requests.get(f"{base_url}/docs/services/investigate-mode", timeout=5)
        assert r_sub.status_code == 200 and "Investigate Mode" in r_sub.text

        r_redir = requests.get(f"{base_url}/docs/old-link", allow_redirects=False, timeout=5)
        assert r_redir.status_code == 302
        assert r_redir.headers.get("Location") == "/docs/services/investigate-mode"

        # GitBook internal assets work both under /docs/~gitbook/... and root /~gitbook/...
        r_js_docs = requests.get(f"{base_url}/docs/~gitbook/static/app.js", timeout=5)
        assert r_js_docs.status_code == 200 and "gitbook-live-bundle" in r_js_docs.text

        r_js_root = requests.get(f"{base_url}/~gitbook/static/app.js", timeout=5)
        assert r_js_root.status_code == 200 and "gitbook-live-bundle" in r_js_root.text

        # POST requests under /docs/* proxy cleanly (GitBook Search / AI Assistant)
        r_post = requests.post(f"{base_url}/docs/api/search", data='{"q":"patoshi"}', timeout=5)
        assert r_post.status_code == 200
        assert received_post_paths[-1] == "/sites/site_ENbDl/api/search"
        assert r_post.json()["path"] == "/docs/api/search"
        assert "patoshi" in r_post.json()["echo"]

        # When upstream returns 404 on a valid local GitBook page, synced fallback renders it
        r_fb = requests.get(f"{base_url}/docs/research/citations", timeout=5)
        assert r_fb.status_code == 200
        assert r_fb.headers.get("X-MinerDNA-Docs-Source") == "gitbook-local-fallback"
        assert "Powered by GitBook" in r_fb.text
        assert "Academic Literature" in r_fb.text
    finally:
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)
        mock_gb.shutdown()
        mock_gb.server_close()
        gb_thread.join(timeout=2.0)

    # 2. Verify explicit offline local GitBook-synced mode serves all pages & logo assets
    offline_srv = create_server(host="127.0.0.1", port=0, cache_path=":memory:", gitbook_url="offline")
    off_port = int(offline_srv.server_address[1])
    off_thread = threading.Thread(target=offline_srv.serve_forever, daemon=True)
    off_thread.start()
    off_url = f"http://127.0.0.1:{off_port}"
    try:
        r_root = requests.get(f"{off_url}/docs", timeout=5)
        assert r_root.status_code == 200
        assert "Welcome to MinerDNA" in r_root.text
        assert "Powered by GitBook" in r_root.text
        assert "/docs/.gitbook/assets/minerdna-header-logo.png" in r_root.text
        assert "/docs/services/investigate-mode" in r_root.text

        r_logo = requests.get(f"{off_url}/docs/.gitbook/assets/minerdna-header-logo.png", timeout=5)
        assert r_logo.status_code == 200
        assert r_logo.headers.get("Content-Type") == "image/png"
        assert r_logo.content[:8] == b"\x89PNG\r\n\x1a\n"

        r_missing = requests.get(f"{off_url}/docs/does-not-exist-xyz", timeout=5)
        assert r_missing.status_code == 404

        # Verify Technical Guide deep-links to each service's /docs subpage and alias resolution
        r_appjs = requests.get(f"{off_url}/static/app.js", timeout=5)
        assert r_appjs.status_code == 200
        for expected_route in (
            "/docs/services/investigate-mode",
            "/docs/services/inspect-mode",
            "/docs/services/era-index-mode",
        ):
            assert expected_route in r_appjs.text
            r_svc = requests.get(f"{off_url}{expected_route}", timeout=5)
            assert r_svc.status_code == 200
            assert "Powered by GitBook" in r_svc.text
        assert "guide-docs-btn" in r_appjs.text
        assert "guide-footer-docs-btn" in r_appjs.text
        assert "shortTarget(" not in r_appjs.text
        assert "wallet-saved-dropdown" in r_appjs.text
        assert "wallet-saved-toggle" in r_appjs.text
        assert "wallet-saved-list" in r_appjs.text
        assert "showCrtNotice" in r_appjs.text
        assert "dismissCrtNotice" in r_appjs.text
        assert "notice-dismiss-btn" in r_appjs.text
        assert "is-crt-turn-on" in r_appjs.text
        assert "is-crt-shutoff" in r_appjs.text

        r_alias = requests.get(f"{off_url}/docs/services/services/investigate-mode", timeout=5)
        assert r_alias.status_code == 200 and "Investigate Mode" in r_alias.text
    finally:
        offline_srv.shutdown()
        offline_srv.server_close()
        off_thread.join(timeout=2.0)
