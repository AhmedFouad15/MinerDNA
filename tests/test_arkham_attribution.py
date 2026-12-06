"""Offline unit and integration tests for Arkham OSINT entity naming & source-wallet provenance."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pymupdf
import pytest
import requests

from miner_forensics import cli
from miner_forensics.arkham import (
    ARKHAM_API_BASE,
    ArkhamClient,
    enrich_profiles_with_arkham,
    format_cluster_attribution,
    format_entity_attribution,
    parse_arkham_address_payload,
)
from miner_forensics.cache import ForensicCache
from miner_forensics.extractor import build_coinbase_info
from miner_forensics.fetcher import BitcoinFetcher
from miner_forensics.models import BlockRecord, WalletProfile
from miner_forensics.report import (
    export_html,
    export_inspect_pdf,
    export_json,
    export_pdf,
    render_inspect_markdown,
    render_inspect_report,
    render_markdown_report,
    render_terminal_report,
)
from miner_forensics.scorer import analyze_wallets


class _FakeResponse:
    def __init__(self, status_code: int = 200, json_data: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._json_data = json_data
        self.text = text

    def json(self) -> Any:
        if isinstance(self._json_data, Exception):
            raise self._json_data
        return self._json_data


def _make_miner_wallet(
    target_id: str,
    height: int = 9,
    nonce: int = 5,
    extra_nonce: int = 10,
    payout: str = "",
    is_block_target: bool = False,
) -> WalletProfile:
    p_addr = payout or target_id
    en_b = extra_nonce.to_bytes((extra_nonce.bit_length() + 7) // 8 or 1, "little")
    ss = "04ffff001d" + bytes([len(en_b)]).hex() + en_b.hex()
    raw_cb = {
        "txid": f"mrk_{height}",
        "version": 1,
        "locktime": 0,
        "vin": [{"is_coinbase": True, "scriptsig": ss, "sequence": 0xFFFFFFFF, "witness": []}],
        "vout": [
            {
                "scriptpubkey_type": "p2pk",
                "scriptpubkey_address": p_addr,
                "value": 5_000_000_000,
                "scriptpubkey": "41" + "04" * 64 + "ac",
            }
        ],
    }
    cb = build_coinbase_info(raw_cb, height)
    blk = BlockRecord(
        block_hash=f"bhash_{height}",
        height=height,
        version=1,
        timestamp=1_231_470_000 + height * 600,
        mediantime=1_231_470_000 + height * 600 - 900,
        prev_block_timestamp=1_231_470_000 + (height - 1) * 600,
        nonce=nonce,
        bits=0x1D00FFFF,
        difficulty=1.0,
        tx_count=1,
        size=215,
        weight=860,
        merkle_root=f"mrk_{height}",
        previousblockhash=f"bhash_{height - 1}",
        coinbase=cb,
        payout_addresses=[p_addr],
    )
    return WalletProfile(
        target_id=target_id,
        address_type="block_target" if is_block_target else "p2pkh_or_p2pk",
        total_tx_count=1,
        mined_blocks=[blk],
        txs=[],
        is_block_target=is_block_target,
    )


def test_parse_arkham_payload_variants() -> None:
    addr = "12tLs9c9RsALt4ockxa1hB4iTCTSmxj2me"

    # 1. Flat arkhamEntity + distinct arkhamLabel + tags
    flat = {
        "address": addr,
        "arkhamEntity": {"id": "binance", "name": "Binance", "type": "cex"},
        "arkhamLabel": {"name": "Hot Wallet"},
        "populatedTags": [{"label": "Proof of Reserves"}, {"label": "Exchange"}],
    }
    attr = parse_arkham_address_payload(flat, addr)
    assert attr is not None
    assert attr.entity_name == "Binance"
    assert attr.entity_id == "binance"
    assert attr.entity_type == "cex"
    assert attr.address_label == "Hot Wallet"
    assert attr.source == "Arkham"
    assert attr.source_wallet == addr
    assert attr.tags == ["Proof of Reserves", "Exchange"]
    assert (
        format_entity_attribution(attr)
        == f"Binance — Hot Wallet (fetched from Arkham — wallet: {addr})"
    )

    # 2. Same entity/label case-insensitively omits redundant address_label
    dup_lbl = {
        "arkhamEntity": {"id": "owen-gunden", "name": "Owen Gunden", "type": "individual"},
        "arkhamLabel": {"name": "owen gunden"},
    }
    attr_dup = parse_arkham_address_payload(dup_lbl, addr)
    assert attr_dup is not None
    assert attr_dup.address_label is None
    assert format_entity_attribution(attr_dup) == f"Owen Gunden (fetched from Arkham — wallet: {addr})"

    # 3. Chain-wrapped payload (/intelligence/address/.../all style)
    wrapped = {
        "bitcoin": {
            "arkhamEntity": {"id": "satoshi-nakamoto", "name": "Satoshi Nakamoto", "type": "individual"},
            "arkhamLabel": None,
        }
    }
    attr_wrapped = parse_arkham_address_payload(wrapped, "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S")
    assert attr_wrapped is not None
    assert attr_wrapped.entity_name == "Satoshi Nakamoto"
    assert attr_wrapped.source_wallet == "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"

    # 4. Label-only payload when arkhamEntity is null
    lbl_only = {"arkhamEntity": None, "arkhamLabel": {"name": "MtGox Trustee Cold"}}
    attr_lbl = parse_arkham_address_payload(lbl_only, addr)
    assert attr_lbl is not None
    assert attr_lbl.entity_name == "MtGox Trustee Cold"
    assert attr_lbl.address_label is None

    # 5. Unlabeled or sentinel -> None
    assert parse_arkham_address_payload({"arkhamEntity": None, "arkhamLabel": None}, addr) is None
    assert parse_arkham_address_payload({"_arkham_unlabeled": True}, addr) is None


def test_arkham_client_caching_retries_and_auth_failfast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("miner_forensics.arkham.time.sleep", lambda _: None)
    monkeypatch.delenv("ARKHAM_API_KEY", raising=False)

    calls: list[tuple[str, str]] = []

    def fake_get(self: Any, url: str, timeout: int = 12) -> _FakeResponse:
        calls.append((url, self.headers.get("API-Key", "")))
        if url.endswith("/1WhaleRetry"):
            if sum(1 for u, _ in calls if u == url) == 1:
                return _FakeResponse(429, None, "rate limited")
            return _FakeResponse(200, {"arkhamEntity": {"id": "owen", "name": "Owen Gunden", "type": "individual"}})
        if url.endswith("/1Unlabeled404"):
            return _FakeResponse(404, None, "not found")
        if url.endswith("/1BadAuth"):
            return _FakeResponse(401, None, "unauthorized")
        return _FakeResponse(200, {"arkhamEntity": None, "arkhamLabel": None})

    monkeypatch.setattr(requests.Session, "get", fake_get)

    with ForensicCache(":memory:") as cache:
        # No API key -> 0 HTTP requests
        with ArkhamClient(api_key="", cache=cache) as no_key:
            attr, err = no_key.lookup_address("1WhaleRetry")
            assert attr is None and err == "skipped_no_api_key"
            assert calls == []

        with ArkhamClient(api_key="test-key-123", cache=cache) as client:
            # 429 retry recovers -> cached
            attr, err = client.lookup_address("1WhaleRetry")
            assert err is None and attr is not None
            assert attr.entity_name == "Owen Gunden"
            assert attr.source_wallet == "1WhaleRetry"
            assert len(calls) == 2
            assert all(k == "test-key-123" for _, k in calls)

            # Cache hit -> no new HTTP call
            attr2, err2 = client.lookup_address("1WhaleRetry")
            assert err2 is None and attr2 is not None and attr2.entity_name == "Owen Gunden"
            assert len(calls) == 2

            # 404 negative sentinel cached -> 1 call total across 2 lookups
            u1, eu1 = client.lookup_address("1Unlabeled404")
            u2, eu2 = client.lookup_address("1Unlabeled404")
            assert u1 is None and eu1 is None and u2 is None and eu2 is None
            assert sum(1 for u, _ in calls if u.endswith("/1Unlabeled404")) == 1

            # 401/403 fails fast without retries or caching
            a_bad, err_bad = client.lookup_address("1BadAuth")
            assert a_bad is None and err_bad is not None and "401" in err_bad
            assert sum(1 for u, _ in calls if u.endswith("/1BadAuth")) == 1


def test_enrich_profiles_wallet_and_block_target(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("miner_forensics.arkham.time.sleep", lambda _: None)
    queried_urls: list[str] = []

    def fake_get(self: Any, url: str, timeout: int = 12) -> _FakeResponse:
        queried_urls.append(url)
        if url == f"{ARKHAM_API_BASE}/intelligence/address/12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S":
            return _FakeResponse(
                200,
                {"arkhamEntity": {"id": "satoshi", "name": "Satoshi Nakamoto", "type": "individual"}},
            )
        if url == f"{ARKHAM_API_BASE}/intelligence/address/1Block10Payout":
            return _FakeResponse(
                200,
                {"arkhamEntity": {"id": "satoshi", "name": "Satoshi Nakamoto", "type": "individual"}},
            )
        return _FakeResponse(404, None, "not found")

    monkeypatch.setattr(requests.Session, "get", fake_get)

    w_addr = _make_miner_wallet("12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", height=9, nonce=5, extra_nonce=10)
    b_target = _make_miner_wallet(
        "block:10",
        height=10,
        nonce=22,
        extra_nonce=11,
        payout="1Block10Payout",
        is_block_target=True,
    )

    with ForensicCache(":memory:") as cache:
        meta = enrich_profiles_with_arkham([w_addr, b_target], cache=cache, api_key="key-xyz")

    assert meta["status"] == "queried"
    assert meta["queried"] == 2
    assert meta["matched"] == 2
    assert w_addr.entity_attribution is not None
    assert w_addr.entity_attribution.source_wallet == "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"
    assert b_target.entity_attribution is not None
    assert b_target.entity_attribution.entity_name == "Satoshi Nakamoto"
    assert b_target.entity_attribution.source_wallet == "1Block10Payout"
    assert any("1Block10Payout" in u for u in queried_urls)


def test_cluster_provenance_single_wallet_multi_wallet_and_conflict(monkeypatch: pytest.MonkeyPatch) -> None:
    # Build two tightly linked Patoshi wallets with identical scores with/without Arkham labels
    w1_plain = _make_miner_wallet("12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", height=9, nonce=5, extra_nonce=10)
    w2_plain = _make_miner_wallet("15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy", height=10, nonce=22, extra_nonce=11)
    baseline = analyze_wallets([w1_plain, w2_plain])

    # Case 1: Only w1 labeled in Arkham, w2 unlabeled -> cluster names Owen Gunden citing ONLY w1
    def fake_get_single(self: Any, url: str, timeout: int = 12) -> _FakeResponse:
        if url.endswith("/12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"):
            return _FakeResponse(
                200,
                {"arkhamEntity": {"id": "owen-gunden", "name": "Owen Gunden", "type": "individual"}},
            )
        return _FakeResponse(404, None, "unlabeled")

    monkeypatch.setattr(requests.Session, "get", fake_get_single)
    w1 = _make_miner_wallet("12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", height=9, nonce=5, extra_nonce=10)
    w2 = _make_miner_wallet("15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy", height=10, nonce=22, extra_nonce=11)
    with ForensicCache(":memory:") as cache:
        enrich_profiles_with_arkham([w1, w2], cache=cache, api_key="k1")

    rep_single = analyze_wallets([w1, w2])
    assert rep_single.clusters == baseline.clusters
    assert rep_single.pairs[0].overall_score == baseline.pairs[0].overall_score
    assert rep_single.pairs[0].miner_score == baseline.pairs[0].miner_score
    assert rep_single.pairs[0].onchain_score == baseline.pairs[0].onchain_score
    assert rep_single.satoshi_assessments[0].satoshi_score == baseline.satoshi_assessments[0].satoshi_score

    assert len(rep_single.cluster_attributions) == 1
    ca1 = rep_single.cluster_attributions[0]
    assert ca1.conflict is False
    txt1 = format_cluster_attribution(ca1) or ""
    assert "Owen Gunden" in txt1
    assert "fetched from Arkham" in txt1
    assert "wallet: 12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S" in txt1
    assert "15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy" not in txt1

    # Case 2: Both wallets match Satoshi Nakamoto -> both wallets listed
    def fake_get_both(self: Any, url: str, timeout: int = 12) -> _FakeResponse:
        return _FakeResponse(
            200,
            {"arkhamEntity": {"id": "satoshi-nakamoto", "name": "Satoshi Nakamoto", "type": "individual"}},
        )

    monkeypatch.setattr(requests.Session, "get", fake_get_both)
    w1b = _make_miner_wallet("12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", height=9, nonce=5, extra_nonce=10)
    w2b = _make_miner_wallet("15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy", height=10, nonce=22, extra_nonce=11)
    with ForensicCache(":memory:") as cache:
        enrich_profiles_with_arkham([w1b, w2b], cache=cache, api_key="k2")
    rep_both = analyze_wallets([w1b, w2b])
    txt_both = format_cluster_attribution(rep_both.cluster_attributions[0]) or ""
    assert "Satoshi Nakamoto" in txt_both
    assert "fetched from Arkham" in txt_both
    assert "wallets: 12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S, 15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy" in txt_both

    # Case 3: Conflicting Arkham entity names within one cluster -> conflict=True + warning
    def fake_get_conflict(self: Any, url: str, timeout: int = 12) -> _FakeResponse:
        if url.endswith("/12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"):
            return _FakeResponse(200, {"arkhamEntity": {"name": "Entity Alpha"}})
        return _FakeResponse(200, {"arkhamEntity": {"name": "Entity Beta"}})

    monkeypatch.setattr(requests.Session, "get", fake_get_conflict)
    w1c = _make_miner_wallet("12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", height=9, nonce=5, extra_nonce=10)
    w2c = _make_miner_wallet("15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy", height=10, nonce=22, extra_nonce=11)
    with ForensicCache(":memory:") as cache:
        enrich_profiles_with_arkham([w1c, w2c], cache=cache, api_key="k3")
    rep_conf = analyze_wallets([w1c, w2c])
    ca_conf = rep_conf.cluster_attributions[0]
    assert ca_conf.conflict is True
    txt_conf = format_cluster_attribution(ca_conf) or ""
    assert "Entity Alpha (fetched from Arkham — wallet: 12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S)" in txt_conf
    assert "Entity Beta (fetched from Arkham — wallet: 15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy)" in txt_conf
    assert "[CONFLICTING ENTITIES]" in txt_conf


def test_arkham_rendering_all_formats_xss_and_pdf_cleanliness(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fake_get(self: Any, url: str, timeout: int = 12) -> _FakeResponse:
        if url.endswith("/1AlphaWallet"):
            return _FakeResponse(
                200,
                {
                    "arkhamEntity": {"id": "xss", "name": "Evil<script>alert(1)</script>Miner"},
                    "arkhamLabel": {"name": "Cold Storage"},
                },
            )
        return _FakeResponse(404, None, "unlabeled")

    monkeypatch.setattr(requests.Session, "get", fake_get)

    wa = _make_miner_wallet("1AlphaWallet", height=9, nonce=5, extra_nonce=10)
    wb = _make_miner_wallet("1BetaWallet", height=10, nonce=22, extra_nonce=11)
    with ForensicCache(":memory:") as cache:
        enrich_profiles_with_arkham([wa, wb], cache=cache, api_key="test-key")

    report = analyze_wallets([wa, wb])

    # Terminal + Inspect terminal reports
    term = render_terminal_report(report)
    assert "Evil<script>alert(1)</script>Miner" in term
    assert "fetched from Arkham" in term
    assert "wallet: 1AlphaWallet" in term

    insp = render_inspect_report(wa)
    assert "Entity (OSINT)" in insp
    assert "fetched from Arkham — wallet: 1AlphaWallet" in insp

    # JSON serialization
    j_path = export_json(report, tmp_path / "arkham_report.json")
    j_data = json.loads(j_path.read_text(encoding="utf-8"))
    assert j_data["wallets"][0]["entity_attribution"]["entity_name"] == "Evil<script>alert(1)</script>Miner"
    assert j_data["wallets"][0]["entity_attribution"]["source"] == "Arkham"
    assert j_data["wallets"][0]["entity_attribution"]["source_wallet"] == "1AlphaWallet"
    assert j_data["cluster_attributions"][0]["attributions"][0]["source_wallet"] == "1AlphaWallet"

    # HTML XSS escaping + provenance
    h_path = export_html(report, tmp_path / "arkham_report.html")
    html_txt = h_path.read_text(encoding="utf-8")
    assert "<script>" not in html_txt
    assert "&lt;script&gt;" in html_txt
    assert "fetched from Arkham" in html_txt
    assert "1AlphaWallet" in html_txt

    # Markdown + compiled PDFs (zero LaTeX/backtick/file leak checks)
    md = render_markdown_report(report)
    assert "fetched from Arkham" in md and "wallet: 1AlphaWallet" in md
    assert "Real-World Entity (OSINT):" in render_inspect_markdown(wa)

    pdf_path = export_pdf(report, tmp_path / "arkham_report.pdf")
    insp_pdf = export_inspect_pdf(wa, tmp_path / "arkham_inspect.pdf")
    for p in (pdf_path, insp_pdf):
        assert p.exists() and p.stat().st_size > 10_000
        doc = pymupdf.open(str(p))
        text = "\n".join(page.get_text("text") for page in doc)
        doc.close()
        assert "fetched from Arkham" in text
        assert "1AlphaWallet" in text
        assert "Evil<script>alert(1)</script>Miner" in text
        for forbidden in ("$", "\\binom", "\\frac", "file:///", "`"):
            assert forbidden not in text


def test_cli_arkham_flags_analyze_inspect_and_missing_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("ARKHAM_API_KEY", raising=False)

    def fake_fetch_target(
        self: Any,
        target: str,
        neighbor_window: int = 0,
        check_forks: bool = False,
        trace_hops: int = 1,
    ) -> WalletProfile:
        if target == "block:10":
            return _make_miner_wallet("block:10", height=10, nonce=22, extra_nonce=11, payout="1Block10Payout", is_block_target=True)
        return _make_miner_wallet(target, height=9, nonce=5, extra_nonce=10)

    arkham_calls: list[tuple[str, str]] = []

    def fake_arkham_get(self: Any, url: str, timeout: int = 12) -> _FakeResponse:
        arkham_calls.append((url, self.headers.get("API-Key", "")))
        if url.endswith("/12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"):
            return _FakeResponse(200, {"arkhamEntity": {"name": "Satoshi Nakamoto"}})
        if url.endswith("/1Block10Payout"):
            return _FakeResponse(200, {"arkhamEntity": {"name": "Satoshi Nakamoto"}})
        return _FakeResponse(404, None, "unlabeled")

    monkeypatch.setattr(BitcoinFetcher, "fetch_target", fake_fetch_target)
    monkeypatch.setattr(requests.Session, "get", fake_arkham_get)

    # 1. analyze with --arkham-api-key
    a_json = tmp_path / "cli_arkham.json"
    rc_a = cli.main([
        "analyze",
        "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S",
        "block:10",
        "--no-cache",
        "--arkham-api-key",
        "cli-secret",
        "--json",
        str(a_json),
    ])
    assert rc_a == 0 and a_json.exists()
    out_a = capsys.readouterr().out
    assert "Satoshi Nakamoto" in out_a
    assert "fetched from Arkham" in out_a
    assert "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S" in out_a
    assert "1Block10Payout" in out_a
    assert all(k == "cli-secret" for _, k in arkham_calls)

    # 2. inspect with --arkham + ARKHAM_API_KEY env var
    monkeypatch.setenv("ARKHAM_API_KEY", "env-secret")
    rc_i = cli.main(["inspect", "block:10", "--no-cache", "--arkham"])
    assert rc_i == 0
    out_i = capsys.readouterr().out
    assert "Satoshi Nakamoto (fetched from Arkham — wallet: 1Block10Payout)" in out_i

    # 3. --arkham passed without key logs clean note on stderr and still exits 0 without crashing
    monkeypatch.delenv("ARKHAM_API_KEY", raising=False)
    calls_before = len(arkham_calls)
    rc_nokey = cli.main(["inspect", "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", "--no-cache", "--arkham"])
    assert rc_nokey == 0
    captured = capsys.readouterr()
    assert "ARKHAM_API_KEY is not set" in captured.err
    assert len(arkham_calls) == calls_before
