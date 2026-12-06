"""Unit tests for research citations, Patoshi attribution, time-difference signals, and reports."""

from __future__ import annotations

from pathlib import Path

from miner_forensics.analyzer import analyze_block_time_differences
from miner_forensics.citations import CITATIONS, format_short_cites, resolve_citations
from miner_forensics.extractor import build_coinbase_info, patoshi_lsb_subband
from miner_forensics.models import BlockRecord, TxInput, TxOutput, TxRecord, WalletProfile
from miner_forensics.patoshi import assess_satoshi_attribution
from miner_forensics.report import export_html, render_terminal_report
from miner_forensics.scorer import analyze_wallets


def _make_block(
    height: int,
    timestamp: int,
    nonce: int,
    version: int = 1,
    scriptsig_hex: str = "04ffff001d0134",
    payout_addr: str = "1PatAddr",
    payout_type: str = "p2pk",
    prev_ts: int | None = None,
) -> BlockRecord:
    cb = build_coinbase_info(
        {
            "version": 1,
            "locktime": 0,
            "vin": [{"scriptsig": scriptsig_hex, "sequence": 4294967295, "witness": []}],
            "vout": [{"scriptpubkey_type": payout_type, "scriptpubkey_address": payout_addr, "scriptpubkey": "00"}],
        },
        height=height,
    )
    return BlockRecord(
        block_hash=f"hash_{height}",
        height=height,
        version=version,
        timestamp=timestamp,
        mediantime=timestamp - 1200,
        prev_block_timestamp=prev_ts if prev_ts is not None else timestamp - 600,
        nonce=nonce,
        bits=0x1D00FFFF,
        difficulty=1.0,
        tx_count=1,
        size=215,
        weight=860,
        merkle_root=f"m_{height}",
        previousblockhash=f"hash_{height - 1}" if height > 0 else None,
        coinbase=cb,
        payout_addresses=[payout_addr],
    )


def test_citations_and_subbands() -> None:
    assert len(CITATIONS) == 30
    assert "kappos_2022" in CITATIONS
    resolved = resolve_citations(["whale_alert_2020", "lerner_2013", "lerner_2013", "unknown_key"])
    assert [c.key for c in resolved] == ["lerner_2013", "whale_alert_2020"]
    assert format_short_cites(["lerner_2013", "organofcorti_2014"]) == "[Lerner 2013; OrganOfCorti & TechMiX 2014]"

    assert patoshi_lsb_subband(5) == "B0 (0..9)"
    assert patoshi_lsb_subband(14) == "GAP (10..18)"
    assert patoshi_lsb_subband(22) == "B1 (19..28)"
    assert patoshi_lsb_subband(30) == "B2 (29..38)"
    assert patoshi_lsb_subband(40) == "B3 (39..48)"
    assert patoshi_lsb_subband(54) == "B4 (49..58)"
    assert patoshi_lsb_subband(228) == "OUT (59..255)"


def test_satoshi_attribution_classifications() -> None:
    # 1. Core Patoshi (Blocks 1000 & 1001, dt>=300s, unspent)
    w_pat = WalletProfile(
        target_id="1PatCore",
        address_type="p2pkh_or_p2pk",
        total_tx_count=2,
        mined_blocks=[
            _make_block(1000, 1232100000, 0x00000036, scriptsig_hex="04ffff001d02fd04", prev_ts=1232100000 - 439),
            _make_block(1001, 1232100904, 0x0000001A, scriptsig_hex="04ffff001d02ff04", prev_ts=1232100000),
        ],
    )
    sa_pat = assess_satoshi_attribution(w_pat)
    assert sa_pat.classification == "Likely Patoshi (Satoshi)"
    assert sa_pat.satoshi_score is not None and sa_pat.satoshi_score >= 80.0
    assert sa_pat.coinbase_spend_status == "unspent"

    # 2. Block-9 style early 2009 test spend (height=170) stays Likely Patoshi
    early_spend = TxRecord(
        txid="e" * 64,
        version=1,
        locktime=0,
        size=200,
        weight=800,
        fee=0,
        confirmed=True,
        block_height=170,
        block_hash=None,
        block_time=1231731000,
        is_coinbase=False,
        inputs=[TxInput(txid="0" * 64, vout=0, address="1PatBlock9", value=5000000000, is_coinbase=False, sequence=0xFFFFFFFF)],
        outputs=[TxOutput(n=0, address="1HalFinney", value=1000000000, scriptpubkey_type="p2pk", scriptpubkey_hex="00")],
    )
    w_b9 = WalletProfile(
        target_id="1PatBlock9",
        address_type="p2pkh_or_p2pk",
        total_tx_count=2,
        mined_blocks=[_make_block(9, 1231473279, 0x534F4028, payout_addr="1PatBlock9", prev_ts=1231472743)],
        txs=[early_spend],
    )
    sa_b9 = assess_satoshi_attribution(w_b9)
    assert sa_b9.coinbase_spend_status == "early_2009_test_spend"
    assert sa_b9.classification == "Likely Patoshi (Satoshi)"

    # 3. Post-Satoshi spend (> #54,316) heavily penalizes score
    late_spend = TxRecord(
        txid="f" * 64,
        version=1,
        locktime=0,
        size=200,
        weight=800,
        fee=0,
        confirmed=True,
        block_height=300_000,
        block_hash=None,
        block_time=1400000000,
        is_coinbase=False,
        inputs=[TxInput(txid="0" * 64, vout=0, address="1PatMoved", value=5000000000, is_coinbase=False, sequence=0xFFFFFFFF)],
        outputs=[TxOutput(n=0, address="1Dest", value=5000000000, scriptpubkey_type="p2pkh", scriptpubkey_hex="00")],
    )
    w_moved = WalletProfile(
        target_id="1PatMoved",
        address_type="p2pkh_or_p2pk",
        total_tx_count=2,
        mined_blocks=[_make_block(9, 1231473279, 0x534F4028, payout_addr="1PatMoved", prev_ts=1231472743)],
        txs=[late_spend],
    )
    sa_moved = assess_satoshi_attribution(w_moved)
    assert sa_moved.coinbase_spend_status == "spent_post_satoshi"
    assert (sa_moved.satoshi_score or 0.0) < (sa_b9.satoshi_score or 0.0) - 20.0

    # 4. Late Patoshi window (> 20,000) adds BitMEX Research caveat
    w_late = WalletProfile(
        target_id="1PatLate",
        address_type="p2pkh_or_p2pk",
        total_tx_count=1,
        mined_blocks=[_make_block(45_000, 1268000000, 0x00000028, prev_ts=1268000000 - 400)],
    )
    sa_late = assess_satoshi_attribution(w_late)
    assert any("BitMEX Research" in c for c in sa_late.caveats)

    # 5. Non-Patoshi early miner (Block 78 style: LSB=228 OUT)
    w_nonpat = WalletProfile(
        target_id="1Hal78",
        address_type="p2pkh_or_p2pk",
        total_tx_count=1,
        mined_blocks=[_make_block(78, 1231565400, 0x000000E4, scriptsig_hex="04ffff001d010f", prev_ts=1231565400 - 2470)],
    )
    sa_nonpat = assess_satoshi_attribution(w_nonpat)
    assert sa_nonpat.classification == "Satoshi-Era Non-Patoshi Miner (Other Early Miner)"
    assert sa_nonpat.satoshi_score is not None and sa_nonpat.satoshi_score <= 28.0

    # 6. Modern post-Satoshi block
    w_mod = WalletProfile(
        target_id="1Mod900k",
        address_type="p2pkh_or_p2pk",
        total_tx_count=1,
        mined_blocks=[_make_block(900_000, 1749188499, 0x925FD07A, version=0x20ABA000, payout_type="p2pkh")],
    )
    sa_mod = assess_satoshi_attribution(w_mod)
    assert sa_mod.classification == "Post-Satoshi Era (Not Patoshi)"
    assert sa_mod.satoshi_score == 0.0


def test_block_time_differences_signals() -> None:
    # 1. Cross-wallet timestamp inversion
    wa_inv = WalletProfile("1InvA", "p2pkh_or_p2pk", 1, [_make_block(1001, 1232100500, 0x00000036)])
    wb_inv = WalletProfile("1InvB", "p2pkh_or_p2pk", 1, [_make_block(1002, 1232100420, 0x0000001A)])
    sig_inv = analyze_block_time_differences(wa_inv, wb_inv)
    assert sig_inv.score is not None and sig_inv.score <= 22.0
    assert sig_inv.evidence["cross_wallet_inversions"] == 1
    assert "lerner_2020_timestamps" in sig_inv.citations

    # 2. Consecutive ultra-short interval burst (modern blocks)
    wa_burst = WalletProfile("1BurstA", "p2pkh_or_p2pk", 1, [_make_block(800_000, 1700000000, 0x11223344, version=0x20000000)])
    wb_burst = WalletProfile("1BurstB", "p2pkh_or_p2pk", 1, [_make_block(800_001, 1700000012, 0x55667788, version=0x20000000)])
    sig_burst = analyze_block_time_differences(wa_burst, wb_burst)
    assert sig_burst.score is not None and sig_burst.score >= 75.0
    assert "neudecker_2019" in sig_burst.citations

    # 3. Patoshi 300s consistency (>= 500 height, dt >= 300s, 0 inversions)
    wa_300 = WalletProfile(
        "1Pat1000",
        "p2pkh_or_p2pk",
        1,
        [_make_block(1000, 1232100000, 0x00000036, prev_ts=1232100000 - 439)],
    )
    wb_300 = WalletProfile(
        "1Pat1001",
        "p2pkh_or_p2pk",
        1,
        [_make_block(1001, 1232100904, 0x0000001A, prev_ts=1232100000)],
    )
    sig_300 = analyze_block_time_differences(wa_300, wb_300)
    assert sig_300.score is not None and sig_300.score >= 70.0
    assert "lerner_2020_timestamps" in sig_300.citations


def test_reports_render_satoshi_and_research_citations(tmp_path: Path) -> None:
    wa = WalletProfile(
        target_id="1Pat1000",
        address_type="p2pkh_or_p2pk",
        total_tx_count=1,
        mined_blocks=[_make_block(1000, 1232100000, 0x00000036, scriptsig_hex="04ffff001d02fd04", prev_ts=1232100000 - 439)],
    )
    wb = WalletProfile(
        target_id="1Pat1001",
        address_type="p2pkh_or_p2pk",
        total_tx_count=1,
        mined_blocks=[_make_block(1001, 1232100904, 0x0000001A, scriptsig_hex="04ffff001d02ff04", prev_ts=1232100000)],
    )
    report = analyze_wallets([wa, wb])

    term = render_terminal_report(report)
    assert "SATOSHI / PATOSHI ATTRIBUTION" in term
    assert "RESEARCH REFERENCES" in term
    assert "Sergio Demian Lerner" in term
    assert "OrganOfCorti" in term
    assert "BitMEX Research" in term
    assert "Whale Alert" in term

    html_path = export_html(report, tmp_path / "research_report.html")
    html_text = html_path.read_text(encoding="utf-8")
    assert "Satoshi / Patoshi Attribution" in html_text
    assert "Research References &amp; Cited Literature" in html_text
    assert "Block Time Differences" in html_text
    assert "Sergio Demian Lerner" in html_text
