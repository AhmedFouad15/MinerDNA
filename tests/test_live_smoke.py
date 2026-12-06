"""Live Bitcoin mainnet smoke tests verifying P2PK discovery, Patoshi attribution, and caching."""

from __future__ import annotations

from pathlib import Path

import pytest

from miner_forensics.cache import ForensicCache
from miner_forensics.fetcher import BitcoinFetcher
from miner_forensics.scorer import analyze_wallets


@pytest.mark.live
def test_live_satoshi_vs_hal_finney_vs_modern(tmp_path: Path) -> None:
    cache_path = tmp_path / "live_cache.sqlite"
    with ForensicCache(cache_path) as cache:
        fetcher = BitcoinFetcher(cache=cache, max_blocks=5, max_txs=250)
        try:
            w_b9 = fetcher.fetch_target("12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S")
            w_b10 = fetcher.fetch_target("block:10")
            w_b78 = fetcher.fetch_target("block:78")
            w_b1000 = fetcher.fetch_target("block:1000")
            w_b1001 = fetcher.fetch_target("block:1001")
            w_b900k = fetcher.fetch_target("block:900000")
        finally:
            fetcher.close()

        assert any(b.height == 9 for b in w_b9.mined_blocks)
        assert w_b10.mined_blocks[0].height == 10
        assert w_b78.mined_blocks[0].height == 78
        assert w_b900k.mined_blocks[0].coinbase.detected_pool == "ViaBTC"

        report = analyze_wallets([w_b9, w_b10, w_b78, w_b1000, w_b1001, w_b900k])
        sat_map = {s.target_id: s for s in report.satoshi_assessments}

        for pat_id in ("12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", "block:10", "block:1000", "block:1001"):
            assert sat_map[pat_id].classification == "Likely Patoshi (Satoshi)"

        assert sat_map["block:78"].classification == "Satoshi-Era Non-Patoshi Miner (Other Early Miner)"
        assert sat_map["block:900000"].classification == "Post-Satoshi Era (Not Patoshi)"

        pair_map = {(p.wallet_a, p.wallet_b): p for p in report.pairs}
        p_1000_1001 = pair_map[("block:1000", "block:1001")]
        p_10_78 = pair_map[("block:10", "block:78")]
        p_10_900k = pair_map[("block:10", "block:900000")]

        assert p_1000_1001.overall_score >= 72.0
        assert p_1000_1001.overall_score - p_10_78.overall_score >= 30.0
        assert p_1000_1001.overall_score - p_10_900k.overall_score >= 50.0
        assert len(report.references) >= 6

        # Second fetch should cleanly read from SQLite cache
        fetcher2 = BitcoinFetcher(cache=cache, max_blocks=5, max_txs=250)
        try:
            w_b10_cached = fetcher2.fetch_target("block:10")
            assert w_b10_cached.mined_blocks[0].block_hash == w_b10.mined_blocks[0].block_hash
        finally:
            fetcher2.close()
