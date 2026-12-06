"""Per-wallet Satoshi / Patoshi attribution grounded in published blockchain archaeology."""

from __future__ import annotations

from collections import Counter

from scipy import stats

from miner_forensics.extractor import is_patoshi_lsb, patoshi_lsb_subband
from miner_forensics.models import (
    ConfidenceLevel,
    SatoshiAssessment,
    SatoshiCheck,
    WalletProfile,
)

PATOSHI_MAX_HEIGHT = 54_316        # Lerner 2019; Whale Alert 2020
PATOSHI_CORE_HEIGHT = 36_288       # Lerner 2013 initial study boundary
BITMEX_HIGH_CONF_HEIGHT = 20_000   # BitMEX Research 2018 conservative high-confidence core
PATOSHI_300S_START_HEIGHT = 500    # Lerner 2020 (bootstrap blocks < 500 exempt)
PATOSHI_MIN_DELTA_SEC = 300        # Lerner 2020 minimum inter-block timestamp floor
EARLY_TEST_SPEND_MAX_HEIGHT = 1_000
PATOSHI_BAND_PROB = 50.0 / 256.0


def _inspect_coinbase_spend_status(profile: WalletProfile) -> str:
    if profile.is_block_target:
        return "unknown (block target)"

    outgoing = [
        tx
        for tx in profile.txs
        if not tx.is_coinbase and any(inp.address == profile.target_id for inp in tx.inputs)
    ]
    if not outgoing:
        return "unspent"

    heights = [tx.block_height for tx in outgoing]
    if any(h is None for h in heights):
        return "spent_post_satoshi"
    max_h = max(int(h) for h in heights if h is not None)
    if max_h <= EARLY_TEST_SPEND_MAX_HEIGHT:
        return "early_2009_test_spend"
    if max_h <= PATOSHI_MAX_HEIGHT:
        return "spent_2009_2010"
    return "spent_post_satoshi"


def assess_satoshi_attribution(profile: WalletProfile) -> SatoshiAssessment:
    """Evaluate whether a wallet or block matches published Patoshi (Satoshi Nakamoto) fingerprints."""
    if not profile.mined_blocks:
        tx_heights = [tx.block_height for tx in profile.txs if tx.block_height is not None]
        if tx_heights and min(tx_heights) <= 100_000:
            note = (
                f"Target has 0 direct mined blocks; earliest tx is at block #{min(tx_heights)} "
                "(Satoshi-era recipient or downstream spend wallet)."
            )
        else:
            note = "Target has 0 direct mined blocks; Patoshi header checks require mined blocks."
        return SatoshiAssessment(
            target_id=profile.target_id,
            satoshi_score=None,
            classification="No Direct Mined Blocks",
            confidence="low",
            patoshi_lsb_rate=None,
            lsb_subbands={},
            min_prev_delta_sec=None,
            inversion_count=0,
            coinbase_spend_status=_inspect_coinbase_spend_status(profile),
            checks=[
                SatoshiCheck(
                    name="mined_blocks_present",
                    passed=None,
                    detail=note,
                    citations=["lerner_2013", "whale_alert_2020"],
                )
            ],
            caveats=[note],
            citations=["lerner_2013", "whale_alert_2020"],
        )

    early_blocks = [b for b in profile.mined_blocks if b.height <= PATOSHI_MAX_HEIGHT]
    post_blocks = [b for b in profile.mined_blocks if b.height > PATOSHI_MAX_HEIGHT]
    spend_status = _inspect_coinbase_spend_status(profile)

    if not early_blocks:
        min_h = min(b.height for b in profile.mined_blocks)
        return SatoshiAssessment(
            target_id=profile.target_id,
            satoshi_score=0.0,
            classification="Post-Satoshi Era (Not Patoshi)",
            confidence="high",
            patoshi_lsb_rate=0.0,
            lsb_subbands={},
            min_prev_delta_sec=None,
            inversion_count=0,
            coinbase_spend_status=spend_status,
            checks=[
                SatoshiCheck(
                    name="patoshi_height_window",
                    passed=False,
                    detail=(
                        f"All mined blocks start at height #{min_h} (> #{PATOSHI_MAX_HEIGHT:,} "
                        "Patoshi active end height)."
                    ),
                    citations=["lerner_2019", "whale_alert_2020"],
                )
            ],
            caveats=[],
            citations=["lerner_2019", "whale_alert_2020"],
        )

    sorted_early = sorted(early_blocks, key=lambda b: b.height)
    subbands = dict(Counter(patoshi_lsb_subband(b.nonce) for b in sorted_early))
    pat_hits = sum(1 for b in sorted_early if is_patoshi_lsb(b.nonce))
    lsb_rate = pat_hits / len(sorted_early)
    p_coinc = (
        float(stats.binom.sf(pat_hits - 1, len(sorted_early), PATOSHI_BAND_PROB))
        if pat_hits > 0
        else 1.0
    )

    deltas_prev = [
        b.timestamp - b.prev_block_timestamp
        for b in sorted_early
        if b.prev_block_timestamp is not None
    ]
    min_prev_delta = min(deltas_prev) if deltas_prev else None
    prev_inversions = sum(1 for d in deltas_prev if d < 0)
    internal_inversions = 0
    for idx in range(len(sorted_early)):
        for jdx in range(idx + 1, len(sorted_early)):
            if sorted_early[jdx].timestamp < sorted_early[idx].timestamp:
                internal_inversions += 1
    inversion_count = prev_inversions + internal_inversions

    checks: list[SatoshiCheck] = []
    caveats: list[str] = []
    weighted_terms: list[tuple[float, float]] = []
    cites_used: set[str] = set()

    # 1. Active Patoshi Block-Height Window
    max_all_h = max(b.height for b in profile.mined_blocks)
    max_early_h = max(b.height for b in sorted_early)
    cites_h = ["lerner_2013", "bitmex_2018", "lerner_2019", "whale_alert_2020"]
    cites_used.update(cites_h)
    if post_blocks:
        checks.append(
            SatoshiCheck(
                name="patoshi_height_window",
                passed=False,
                detail=(
                    f"Contains {len(post_blocks)} mined block(s) after #{PATOSHI_MAX_HEIGHT:,} "
                    f"(up to #{max_all_h:,}); inconsistent with Patoshi cessation."
                ),
                citations=cites_h,
            )
        )
        weighted_terms.append((15.0, 1.5))
    elif max_early_h <= BITMEX_HIGH_CONF_HEIGHT:
        checks.append(
            SatoshiCheck(
                name="patoshi_height_window",
                passed=True,
                detail=f"All blocks inside high-confidence early window (max #{max_early_h:,} <= 20,000).",
                citations=cites_h,
            )
        )
        weighted_terms.append((92.0, 1.3))
    elif max_early_h <= PATOSHI_CORE_HEIGHT:
        checks.append(
            SatoshiCheck(
                name="patoshi_height_window",
                passed=True,
                detail=f"Inside Lerner core window (max #{max_early_h:,} <= 36,288).",
                citations=cites_h,
            )
        )
        weighted_terms.append((84.0, 1.2))
        caveats.append(
            "Blocks above #20,000 fall outside BitMEX Research (2018) strictest early-2009 core."
        )
    else:
        checks.append(
            SatoshiCheck(
                name="patoshi_height_window",
                passed=True,
                detail=f"Inside extended Patoshi tail (#36,289..#54,316; max #{max_early_h:,}).",
                citations=cites_h,
            )
        )
        weighted_terms.append((72.0, 1.1))
        caveats.append(
            "BitMEX Research (2018) warns Patoshi vs. hobbyist noise increases substantially above block #20,000-#36,288."
        )

    # 2. Nonce LSB Band & OrganOfCorti/TechMiX Subranges
    cites_lsb = ["lerner_2013", "organofcorti_2014", "lerner_2019"]
    cites_used.update(cites_lsb)
    gap_hits = subbands.get("GAP (10..18)", 0)
    out_hits = subbands.get("OUT (59..255)", 0)
    if lsb_rate == 1.0:
        lsb_score = 94.0 if len(sorted_early) >= 3 else 86.0
        checks.append(
            SatoshiCheck(
                name="patoshi_nonce_lsb",
                passed=True,
                detail=(
                    f"{pat_hits}/{len(sorted_early)} blocks (100%) match Patoshi LSB [0..9] U [19..58] "
                    f"(coincidence p={p_coinc:.4g}; subbands={subbands})."
                ),
                citations=cites_lsb,
            )
        )
        weighted_terms.append((lsb_score, 2.8))
    elif lsb_rate >= 0.80:
        checks.append(
            SatoshiCheck(
                name="patoshi_nonce_lsb",
                passed=True,
                detail=(
                    f"{pat_hits}/{len(sorted_early)} ({lsb_rate:.0%}) match Patoshi LSB band "
                    f"(GAP={gap_hits}, OUT={out_hits}; p={p_coinc:.4g})."
                ),
                citations=cites_lsb,
            )
        )
        weighted_terms.append((76.0, 2.5))
        if gap_hits > 0:
            caveats.append(
                f"Detected {gap_hits} nonce(s) in forbidden OrganOfCorti/TechMiX gap [10..18]."
            )
    else:
        checks.append(
            SatoshiCheck(
                name="patoshi_nonce_lsb",
                passed=False,
                detail=(
                    f"Only {pat_hits}/{len(sorted_early)} ({lsb_rate:.0%}) fall in Patoshi LSB band "
                    f"(subbands={subbands}); points to non-Patoshi early miner."
                ),
                citations=cites_lsb,
            )
        )
        weighted_terms.append((5.0 if lsb_rate == 0.0 else 25.0 * lsb_rate, 3.0))

    # 3. Zero Timestamp Inversions (Lerner 2020)
    cites_ts = ["lerner_2020_timestamps", "noncontinuous_2025"]
    cites_used.update(cites_ts)
    if not deltas_prev and len(sorted_early) < 2:
        checks.append(
            SatoshiCheck(
                name="zero_timestamp_inversions",
                passed=None,
                detail="No previous-block timestamps available to test clock inversions.",
                citations=cites_ts,
            )
        )
    elif inversion_count == 0:
        checks.append(
            SatoshiCheck(
                name="zero_timestamp_inversions",
                passed=True,
                detail="0 timestamp inversions observed (consistent with Patoshi single-clock behavior).",
                citations=cites_ts,
            )
        )
        weighted_terms.append((84.0, 1.4))
    else:
        checks.append(
            SatoshiCheck(
                name="zero_timestamp_inversions",
                passed=False,
                detail=f"{inversion_count} negative timestamp inversion(s) observed (diverges from Patoshi 0-inversion rule).",
                citations=cites_ts,
            )
        )
        weighted_terms.append((10.0, 1.8))

    # 4. 300-Second Minimum Gap Rule (Lerner 2020; heights >= 500)
    post_boot = [
        b
        for b in sorted_early
        if b.height >= PATOSHI_300S_START_HEIGHT and b.prev_block_timestamp is not None
    ]
    cites_300 = ["lerner_2020_timestamps"]
    cites_used.update(cites_300)
    if not post_boot:
        checks.append(
            SatoshiCheck(
                name="patoshi_300s_gap_rule",
                passed=None,
                detail="Bootstrap blocks (< #500) exempt from Lerner 300-second inter-block floor.",
                citations=cites_300,
            )
        )
    else:
        pb_deltas = [b.timestamp - (b.prev_block_timestamp or 0) for b in post_boot]
        ok_300 = sum(1 for d in pb_deltas if d >= PATOSHI_MIN_DELTA_SEC)
        frac_300 = ok_300 / len(pb_deltas)
        if frac_300 == 1.0:
            checks.append(
                SatoshiCheck(
                    name="patoshi_300s_gap_rule",
                    passed=True,
                    detail=f"All {len(pb_deltas)} post-bootstrap blocks have dt >= 300s (min {min(pb_deltas)}s).",
                    citations=cites_300,
                )
            )
            weighted_terms.append((88.0, 1.4))
        elif frac_300 >= 0.75:
            checks.append(
                SatoshiCheck(
                    name="patoshi_300s_gap_rule",
                    passed=True,
                    detail=f"{ok_300}/{len(pb_deltas)} blocks obey >=300s rule (min {min(pb_deltas)}s).",
                    citations=cites_300,
                )
            )
            weighted_terms.append((65.0, 1.1))
        else:
            checks.append(
                SatoshiCheck(
                    name="patoshi_300s_gap_rule",
                    passed=False,
                    detail=f"Only {ok_300}/{len(pb_deltas)} blocks satisfy >=300s floor (min {min(pb_deltas)}s).",
                    citations=cites_300,
                )
            )
            weighted_terms.append((18.0, 1.5))

    # 5. Coinbase Dormancy / Spend Status (Whale Alert 2020)
    cites_wa = ["whale_alert_2020"]
    cites_used.update(cites_wa)
    spend_modifier = 0.0
    if spend_status == "unknown (block target)":
        checks.append(
            SatoshiCheck(
                name="coinbase_spend_status",
                passed=None,
                detail="Direct block target; spend status not evaluated.",
                citations=cites_wa,
            )
        )
    elif spend_status == "unspent":
        checks.append(
            SatoshiCheck(
                name="coinbase_spend_status",
                passed=True,
                detail="Coinbase reward remains unspent (consistent with untouched Patoshi stash).",
                citations=cites_wa,
            )
        )
        weighted_terms.append((88.0, 1.2))
    elif spend_status == "early_2009_test_spend":
        checks.append(
            SatoshiCheck(
                name="coinbase_spend_status",
                passed=True,
                detail="Spent only at early height <= 1,000 (consistent with documented Jan 2009 Satoshi test sends).",
                citations=cites_wa,
            )
        )
        weighted_terms.append((80.0, 1.1))
    elif spend_status == "spent_2009_2010":
        checks.append(
            SatoshiCheck(
                name="coinbase_spend_status",
                passed=False,
                detail="Coins spent during 2009-2010 (atypical for core Patoshi reserve).",
                citations=cites_wa,
            )
        )
        weighted_terms.append((35.0, 1.3))
        spend_modifier = -10.0
    else:
        checks.append(
            SatoshiCheck(
                name="coinbase_spend_status",
                passed=False,
                detail="Coins moved after block #54,316 (strongly atypical for Patoshi reserve).",
                citations=cites_wa,
            )
        )
        weighted_terms.append((10.0, 1.8))
        spend_modifier = -25.0

    # 6. Legacy P2PK / v1 / Pre-BIP34 Structure
    cites_tpl = ["lerner_2013", "lerner_2020_machine"]
    cites_used.update(cites_tpl)
    all_v1 = all(b.version == 1 for b in sorted_early)
    all_p2pk = all("p2pk" in b.coinbase.payout_script_types for b in sorted_early)
    all_untagged = all(not b.coinbase.detected_pool for b in sorted_early)
    if all_v1 and all_p2pk and all_untagged:
        checks.append(
            SatoshiCheck(
                name="legacy_coinbase_template",
                passed=True,
                detail="Clean v1 block header, P2PK reward output, and untagged pre-BIP34 coinbase.",
                citations=cites_tpl,
            )
        )
        weighted_terms.append((82.0, 0.8))
    else:
        checks.append(
            SatoshiCheck(
                name="legacy_coinbase_template",
                passed=False,
                detail="Non-standard header version, output type, or coinbase tag for Patoshi.",
                citations=cites_tpl,
            )
        )
        weighted_terms.append((25.0, 1.0))

    total_w = sum(w for _, w in weighted_terms)
    raw_score = (sum(s * w for s, w in weighted_terms) / total_w) if total_w > 0 else 0.0
    raw_score = max(0.0, min(100.0, raw_score + spend_modifier))

    # Hard guard: failing Patoshi LSB rules out Patoshi regardless of era/P2PK defaults
    if lsb_rate == 0.0:
        raw_score = min(raw_score, 28.0)
    elif lsb_rate < 0.5:
        raw_score = min(raw_score, 48.0)

    if len(sorted_early) == 1:
        caveats.append(
            "Single-block Patoshi check (1 block analyzed): single-block LSB hit has 19.5% random chance."
        )

    satoshi_score = round(raw_score, 1)
    if satoshi_score >= 72.0:
        classification = "Likely Patoshi (Satoshi)"
    elif satoshi_score >= 52.0:
        classification = "Possible Patoshi (Inconclusive / Noisy Window)"
    else:
        classification = "Satoshi-Era Non-Patoshi Miner (Other Early Miner)"

    confidence: ConfidenceLevel = "low"
    if lsb_rate == 0.0 or post_blocks:
        confidence = "high"
    elif len(sorted_early) >= 3 and (satoshi_score >= 78.0 or satoshi_score <= 25.0):
        confidence = "high"
    elif len(sorted_early) >= 2 or satoshi_score >= 72.0 or satoshi_score <= 28.0:
        confidence = "medium"

    return SatoshiAssessment(
        target_id=profile.target_id,
        satoshi_score=satoshi_score,
        classification=classification,
        confidence=confidence,
        patoshi_lsb_rate=round(lsb_rate, 4),
        lsb_subbands=subbands,
        min_prev_delta_sec=min_prev_delta,
        inversion_count=inversion_count,
        coinbase_spend_status=spend_status,
        checks=checks,
        caveats=caveats,
        citations=sorted(cites_used),
    )
