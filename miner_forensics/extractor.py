"""Extract hardware, software, and wallet behavioral fingerprints from Bitcoin data."""

from __future__ import annotations

import math
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

import numpy as np
from scipy import stats

from miner_forensics.models import BlockRecord, CoinbaseInfo, TxRecord

BIP34_ACTIVATION_HEIGHT = 227_836
AUXPOW_MAGIC = bytes.fromhex("fabe6d6d")

# Ordered most-specific first where substrings could overlap
KNOWN_POOLS: list[tuple[str, str]] = [
    ("Foundry USA", r"foundry\s*usa"),
    ("AntPool", r"antpool|mined by antpool"),
    ("ViaBTC", r"/viabtc/|viabtc"),
    ("F2Pool", r"f2pool|discus\s*fish"),
    ("MARA Pool", r"mara\s*pool|marapool|marathon"),
    ("Luxor", r"luxor"),
    ("Braiins Pool", r"braiins|slushpool|/slush/"),
    ("SpiderPool", r"spiderpool"),
    ("Binance Pool", r"binance"),
    ("SBI Crypto", r"sbicrypto"),
    ("OCEAN", r"\bocean\.xyz\b|/ocean/"),
    ("SECPOOL", r"secpool"),
    ("50BTC", r"50btc"),
    ("BTC.com", r"(?:^|[^0-9a-z])btc\.com"),
    ("BTC Guild", r"btc\s*guild|btcguild"),
    ("EclipseMC", r"eclipsemc|\bemc\s+(?:eu|us|ny)"),
    ("KnCMiner", r"kncminer"),
    ("ASICMiner", r"asicminer"),
    ("Polmine", r"polmine\.pl"),
    ("DeepBit", r"deepbit"),
    ("Poolin", r"poolin"),
    ("Solo CKPool", r"ckpool|solo\.ckpool"),
    ("Public Pool", r"public-pool|public pool"),
    ("KanoPool", r"kano"),
    ("Eligius", r"eligius"),
    ("BitMinter", r"bitminter"),
    ("GHash.IO", r"ghash\.io"),
    ("BitFury", r"bitfury"),
    ("BTCC", r"btcc|btcchina"),
    ("EMCD", r"emcd"),
    ("UltimusPool", r"ultimus"),
    ("1THash", r"1thash"),
    ("BTC.TOP", r"btc\.top"),
]

_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{3,}")
_POOL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (name, re.compile(pattern, re.IGNORECASE)) for name, pattern in KNOWN_POOLS
]


def _read_push_tokens_detailed(raw: bytes) -> tuple[list[bytes], list[int], bool, bytes]:
    """Decode Bitcoin script push items, recording byte offsets and non-minimal push opcodes."""
    tokens: list[bytes] = []
    offsets: list[int] = []
    non_minimal = False
    idx = 0
    total = len(raw)

    while idx < total:
        tok_start = idx
        op = raw[idx]
        idx += 1
        if op == 0x00:
            tokens.append(b"")
            offsets.append(tok_start)
        elif 0x01 <= op <= 0x4B:
            if idx + op > total:
                return tokens, offsets, non_minimal, raw[idx - 1 :]
            tok = raw[idx : idx + op]
            if op == 1 and 1 <= tok[0] <= 16:
                non_minimal = True
            tokens.append(tok)
            offsets.append(tok_start)
            idx += op
        elif op == 0x4C:  # OP_PUSHDATA1
            if idx + 1 > total:
                return tokens, offsets, non_minimal, raw[idx - 1 :]
            size = raw[idx]
            idx += 1
            if idx + size > total:
                return tokens, offsets, non_minimal, raw[idx - 2 :]
            if size <= 75:
                non_minimal = True
            tokens.append(raw[idx : idx + size])
            offsets.append(tok_start)
            idx += size
        elif op == 0x4D:  # OP_PUSHDATA2
            if idx + 2 > total:
                return tokens, offsets, non_minimal, raw[idx - 1 :]
            size = int.from_bytes(raw[idx : idx + 2], "little")
            idx += 2
            if idx + size > total:
                return tokens, offsets, non_minimal, raw[idx - 3 :]
            if size <= 255:
                non_minimal = True
            tokens.append(raw[idx : idx + size])
            offsets.append(tok_start)
            idx += size
        elif op == 0x4E:  # OP_PUSHDATA4
            if idx + 4 > total:
                return tokens, offsets, non_minimal, raw[idx - 1 :]
            size = int.from_bytes(raw[idx : idx + 4], "little")
            idx += 4
            if idx + size > total:
                return tokens, offsets, non_minimal, raw[idx - 5 :]
            if size <= 65535:
                non_minimal = True
            tokens.append(raw[idx : idx + size])
            offsets.append(tok_start)
            idx += size
        elif 0x51 <= op <= 0x60:  # OP_1 .. OP_16
            tokens.append(bytes([op - 0x50]))
            offsets.append(tok_start)
        else:
            # Non-push opcode inside arbitrary coinbase scriptSig: treat remaining bytes safely
            return tokens, offsets, non_minimal, raw[idx - 1 :]

    return tokens, offsets, non_minimal, b""


def _read_push_tokens(raw: bytes) -> tuple[list[bytes], bytes]:
    """Decode Bitcoin script push items safely without crashing on arbitrary bytes."""
    tokens, _offsets, _non_min, remainder = _read_push_tokens_detailed(raw)
    return tokens, remainder


def _decode_cscript_num(data: bytes) -> int:
    """Decode Bitcoin CScriptNum little-endian signed integer."""
    if not data:
        return 0
    neg = bool(data[-1] & 0x80)
    buf = bytearray(data)
    buf[-1] &= 0x7F
    val = int.from_bytes(buf, "little")
    return -val if neg else val


def detect_pool_from_tags(tags: list[str]) -> str | None:
    """Match coinbase ASCII tags against known mining pool identifiers."""
    if not tags:
        return None
    joined = " ".join(tags)
    for pool_name, pattern in _POOL_PATTERNS:
        if pattern.search(joined):
            return pool_name
    return None


def parse_scriptsig(scriptsig_hex: str, height: int) -> dict[str, Any]:
    """Parse coinbase scriptSig into BIP34 height, extraNonce, ASCII tags, AuxPoW, and byte offsets."""
    raw = bytes.fromhex(scriptsig_hex) if scriptsig_hex else b""
    tokens, offsets, non_minimal_push, remainder = _read_push_tokens_detailed(raw)
    push_tokens = [tok.hex() for tok in tokens]
    if remainder:
        push_tokens.append(f"raw:{remainder.hex()}")

    bip34_height: int | None = None
    extra_nonce_int: int | None = None
    extra_nonce_bytes = b""
    extra_nonce_offset: int | None = None

    if height >= BIP34_ACTIVATION_HEIGHT:
        if tokens:
            bip34_height = int.from_bytes(tokens[0], "little") if tokens[0] else 0
        payload_bytes = raw[1 + len(tokens[0]) :] if tokens else raw
        non_height_tokens = tokens[1:] if len(tokens) > 1 else []
        non_height_offsets = offsets[1:] if len(offsets) > 1 else []
    else:
        payload_bytes = raw
        non_height_tokens = tokens
        non_height_offsets = offsets

    # Extract printable ASCII tags from payload
    ascii_tags = [
        match.group(0).decode("ascii", errors="ignore").strip()
        for match in _ASCII_RUN_RE.finditer(payload_bytes)
        if len(match.group(0).strip()) >= 3
    ]
    # Deduplicate while preserving order
    seen_tags: set[str] = set()
    unique_tags: list[str] = []
    for tag in ascii_tags:
        if tag not in seen_tags:
            seen_tags.add(tag)
            unique_tags.append(tag)

    # Check AuxPoW magic fabe6d6d (merged mining commitment: 4B magic + 32B root + 4B size + 4B nonce)
    has_auxpow = False
    auxpow_hash: str | None = None
    auxpow_merkle_size: int | None = None
    auxpow_merkle_nonce: int | None = None
    aux_idx = raw.find(AUXPOW_MAGIC)
    if aux_idx != -1:
        has_auxpow = True
        root_start = aux_idx + len(AUXPOW_MAGIC)
        if root_start + 32 <= len(raw):
            auxpow_hash = raw[root_start : root_start + 32].hex()
        if root_start + 36 <= len(raw):
            auxpow_merkle_size = int.from_bytes(raw[root_start + 32 : root_start + 36], "little")
        if root_start + 40 <= len(raw):
            auxpow_merkle_nonce = int.from_bytes(raw[root_start + 36 : root_start + 40], "little")

    # Pre-BIP34 extraNonce extraction (e.g., 04ffff001d 0134 -> extraNonce=52, or 04ffff001d 55 -> 5)
    if height < BIP34_ACTIVATION_HEIGHT and len(non_height_tokens) >= 2:
        candidate = non_height_tokens[1]
        extra_nonce_offset = non_height_offsets[1] if len(non_height_offsets) >= 2 else None
        if 1 <= len(candidate) <= 8:
            extra_nonce_bytes = candidate
            # Satoshi's client pushed unsigned/CScriptNum counters; positive unsigned int works for 1-8 bytes
            if len(candidate) == 1 and len(raw) >= 6 and raw[5] in range(0x51, 0x61):
                extra_nonce_int = candidate[0]
            else:
                extra_nonce_int = int.from_bytes(candidate, "little")
        else:
            extra_nonce_bytes = candidate
    elif height >= BIP34_ACTIVATION_HEIGHT:
        # Post-BIP34: locate Stratum extraNonce slot (trailing or non-ASCII push excluding AuxPoW blob)
        extra_candidates: list[tuple[bytes, int | None]] = []
        for idx_t, tok in enumerate(non_height_tokens):
            if not tok:
                continue
            if AUXPOW_MAGIC in tok:
                continue
            printable = sum(1 for b in tok if 32 <= b < 127)
            if len(tok) <= 16 and printable < len(tok) * 0.85:
                off = non_height_offsets[idx_t] if idx_t < len(non_height_offsets) else None
                extra_candidates.append((tok, off))
        if extra_candidates:
            extra_nonce_bytes, extra_nonce_offset = extra_candidates[-1]
            if len(extra_nonce_bytes) <= 8:
                extra_nonce_int = int.from_bytes(extra_nonce_bytes, "little")
        elif remainder and 1 <= len(remainder) <= 16:
            extra_nonce_bytes = remainder
            extra_nonce_offset = len(raw) - len(remainder)

    detected_pool = detect_pool_from_tags(unique_tags)

    return {
        "bip34_height": bip34_height,
        "push_tokens": push_tokens,
        "ascii_tags": unique_tags,
        "detected_pool": detected_pool,
        "has_auxpow": has_auxpow,
        "auxpow_hash": auxpow_hash,
        "auxpow_merkle_size": auxpow_merkle_size,
        "auxpow_merkle_nonce": auxpow_merkle_nonce,
        "extra_nonce_int": extra_nonce_int,
        "extra_nonce_hex": extra_nonce_bytes.hex(),
        "extra_nonce_len": len(extra_nonce_bytes),
        "non_minimal_push": non_minimal_push,
        "extra_nonce_offset": extra_nonce_offset,
    }


def decode_op_returns(vouts: list[dict[str, Any]]) -> list[str]:
    """Identify merged-mining, SegWit, and sidechain OP_RETURN protocols in coinbase vouts."""
    protocols: list[str] = []
    for out in vouts:
        sp_type = (out.get("scriptpubkey_type") or "").lower()
        sp_hex = (out.get("scriptpubkey") or "").lower()
        if sp_type != "op_return" and not sp_hex.startswith("6a"):
            continue
        # Strip leading OP_RETURN (6a) and first push length opcode if standard
        payload_hex = sp_hex[2:] if sp_hex.startswith("6a") else sp_hex
        if len(payload_hex) >= 2:
            first_op = int(payload_hex[:2], 16)
            if 1 <= first_op <= 0x4B:
                payload_hex = payload_hex[2:]
            elif first_op == 0x4C and len(payload_hex) >= 4:
                payload_hex = payload_hex[4:]

        if payload_hex.startswith("aa21a9ed"):
            protocols.append("witness_commitment")
        elif payload_hex.startswith("52534b424c4f434b"):
            protocols.append("RSKBLOCK")
        elif payload_hex.startswith("737973"):
            protocols.append("syscoin")
        elif payload_hex.startswith("4558534154"):
            protocols.append("EXSAT")
        elif payload_hex.startswith("434f5245"):
            protocols.append("COREDAO")
        elif payload_hex.startswith("6f6d6e69"):
            protocols.append("omni")
        else:
            prefix = payload_hex[:8] if payload_hex else "empty"
            protocols.append(f"op_return:{prefix}")
    return protocols


def _extract_unspent_p2pk_pubkey(vouts: list[dict[str, Any]]) -> tuple[str, str]:
    """Inspect coinbase scriptPubKey outputs directly for uncompressed (65B) vs compressed (33B) P2PK pubkeys."""
    for out in vouts:
        sp_hex = (out.get("scriptpubkey") or "").strip().lower()
        if len(sp_hex) == 134 and sp_hex.startswith("4104") and sp_hex.endswith("ac"):
            return "p2pk_uncompressed_65b", sp_hex[2:-2]
        if len(sp_hex) == 70 and (sp_hex.startswith("2102") or sp_hex.startswith("2103")) and sp_hex.endswith("ac"):
            return "p2pk_compressed_33b", sp_hex[2:-2]
    return "", ""


def _build_output_order_signature(vouts: list[dict[str, Any]]) -> str:
    """Summarize exact ordered coinbase output slots (payout scripts + OP_RETURN protocols)."""
    slots: list[str] = []
    for out in vouts:
        sp_type = (out.get("scriptpubkey_type") or "").lower()
        sp_hex = (out.get("scriptpubkey") or "").lower()
        if not sp_type or sp_type == "unknown":
            sp_type = classify_scriptpubkey_hex(sp_hex)
        if sp_type == "op_return" or sp_hex.startswith("6a"):
            protos = decode_op_returns([out])
            tag = protos[0] if protos else "op_return"
            slots.append(f"op_return:{tag}")
        else:
            slots.append(sp_type)
    return ">".join(slots[:8])


def build_coinbase_info(coinbase_tx: dict[str, Any], height: int) -> CoinbaseInfo:
    """Build structured CoinbaseInfo from an Esplora-format coinbase transaction dict."""
    vin0 = (coinbase_tx.get("vin") or [{}])[0]
    vouts = coinbase_tx.get("vout") or []
    scriptsig_hex = vin0.get("scriptsig") or ""
    parsed = parse_scriptsig(scriptsig_hex, height)

    witness_list = vin0.get("witness") or []
    witness_hex = "".join(str(w) for w in witness_list)
    witness_reserved_nonzero = bool(witness_hex and any(ch != "0" for ch in witness_hex.lower()))

    payout_script_types = [
        (out.get("scriptpubkey_type") or "unknown").lower()
        for out in vouts
        if (out.get("scriptpubkey_type") or "").lower() != "op_return"
    ]
    pk_fmt, pk_hex = _extract_unspent_p2pk_pubkey(vouts)
    payout_sats = sum(int(out.get("value") or 0) for out in vouts if int(out.get("value") or 0) > 0)

    return CoinbaseInfo(
        bip34_height=parsed["bip34_height"],
        push_tokens=parsed["push_tokens"],
        ascii_tags=parsed["ascii_tags"],
        detected_pool=parsed["detected_pool"],
        has_auxpow=parsed["has_auxpow"],
        auxpow_hash=parsed["auxpow_hash"],
        auxpow_merkle_size=parsed["auxpow_merkle_size"],
        auxpow_merkle_nonce=parsed["auxpow_merkle_nonce"],
        extra_nonce_int=parsed["extra_nonce_int"],
        extra_nonce_hex=parsed["extra_nonce_hex"],
        extra_nonce_len=parsed["extra_nonce_len"],
        tx_version=int(coinbase_tx.get("version") or 1),
        tx_locktime=int(coinbase_tx.get("locktime") or 0),
        sequence=int(vin0.get("sequence") or 0),
        witness_hex=witness_hex,
        op_return_protocols=decode_op_returns(vouts),
        payout_script_types=payout_script_types,
        vout_count=len(vouts),
        scriptsig_hex=scriptsig_hex,
        coinbase_pubkey_format=pk_fmt,
        coinbase_pubkey_hex=pk_hex,
        non_minimal_push=parsed["non_minimal_push"],
        extra_nonce_offset=parsed["extra_nonce_offset"],
        witness_reserved_nonzero=witness_reserved_nonzero,
        output_order_signature=_build_output_order_signature(vouts),
        coinbase_payout_sats=payout_sats,
    )


def expected_block_subsidy_sats(height: int) -> int:
    """Compute Bitcoin protocol block subsidy in satoshis for a given height."""
    halvings = max(0, int(height)) // 210_000
    if halvings >= 64:
        return 0
    return 5_000_000_000 >> halvings


def classify_block_soft_cap(tx_count: int, block_size: int, block_weight: int) -> str:
    """Classify block size/weight into historical Bitcoin client soft-cap policy bands."""
    if tx_count <= 1:
        return "empty_1tx"
    if block_weight >= 3_850_000:
        return "segwit_full"
    if block_size >= 980_000:
        return "cap_1mb"
    if 720_000 <= block_size <= 760_000:
        return "cap_750kb"
    if 480_000 <= block_size <= 515_000:
        return "cap_500kb"
    if 235_000 <= block_size <= 260_000:
        return "cap_250kb"
    if 45_000 <= block_size <= 55_000:
        return "cap_50kb"
    if block_size < 10_000:
        return "tiny_<10kb"
    return "unconstrained_partial"


def extract_block_template_fingerprint(
    block_txs: list[dict[str, Any]],
    height: int,
    block_size: int,
    block_weight: int,
    tx_count: int,
    coinbase_payout_sats: int,
) -> dict[str, Any]:
    """
    Fingerprint intra-block transaction selection, sorting policy, and fee-claim discipline
    from the transactions included inside a single mined block (works even for 0-tx wallets).
    """
    soft_cap_tier = classify_block_soft_cap(tx_count, block_size, block_weight)
    subsidy = expected_block_subsidy_sats(height)

    non_cb: list[dict[str, Any]] = []
    for idx, tx in enumerate(block_txs):
        vins = tx.get("vin") or []
        is_cb = bool(vins and vins[0].get("is_coinbase")) or idx == 0
        if not is_cb:
            non_cb.append(tx)

    feerates: list[float] = []
    zero_fee_cnt = 0
    has_op_return = False
    has_bare_multisig = False
    sampled_fee_sum = 0

    for tx in non_cb:
        fee = int(tx.get("fee") or 0)
        weight = int(tx.get("weight") or 0)
        size = int(tx.get("size") or 0)
        vsize = max(1.0, (weight / 4.0) if weight > 0 else float(max(1, size)))
        sampled_fee_sum += max(0, fee)
        if fee <= 0:
            zero_fee_cnt += 1
        feerates.append(fee / vsize)

        for out in tx.get("vout") or []:
            sp_type = (out.get("scriptpubkey_type") or "").lower()
            sp_hex = (out.get("scriptpubkey") or "").lower()
            if sp_type == "op_return" or sp_hex.startswith("6a"):
                has_op_return = True
            elif sp_type == "multisig" or (sp_hex.endswith("ae") and len(sp_hex) > 10):
                has_bare_multisig = True

    # Classify transaction ordering rule (feerate_desc vs priority_mixed vs non_feerate_or_permuted)
    ordering_mode = "insufficient_txs"
    spearman_rho: float | None = None
    if len(feerates) >= 4:
        ranks = np.arange(len(feerates), dtype=float)
        if np.ptp(feerates) <= 1e-9:
            ordering_mode = "uniform_feerate"
            spearman_rho = 0.0
        else:
            # Pure Spearman correlation without scipy dependency
            r_x = np.argsort(np.argsort(ranks)).astype(float)
            order = np.argsort(feerates, kind="mergesort")
            r_y = np.empty(len(feerates), dtype=float)
            i = 0
            while i < len(feerates):
                j = i
                while j + 1 < len(feerates) and abs(feerates[order[j + 1]] - feerates[order[i]]) <= 1e-12:
                    j += 1
                avg_rank = 0.5 * (i + j)
                for k in range(i, j + 1):
                    r_y[order[k]] = avg_rank
                i = j + 1
            dx = r_x - float(np.mean(r_x))
            dy = r_y - float(np.mean(r_y))
            denom = float(math.sqrt(float(np.sum(dx * dx)) * float(np.sum(dy * dy))))
            rho = float(np.sum(dx * dy) / denom) if denom > 0 else 0.0
            spearman_rho = round(rho, 4)

            # Check Bitcoin Core 0.3.20-0.12 priority-area signature (zero/low fee txs at front, fee-sorted tail)
            front_zero = sum(1 for fr in feerates[: min(4, len(feerates) // 2)] if fr <= 0.05)
            tail = feerates[front_zero:]
            if rho <= -0.72:
                ordering_mode = "feerate_desc"
            elif front_zero >= 1 and len(tail) >= 3 and tail[0] >= tail[-1] and max(tail) > 0.5:
                ordering_mode = "priority_mixed"
            elif rho > -0.35:
                ordering_mode = "non_feerate_or_permuted"
            else:
                ordering_mode = "feerate_noisy"

    # Fee-claim status (catches custom solo miners that under-claim subsidy or forfeit tx fees)
    fee_claim_status = "unknown"
    if coinbase_payout_sats > 0 and subsidy > 0:
        if coinbase_payout_sats < subsidy:
            fee_claim_status = "underpaid_below_subsidy"
        elif sampled_fee_sum > 0 and coinbase_payout_sats < subsidy + sampled_fee_sum:
            fee_claim_status = "forfeited_tx_fees"
        elif coinbase_payout_sats == subsidy:
            fee_claim_status = "exact_subsidy_only"
        else:
            fee_claim_status = "subsidy_plus_fees"

    positive_rates = [fr for fr in feerates if fr > 0]
    return {
        "sampled_non_cb_txs": len(non_cb),
        "soft_cap_tier": soft_cap_tier,
        "ordering_mode": ordering_mode,
        "feerate_spearman_rho": spearman_rho,
        "zero_fee_tx_count": zero_fee_cnt,
        "includes_zero_fee": zero_fee_cnt > 0,
        "min_positive_feerate_sat_vb": round(min(positive_rates), 3) if positive_rates else 0.0,
        "median_feerate_sat_vb": round(float(np.median(feerates)), 3) if feerates else 0.0,
        "has_op_return_tx": has_op_return,
        "has_bare_multisig_tx": has_bare_multisig,
        "fee_claim_status": fee_claim_status,
        "expected_subsidy_sats": subsidy,
        "coinbase_payout_sats": coinbase_payout_sats,
    }


def is_patoshi_lsb(nonce: int) -> bool:
    """Return True if nonce LSB falls inside the Patoshi restricted byte set [0..9] U [19..58]."""
    lsb = nonce & 0xFF
    return (0 <= lsb <= 9) or (19 <= lsb <= 58)


def patoshi_lsb_subband(nonce: int) -> str:
    """Classify a nonce's LSB into the OrganOfCorti/TechMiX Patoshi subbands or gap/outside."""
    lsb = nonce & 0xFF
    if 0 <= lsb <= 9:
        return "B0 (0..9)"
    if 10 <= lsb <= 18:
        return "GAP (10..18)"
    if 19 <= lsb <= 28:
        return "B1 (19..28)"
    if 29 <= lsb <= 38:
        return "B2 (29..38)"
    if 39 <= lsb <= 48:
        return "B3 (39..48)"
    if 49 <= lsb <= 58:
        return "B4 (49..58)"
    return "OUT (59..255)"


def extract_version_rolling(version: int) -> dict[str, int]:
    """Decompose block header version into base version, BIP320 bits, and non-BIP320 bits."""
    if version >= 0x20000000:
        base = 0x20000000
        rolled_bits = version & ~0x20000000
        bip320_bits = version & 0x1FFFE000
        non_bip320_bits = rolled_bits & ~0x1FFFE000
    else:
        base = version
        rolled_bits = 0
        bip320_bits = 0
        non_bip320_bits = 0

    return {
        "base": base,
        "rolled_bits": rolled_bits,
        "bip320_bits": bip320_bits,
        "non_bip320_bits": non_bip320_bits,
    }


def _trailing_zeros(value: int) -> int:
    """Count trailing base-10 zeros of a positive integer (satoshi rounding precision)."""
    if value <= 0:
        return 0
    tz = 0
    while value % 10 == 0:
        value //= 10
        tz += 1
    return tz


def classify_scriptpubkey_hex(sp_hex: str) -> str:
    """Infer standard Bitcoin output script type from serialized scriptPubKey hex."""
    hx = (sp_hex or "").strip().lower()
    if not hx:
        return "unknown"
    if hx.startswith("6a"):
        return "op_return"
    if len(hx) == 50 and hx.startswith("76a914") and hx.endswith("88ac"):
        return "p2pkh"
    if len(hx) == 46 and hx.startswith("a914") and hx.endswith("87"):
        return "p2sh"
    if (len(hx) == 134 and hx.startswith("41") and hx.endswith("ac")) or (
        len(hx) == 70 and hx.startswith("21") and hx.endswith("ac")
    ):
        return "p2pk"
    if len(hx) == 44 and hx.startswith("0014"):
        return "v0_p2wpkh"
    if len(hx) == 68 and hx.startswith("0020"):
        return "v0_p2wsh"
    if len(hx) == 68 and hx.startswith("5120"):
        return "v1_p2tr"
    return "unknown"


def detect_guarded_change_output(
    tx: TxRecord,
    known_addr_tx_counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Identify a 2-output transaction's change output using precision-guarded voting and abstention."""
    spendable = [
        (idx, out)
        for idx, out in enumerate(tx.outputs)
        if out.scriptpubkey_type != "op_return" and not out.scriptpubkey_hex.lower().startswith("6a")
    ]
    if tx.is_coinbase:
        return {
            "change_index": None,
            "change_pos_01": None,
            "change_address": None,
            "is_single_output_sweep": False,
            "sweep_index": None,
            "sweep_address": None,
            "votes": {},
            "confidence": "low",
            "reason": "coinbase",
        }
    if len(spendable) == 1:
        s_idx, s_out = spendable[0]
        return {
            "change_index": None,
            "change_pos_01": None,
            "change_address": None,
            "is_single_output_sweep": True,
            "sweep_index": s_idx,
            "sweep_address": s_out.address,
            "sweep_value": s_out.value,
            "votes": {},
            "confidence": "high",
            "reason": "single_output_sweep",
        }

    in_addrs = {inp.address for inp in tx.inputs if inp.address}
    val_counts = Counter(out.value for _, out in spendable if out.value > 0)
    if len(in_addrs) >= 10 and val_counts and max(val_counts.values()) >= 3:
        return {
            "change_index": None,
            "change_pos_01": None,
            "change_address": None,
            "is_single_output_sweep": False,
            "sweep_index": None,
            "sweep_address": None,
            "votes": {},
            "confidence": "low",
            "reason": "coinjoin",
        }

    if len(spendable) != 2:
        return {
            "change_index": None,
            "change_pos_01": None,
            "change_address": None,
            "is_single_output_sweep": False,
            "sweep_index": None,
            "sweep_address": None,
            "votes": {},
            "confidence": "low",
            "reason": "multi_output_not_2",
        }

    (idx0, o0), (idx1, o1) = spendable[0], spendable[1]
    if o0.value == o1.value or o0.value < 546 or o1.value < 546:
        return {
            "change_index": None,
            "change_pos_01": None,
            "change_address": None,
            "is_single_output_sweep": False,
            "sweep_index": None,
            "sweep_address": None,
            "votes": {},
            "confidence": "low",
            "reason": "equal_or_dust",
        }

    votes: dict[str, int] = {}

    # H1: Direct self-address reuse
    reuse0 = bool(o0.address and o0.address in in_addrs)
    reuse1 = bool(o1.address and o1.address in in_addrs)
    if reuse0 != reuse1:
        votes["address_reuse_self"] = 0 if reuse0 else 1

    # H2: Optimal change (multi-input transactions without unnecessary inputs)
    if len(tx.inputs) >= 2 and all(inp.value > 0 for inp in tx.inputs):
        min_in = min(inp.value for inp in tx.inputs)
        opt0 = o0.value < min_in
        opt1 = o1.value < min_in
        if opt0 != opt1:
            votes["optimal_change"] = 0 if opt0 else 1

    # H3: Power-of-ten rounding asymmetry (cleanly abstains when both are round BTC values)
    tz0 = _trailing_zeros(o0.value)
    tz1 = _trailing_zeros(o1.value)
    if tz0 >= 5 and tz1 <= 3 and (tz0 - tz1) >= 3:
        votes["power_of_ten"] = 1
    elif tz1 >= 5 and tz0 <= 3 and (tz1 - tz0) >= 3:
        votes["power_of_ten"] = 0

    # H4: Satoshi-safe script-type preservation (explicitly exempts raw P2PK -> P2PKH coinbase spends)
    def _norm_sp(s: str) -> str:
        return s.replace("v0_", "").replace("v1_", "")

    t0 = _norm_sp(o0.scriptpubkey_type if o0.scriptpubkey_type not in ("", "unknown") else classify_scriptpubkey_hex(o0.scriptpubkey_hex))
    t1 = _norm_sp(o1.scriptpubkey_type if o1.scriptpubkey_type not in ("", "unknown") else classify_scriptpubkey_hex(o1.scriptpubkey_hex))
    in_types = {
        _norm_sp(inp.prev_scriptpubkey_type)
        for inp in tx.inputs
        if inp.prev_scriptpubkey_type and inp.prev_scriptpubkey_type != "unknown"
    }
    if len(in_types) == 1:
        t_in = next(iter(in_types))
        if t_in != "p2pk" and t0 != "unknown" and t1 != "unknown" and t0 != t1:
            if (t0 == t_in) != (t1 == t_in):
                votes["script_type_match"] = 0 if (t0 == t_in) else 1

    # H5: Fresh change address vs active merchant/deposit destination
    if known_addr_tx_counts and o0.address and o1.address:
        if o0.address in known_addr_tx_counts and o1.address in known_addr_tx_counts:
            c0 = known_addr_tx_counts[o0.address]
            c1 = known_addr_tx_counts[o1.address]
            if c0 <= 2 and c1 >= 10:
                votes["fresh_address"] = 0
            elif c1 <= 2 and c0 >= 10:
                votes["fresh_address"] = 1

    change_pos: int | None = None
    conf = "low"
    reason = "abstained_insufficient_or_conflicting"
    if "address_reuse_self" in votes:
        change_pos = votes["address_reuse_self"]
        conf = "high"
        reason = "address_reuse_self"
    else:
        v0 = sum(1 for v in votes.values() if v == 0)
        v1 = sum(1 for v in votes.values() if v == 1)
        if v0 >= 2 and v1 == 0:
            change_pos = 0
            conf = "medium"
            reason = "consensus_change"
        elif v1 >= 2 and v0 == 0:
            change_pos = 1
            conf = "medium"
            reason = "consensus_change"

    if change_pos is None:
        return {
            "change_index": None,
            "change_pos_01": None,
            "change_address": None,
            "is_single_output_sweep": False,
            "sweep_index": None,
            "sweep_address": None,
            "votes": votes,
            "confidence": conf,
            "reason": reason,
        }

    c_idx, c_out = spendable[change_pos]
    return {
        "change_index": c_idx,
        "change_pos_01": change_pos,
        "change_address": c_out.address,
        "change_value": c_out.value,
        "is_single_output_sweep": False,
        "sweep_index": None,
        "sweep_address": None,
        "votes": votes,
        "confidence": conf,
        "reason": reason,
    }


def extract_tx_fingerprint(txs: list[TxRecord], wallet_addr: str) -> dict[str, Any]:
    """Summarize wallet spending habits, guarded change placement, pubkey format, and fees."""
    outgoing = [
        tx for tx in txs if not tx.is_coinbase and any(inp.address == wallet_addr for inp in tx.inputs)
    ]
    incoming = [tx for tx in txs if any(out.address == wallet_addr for out in tx.outputs)]

    versions = Counter(tx.version for tx in outgoing)
    rbf_count = 0
    anti_fee_sniping = 0
    zero_locktime = 0
    bip69_candidates = 0
    bip69_matches = 0
    utc_hours = [0] * 24

    zero_fee_count = 0
    legacy_fixed_fee_count = 0
    fee_rates: list[float] = []
    change_first = 0
    change_last = 0
    two_out_count = 0
    round_pay_count = 0
    uncompressed_pk = 0
    compressed_pk = 0
    outgoing_timestamps: list[int] = []

    for tx in outgoing:
        if any(inp.sequence < 0xFFFFFFFE for inp in tx.inputs):
            rbf_count += 1
        if tx.locktime == 0:
            zero_locktime += 1
        elif tx.block_height is not None and 0 < (tx.block_height - tx.locktime) <= 100:
            anti_fee_sniping += 1
        elif tx.block_height is not None and tx.locktime == tx.block_height:
            anti_fee_sniping += 1

        if len(tx.inputs) > 1 or len(tx.outputs) > 1:
            has_hex_txids = all(len(inp.txid) == 64 for inp in tx.inputs)
            if has_hex_txids or len(tx.inputs) <= 1:
                bip69_candidates += 1
                in_keys = [(inp.txid, inp.vout) for inp in tx.inputs]
                out_keys = [(out.value, out.scriptpubkey_hex) for out in tx.outputs]
                if in_keys == sorted(in_keys) and out_keys == sorted(out_keys):
                    bip69_matches += 1

        if tx.block_time:
            hour = datetime.fromtimestamp(tx.block_time, tz=timezone.utc).hour
            utc_hours[hour] += 1
            if tx.confirmed:
                outgoing_timestamps.append(tx.block_time)

        if tx.fee == 0:
            zero_fee_count += 1
        elif tx.fee in (50_000, 100_000, 1_000_000):
            legacy_fixed_fee_count += 1
        if tx.weight > 0 or tx.size > 0:
            vbytes = (tx.weight / 4.0) if tx.weight > 0 else float(tx.size)
            if vbytes > 0:
                fee_rates.append(tx.fee / vbytes)

        spendable_outs = [
            o for o in tx.outputs if o.scriptpubkey_type != "op_return" and not o.scriptpubkey_hex.lower().startswith("6a")
        ]
        if len(spendable_outs) == 2:
            two_out_count += 1
            if any(_trailing_zeros(o.value) >= 5 for o in spendable_outs):
                round_pay_count += 1

        chg = detect_guarded_change_output(tx)
        if chg["change_pos_01"] == 0:
            change_first += 1
        elif chg["change_pos_01"] == 1:
            change_last += 1

        for inp in tx.inputs:
            if inp.address == wallet_addr and not inp.is_coinbase:
                sig = parse_der_signature(inp.scriptsig_hex)
                if sig is not None:
                    if sig.get("pubkey_type") == "uncompressed_65b":
                        uncompressed_pk += 1
                    elif sig.get("pubkey_type") == "compressed_33b":
                        compressed_pk += 1

    n_out = len(outgoing)
    n_chg = change_first + change_last
    if n_chg >= 5:
        first_rate = change_first / n_chg
        if first_rate >= 0.90:
            chg_bias = "always_first"
        elif first_rate <= 0.10:
            chg_bias = "always_last"
        elif 0.25 <= first_rate <= 0.75:
            chg_bias = "randomized"
        else:
            chg_bias = "mixed"
    else:
        chg_bias = "insufficient"

    total_pk = uncompressed_pk + compressed_pk
    outgoing_timestamps.sort()
    return {
        "outgoing_count": n_out,
        "incoming_count": len(incoming),
        "versions": dict(versions),
        "rbf_rate": (rbf_count / n_out) if n_out else None,
        "anti_fee_sniping_rate": (anti_fee_sniping / n_out) if n_out else None,
        "zero_locktime_rate": (zero_locktime / n_out) if n_out else None,
        "bip69_rate": (bip69_matches / bip69_candidates) if bip69_candidates else None,
        "utc_hour_hist": utc_hours,
        "zero_fee_rate": round(zero_fee_count / n_out, 4) if n_out else None,
        "legacy_fixed_fee_rate": round(legacy_fixed_fee_count / n_out, 4) if n_out else None,
        "median_fee_sat_vb": round(float(np.median(fee_rates)), 2) if fee_rates else None,
        "guarded_change_count": n_chg,
        "change_index_counts": {"first": change_first, "last": change_last},
        "change_index_bias": chg_bias,
        "round_payment_rate": round(round_pay_count / two_out_count, 4) if two_out_count else None,
        "uncompressed_pubkey_rate": round(uncompressed_pk / total_pk, 4) if total_pk > 0 else None,
        "outgoing_timestamps": outgoing_timestamps,
    }


SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N // 2


def is_dust_or_spam_tx(
    tx: TxRecord,
    target_addr: str,
    dust_threshold_sats: int = 50_000,
) -> bool:
    """Return True if an incoming tx looks like unsolicited dust or multi-recipient tribute spam."""
    if tx.is_coinbase:
        return False
    if any(inp.address == target_addr for inp in tx.inputs):
        return False
    received_sats = sum(out.value for out in tx.outputs if out.address == target_addr)
    if received_sats == 0:
        return False
    if received_sats < dust_threshold_sats:
        return True
    if len(tx.outputs) >= 10 and received_sats < 100_000:
        return True
    return False


def extract_nonce_nibbles(nonce: int) -> dict[str, Any]:
    """Extract 8 little-endian hex nibbles plus Oskarsdottir & Mallett Z/P anomaly flags."""
    le_hex = int(nonce & 0xFFFFFFFF).to_bytes(4, "little").hex()
    nibbles_le = [int(ch, 16) for ch in le_hex]
    first_nibble_le = nibbles_le[0]
    penultimate_nibble_le = nibbles_le[6]
    return {
        "le_hex": le_hex,
        "nibbles_le": nibbles_le,
        "first_nibble_le": first_nibble_le,
        "penultimate_nibble_le": penultimate_nibble_le,
        "is_p_anomaly": first_nibble_le in (0, 1, 2, 3),
        "is_z_anomaly": penultimate_nibble_le == 0,
    }


def parse_der_signature(scriptsig_hex: str) -> dict[str, Any] | None:
    """Parse an ECDSA DER signature (+ sighash byte) from a raw scriptSig hex string."""
    if not scriptsig_hex:
        return None
    try:
        raw = bytes.fromhex(scriptsig_hex)
    except ValueError:
        return None
    tokens, _ = _read_push_tokens(raw)
    for sig_idx, tok in enumerate(tokens):
        if len(tok) < 10 or tok[0] != 0x30:
            continue
        seq_len = tok[1]
        if 2 + seq_len > len(tok) or seq_len < 6:
            continue
        seq = tok[2 : 2 + seq_len]
        if seq[0] != 0x02:
            continue
        r_len = seq[1]
        if r_len == 0 or 2 + r_len + 2 >= len(seq):
            continue
        r_bytes = seq[2 : 2 + r_len]
        s_pos = 2 + r_len
        if seq[s_pos] != 0x02:
            continue
        s_len = seq[s_pos + 1]
        if s_len == 0 or s_pos + 2 + s_len != len(seq):
            continue
        s_bytes = seq[s_pos + 2 : s_pos + 2 + s_len]

        r_val = int.from_bytes(r_bytes, "big")
        s_val = int.from_bytes(s_bytes, "big")
        r_norm = r_bytes.lstrip(b"\x00")
        s_norm = s_bytes.lstrip(b"\x00")
        non_strict_der = (
            (len(r_bytes) > 1 and r_bytes[0] == 0x00 and not (r_bytes[1] & 0x80))
            or (len(s_bytes) > 1 and s_bytes[0] == 0x00 and not (s_bytes[1] & 0x80))
            or (len(tok) != 2 + seq_len + 1)
        )
        sighash_type = tok[2 + seq_len] if len(tok) > 2 + seq_len else None

        pubkey_type = "unknown"
        for sub in tokens[sig_idx + 1 :]:
            if len(sub) == 65 and sub[0] == 0x04:
                pubkey_type = "uncompressed_65b"
                break
            if len(sub) == 33 and sub[0] in (0x02, 0x03):
                pubkey_type = "compressed_33b"
                break
        else:
            if len(tokens) == 1:
                pubkey_type = "p2pk_implicit"

        return {
            "r_hex": r_norm.hex().zfill(64),
            "s_hex": s_norm.hex().zfill(64),
            "der_len": 2 + seq_len,
            "total_sig_len": len(tok),
            "r_len": r_len,
            "s_len": s_len,
            "is_high_s": s_val > SECP256K1_HALF_N,
            "is_high_r": r_len >= 33 or (r_val >= (1 << 255)),
            "sighash_type": sighash_type,
            "non_strict_der": non_strict_der,
            "pubkey_type": pubkey_type,
        }
    return None


def extract_ecdsa_fingerprint(txs: list[TxRecord], wallet_addr: str) -> dict[str, Any]:
    """Summarize ECDSA signing library traits (High-S, Low-R grinding, pubkey format, DER lengths, r values)."""
    parsed_sigs: list[dict[str, Any]] = []
    for tx in txs:
        if tx.is_coinbase:
            continue
        for inp in tx.inputs:
            if inp.address == wallet_addr and not inp.is_coinbase:
                sig = parse_der_signature(inp.scriptsig_hex)
                if sig is not None:
                    parsed_sigs.append(sig)

    n_sigs = len(parsed_sigs)
    if n_sigs == 0:
        return {
            "sig_count": 0,
            "high_s_count": 0,
            "high_s_rate": None,
            "high_r_count": 0,
            "high_r_rate": None,
            "der_lengths": {},
            "unique_r_values": [],
            "signer_profile": "none",
            "uncompressed_pubkey_count": 0,
            "compressed_pubkey_count": 0,
            "p2pk_implicit_count": 0,
            "uncompressed_pubkey_rate": None,
        }

    high_s = sum(1 for s in parsed_sigs if s["is_high_s"])
    high_r = sum(1 for s in parsed_sigs if s["is_high_r"])
    der_lengths = Counter(s["der_len"] for s in parsed_sigs)
    unique_r = sorted({s["r_hex"] for s in parsed_sigs})
    uncomp_cnt = sum(1 for s in parsed_sigs if s.get("pubkey_type") == "uncompressed_65b")
    comp_cnt = sum(1 for s in parsed_sigs if s.get("pubkey_type") == "compressed_33b")
    p2pk_cnt = sum(1 for s in parsed_sigs if s.get("pubkey_type") == "p2pk_implicit")
    pkh_total = uncomp_cnt + comp_cnt

    if high_s > 0:
        profile = "legacy_openssl_high_s"
    elif n_sigs >= 3 and high_r == 0:
        profile = "modern_low_r_grinder"
    elif high_r > 0:
        profile = "standard_low_s_non_grinding"
    else:
        profile = "small_sample_low_s"

    return {
        "sig_count": n_sigs,
        "high_s_count": high_s,
        "high_s_rate": round(high_s / n_sigs, 4),
        "high_r_count": high_r,
        "high_r_rate": round(high_r / n_sigs, 4),
        "der_lengths": dict(der_lengths),
        "unique_r_values": unique_r,
        "signer_profile": profile,
        "uncompressed_pubkey_count": uncomp_cnt,
        "compressed_pubkey_count": comp_cnt,
        "p2pk_implicit_count": p2pk_cnt,
        "uncompressed_pubkey_rate": round(uncomp_cnt / pkh_total, 4) if pkh_total > 0 else None,
    }


def extract_nonce_scan_profile(blocks: list[BlockRecord]) -> dict[str, Any]:
    """Classify 2009-2010 CPU vs ByteReverse/getwork GPU nonce scan bounds and extraNonce turnover."""
    if not blocks:
        return {
            "n_blocks": 0,
            "min_height": None,
            "max_height": None,
            "median_difficulty": None,
            "msb_lt16_count": 0,
            "msb_lt16_rate": 0.0,
            "p_msb_lt16": 1.0,
            "lsb_lt16_count": 0,
            "lsb_lt16_rate": 0.0,
            "p_lsb_lt16": 1.0,
            "msb_ge240_count": 0,
            "msb_ge240_rate": 0.0,
            "p_msb_ge240": 1.0,
            "split_half_count": 0,
            "split_upper_hits": 0,
            "split_half_rate": 0.0,
            "p_split_half": 1.0,
            "patoshi_lsb_rate": 0.0,
            "patoshi_gap_hits": 0,
            "median_nonce_frac": None,
            "turnover_per_sec": None,
            "implied_mhs": None,
            "max_extra_nonce_bytes": 0,
            "hardware_tier": "none",
            "scan_mode": "none",
        }

    ordered = sorted(blocks, key=lambda b: b.height)
    n = len(ordered)
    min_h = ordered[0].height
    max_h = ordered[-1].height
    med_diff = float(np.median([b.difficulty for b in ordered]))

    msbs = [(b.nonce >> 24) & 0xFF for b in ordered]
    lsbs = [b.nonce & 0xFF for b in ordered]

    msb_lt16 = sum(1 for m in msbs if m < 16)
    lsb_lt16 = sum(1 for l in lsbs if l < 16)
    msb_ge240 = sum(1 for m in msbs if m >= 240)
    split_upper = sum(1 for m in msbs if 128 <= m < 144)
    split_half = msb_lt16 + split_upper
    pat_hits = sum(1 for b in ordered if is_patoshi_lsb(b.nonce))
    gap_hits = sum(1 for l in lsbs if 10 <= l <= 18)

    p_msb_lt16 = float(stats.binom.sf(msb_lt16 - 1, n, 1.0 / 16.0)) if msb_lt16 > 0 else 1.0
    p_lsb_lt16 = float(stats.binom.sf(lsb_lt16 - 1, n, 1.0 / 16.0)) if lsb_lt16 > 0 else 1.0
    p_msb_ge240 = float(stats.binom.sf(msb_ge240 - 1, n, 1.0 / 16.0)) if msb_ge240 > 0 else 1.0
    p_split_half = float(stats.binom.sf(split_half - 1, n, 2.0 / 16.0)) if split_half > 0 else 1.0

    msb_lt16_rate = msb_lt16 / n
    lsb_lt16_rate = lsb_lt16 / n
    msb_ge240_rate = msb_ge240 / n
    split_half_rate = split_half / n
    pat_rate = pat_hits / n
    med_nonce_frac = float(np.median([b.nonce / 4294967296.0 for b in ordered]))

    # Intra-wallet monotonic pre-BIP34 extraNonce turnover rate (delta_en / delta_t)
    pre = [
        b
        for b in ordered
        if b.height < BIP34_ACTIVATION_HEIGHT and b.coinbase.extra_nonce_int is not None
    ]
    rates: list[float] = []
    en_reversals = 0
    for b1, b2 in zip(pre, pre[1:]):
        dt = b2.timestamp - b1.timestamp
        den = (b2.coinbase.extra_nonce_int or 0) - (b1.coinbase.extra_nonce_int or 0)
        if den < 0:
            en_reversals += 1
        elif 60 <= dt <= 14 * 86_400:
            rates.append(den / float(dt))

    turnover_per_sec = float(np.median(rates)) if rates else None
    implied_mhs = (turnover_per_sec * (2**32) / 1e6) if turnover_per_sec is not None else None
    max_en_bytes = max((b.coinbase.extra_nonce_len for b in ordered), default=0)

    if min_h >= BIP34_ACTIVATION_HEIGHT or med_diff >= 100_000.0 or any(b.coinbase.detected_pool for b in ordered):
        tier, mode = "modern_asic_or_pool", "modern_pool_or_asic"
    elif max_h <= 54_316 and pat_rate >= 0.80 and gap_hits == 0 and (n >= 2 or pat_rate == 1.0):
        tier, mode = "patoshi_custom_cpu", "patoshi_lsb_restricted"
    elif n >= 4 and lsb_lt16_rate >= 0.22 and p_lsb_lt16 < 0.01 and (max_h > 54_316 or gap_hits > 0):
        tier, mode = "early_gpu_bytereverse", "bytereverse_lsb_low"
    elif n >= 4 and msb_ge240_rate >= 0.25 and p_msb_ge240 < 0.01:
        tier, mode = "reverse_scan_miner", "downward_msb_high"
    elif n >= 4 and split_half_rate >= 0.45 and p_split_half < 0.01 and split_upper >= 2:
        tier, mode = "multithread_split_range", "split_half_msb"
    elif n >= 4 and msb_lt16_rate >= 0.35 and p_msb_lt16 < 0.01:
        tier, mode = "stock_cpu_host_le", "host_le_msb_low"
    elif implied_mhs is not None and implied_mhs >= 350.0 and en_reversals == 0 and len(rates) >= 2:
        tier, mode = "multi_gpu_farm", "rapid_gpu_turnover"
    elif implied_mhs is not None and implied_mhs >= 25.0 and en_reversals == 0:
        tier, mode = "early_gpu_fast", "gpu_turnover"
    elif implied_mhs is not None and implied_mhs < 15.0 and max_h < 75_000:
        tier, mode = "stock_cpu_host_le", "slow_cpu_turnover"
    else:
        tier, mode = "uniform_or_small_sample", "uniform_or_insufficient"

    return {
        "n_blocks": n,
        "min_height": min_h,
        "max_height": max_h,
        "median_difficulty": round(med_diff, 4),
        "msb_lt16_count": msb_lt16,
        "msb_lt16_rate": round(msb_lt16_rate, 4),
        "p_msb_lt16": round(p_msb_lt16, 8),
        "lsb_lt16_count": lsb_lt16,
        "lsb_lt16_rate": round(lsb_lt16_rate, 4),
        "p_lsb_lt16": round(p_lsb_lt16, 8),
        "msb_ge240_count": msb_ge240,
        "msb_ge240_rate": round(msb_ge240_rate, 4),
        "p_msb_ge240": round(p_msb_ge240, 8),
        "split_half_count": split_half,
        "split_upper_hits": split_upper,
        "split_half_rate": round(split_half_rate, 4),
        "p_split_half": round(p_split_half, 8),
        "patoshi_lsb_rate": round(pat_rate, 4),
        "patoshi_gap_hits": gap_hits,
        "median_nonce_frac": round(med_nonce_frac, 4),
        "turnover_per_sec": round(turnover_per_sec, 6) if turnover_per_sec is not None else None,
        "implied_mhs": round(implied_mhs, 3) if implied_mhs is not None else None,
        "max_extra_nonce_bytes": max_en_bytes,
        "hardware_tier": tier,
        "scan_mode": mode,
    }


def extract_extranonce_restart_timestamps(blocks: list[BlockRecord]) -> list[int]:
    """Detect client restart/reboot timestamps where pre-BIP34 extraNonce drops back near 1."""
    pre = sorted(
        (b for b in blocks if b.height < BIP34_ACTIVATION_HEIGHT and b.coinbase.extra_nonce_int is not None),
        key=lambda b: b.height,
    )
    restarts: list[int] = []
    for prev_b, cur_b in zip(pre, pre[1:]):
        if (prev_b.coinbase.extra_nonce_int or 0) > 20 and (cur_b.coinbase.extra_nonce_int or 0) <= 10:
            restarts.append(cur_b.timestamp)
    return restarts


def _best_circular_quiet_window(frac_hours: list[float], window_hours: int) -> tuple[int, int]:
    """Find starting UTC hour maximizing quiescence across all 24 midnight-wrapping windows."""
    n = len(frac_hours)
    if n == 0:
        return 0, 0
    counts = [sum(1 for h in frac_hours if ((h - h0) % 24.0) < window_hours) for h0 in range(24)]
    k_min = min(counts)
    doubled = counts + counts
    best_a, best_b, best_len = 0, 0, 0
    cur_a: int | None = None
    for idx, val in enumerate(doubled):
        if val == k_min:
            if cur_a is None:
                cur_a = idx
            cur_len = min(24, idx - cur_a + 1)
            if cur_len > best_len:
                best_len = cur_len
                best_a = cur_a
                best_b = min(idx, cur_a + 23)
        else:
            cur_a = None
    mid_start = ((best_a + best_b) // 2) % 24
    return mid_start, k_min


def extract_circadian_profile(timestamps: list[int], seed: int = 42) -> dict[str, Any]:
    """Compute finite-sample Rayleigh uniformity, sliding sleep-window scan, and Satoshi UTC gap."""
    n = len(timestamps)
    if n == 0:
        return {
            "n": 0,
            "mean_utc_hour": None,
            "resultant_r_bar": None,
            "p_rayleigh": None,
            "sleep_6h_start_utc": None,
            "sleep_6h_count": 0,
            "sleep_6h_frac": None,
            "sleep_6h_binom_p": None,
            "p_sleep_scan_6h": None,
            "sleep_8h_start_utc": None,
            "sleep_8h_count": 0,
            "satoshi_05_11_count": 0,
            "satoshi_05_11_frac": None,
            "satoshi_05_11_binom_p": None,
            "dst_shift_hours": None,
        }

    frac_hours = [(ts % 86_400) / 3600.0 for ts in timestamps]
    thetas = [2.0 * math.pi * h / 24.0 for h in frac_hours]
    c_sum = sum(math.cos(t) for t in thetas)
    s_sum = sum(math.sin(t) for t in thetas)
    r_n = math.hypot(c_sum, s_sum)
    r_bar = r_n / n
    mean_utc = (math.atan2(s_sum, c_sum) % (2.0 * math.pi)) * (24.0 / (2.0 * math.pi))

    p_rayleigh: float | None = None
    if n >= 2:
        rad = max(0.0, 1.0 + 4.0 * n + 4.0 * (n * n - r_n * r_n))
        p_rayleigh = min(1.0, max(0.0, math.exp(math.sqrt(rad) - (1.0 + 2.0 * n))))

    s6_start, s6_cnt = _best_circular_quiet_window(frac_hours, 6)
    s8_start, s8_cnt = _best_circular_quiet_window(frac_hours, 8)
    s6_binom_p = float(stats.binom.cdf(s6_cnt, n, 0.25))

    p_scan_6h: float | None = None
    if n >= 8:
        n_perm = 1000
        rng = np.random.default_rng(seed)
        rand_bins = rng.integers(0, 24, size=(n_perm, n))
        hist = np.zeros((n_perm, 24), dtype=np.int32)
        np.add.at(hist, (np.arange(n_perm)[:, None], rand_bins), 1)
        ext = np.concatenate([hist, hist[:, :5]], axis=1)
        rolling_6 = sum(ext[:, k : k + 24] for k in range(6))
        min_counts = rolling_6.min(axis=1)
        p_scan_6h = float((int(np.sum(min_counts <= s6_cnt)) + 1) / (n_perm + 1))

    sat_cnt = sum(1 for h in frac_hours if 5.0 <= h < 11.0)
    sat_binom_p = float(stats.binom.cdf(sat_cnt, n, 0.25)) if n >= 6 else None

    summer_thetas: list[float] = []
    winter_thetas: list[float] = []
    for ts, th in zip(timestamps, thetas):
        m = datetime.fromtimestamp(ts, tz=timezone.utc).month
        if 4 <= m <= 10:
            summer_thetas.append(th)
        else:
            winter_thetas.append(th)
    dst_shift: float | None = None
    if len(summer_thetas) >= 6 and len(winter_thetas) >= 6:
        mu_s = (math.atan2(sum(math.sin(t) for t in summer_thetas), sum(math.cos(t) for t in summer_thetas)) % (2.0 * math.pi)) * (24.0 / (2.0 * math.pi))
        mu_w = (math.atan2(sum(math.sin(t) for t in winter_thetas), sum(math.cos(t) for t in winter_thetas)) % (2.0 * math.pi)) * (24.0 / (2.0 * math.pi))
        dst_shift = round(((mu_s - mu_w + 12.0) % 24.0) - 12.0, 2)

    return {
        "n": n,
        "mean_utc_hour": round(mean_utc, 2),
        "resultant_r_bar": round(r_bar, 4),
        "p_rayleigh": round(p_rayleigh, 6) if p_rayleigh is not None else None,
        "sleep_6h_start_utc": s6_start,
        "sleep_6h_count": s6_cnt,
        "sleep_6h_frac": round(s6_cnt / n, 4),
        "sleep_6h_binom_p": round(s6_binom_p, 6),
        "p_sleep_scan_6h": round(p_scan_6h, 6) if p_scan_6h is not None else None,
        "sleep_8h_start_utc": s8_start,
        "sleep_8h_count": s8_cnt,
        "satoshi_05_11_count": sat_cnt,
        "satoshi_05_11_frac": round(sat_cnt / n, 4),
        "satoshi_05_11_binom_p": round(sat_binom_p, 6) if sat_binom_p is not None else None,
        "dst_shift_hours": dst_shift,
    }


def compute_two_sided_clock_residual(
    block: BlockRecord,
    neighbor_ts_by_height: dict[int, int] | None = None,
) -> dict[str, Any]:
    """
    Estimate a block's local PC clock offset against surrounding blocks (h-1..h+1 or h-5..h+5).

    Cancels the ~55-minute one-sided lag of Median Time Past and explicitly detects
    two-sided fast-clock spikes (t[h+1] < t[h]) and slow-clock dips (t[h] < t[h-1]).
    """
    h = block.height
    nmap = neighbor_ts_by_height or {}
    prev_ts = block.prev_block_timestamp if block.prev_block_timestamp is not None else nmap.get(h - 1)
    next_ts = block.next_block_timestamp if block.next_block_timestamp is not None else nmap.get(h + 1)

    before_pts = [(nh - h, float(nmap[nh])) for nh in range(h - 5, h) if nh in nmap]
    after_pts = [(nh - h, float(nmap[nh])) for nh in range(h + 1, h + 6) if nh in nmap]

    baseline: float | None = None
    bracket_kind = "none"
    if len(before_pts) >= 2 and len(after_pts) >= 2:
        pts = before_pts + after_pts
        xs = np.array([p[0] for p in pts], dtype=float)
        ys = np.array([p[1] for p in pts], dtype=float)
        try:
            res = stats.theilslopes(ys, xs)
            baseline = float(res.intercept)
        except Exception:
            slope, intercept = np.polyfit(xs, ys, 1)
            baseline = float(intercept)
        bracket_kind = f"wide_{len(pts)}"
    elif prev_ts is not None and next_ts is not None:
        baseline = 0.5 * (float(prev_ts) + float(next_ts))
        bracket_kind = "immediate_pair"

    residual = (float(block.timestamp) - baseline) if baseline is not None else None
    next_rev = (int(block.timestamp) - int(next_ts)) if next_ts is not None else None
    prev_rev = (int(prev_ts) - int(block.timestamp)) if prev_ts is not None else None

    is_fast_spike = bool(residual is not None and residual >= 600.0 and next_rev is not None and next_rev > 0)
    is_slow_dip = bool(residual is not None and residual <= -600.0 and prev_rev is not None and prev_rev > 0)
    outlier_confirmed = is_fast_spike or is_slow_dip

    if residual is None:
        clock_class = "no_two_sided_bracket"
    elif is_fast_spike:
        clock_class = "fast_outlier_spike"
    elif is_slow_dip:
        clock_class = "slow_outlier_dip"
    elif residual >= 600.0:
        clock_class = "fast_residual_only"
    elif residual <= -600.0:
        clock_class = "slow_residual_only"
    elif abs(residual) < 360.0:
        clock_class = "normal_synced"
    else:
        clock_class = "mild_offset"

    return {
        "height": h,
        "residual_sec": round(residual, 1) if residual is not None else None,
        "bracket_kind": bracket_kind,
        "prev_reversal_sec": prev_rev,
        "next_reversal_sec": next_rev,
        "is_fast_spike": is_fast_spike,
        "is_slow_dip": is_slow_dip,
        "outlier_confirmed": outlier_confirmed,
        "clock_class": clock_class,
    }


def fit_clock_drift_ppm(
    blocks: list[BlockRecord],
    neighbor_ts_by_height: dict[int, int] | None = None,
) -> dict[str, Any]:
    """
    Fit a robust Theil-Sen RTC clock offset + crystal drift rate (ppm) across a multi-block track.

    Only marks `significant_clock_signal=True` when the unsynced offset (>=300s) or monotonic
    crystal drift (>=20 ppm with non-zero confidence interval) clearly exceeds Poisson noise.
    """
    pts: list[tuple[int, float]] = []
    confirmed_spikes = 0
    for blk in sorted(blocks, key=lambda b: b.height):
        info = compute_two_sided_clock_residual(blk, neighbor_ts_by_height)
        if info["residual_sec"] is not None:
            pts.append((blk.timestamp, float(info["residual_sec"])))
            if info["outlier_confirmed"]:
                confirmed_spikes += 1

    if not pts:
        return {
            "n_bracketed": 0,
            "t0": None,
            "span_days": 0.0,
            "median_residual_sec": None,
            "mad_sec": None,
            "intercept_sec": None,
            "drift_ppm": None,
            "confirmed_outlier_spikes": 0,
            "significant_clock_signal": False,
        }

    ys = np.array([p[1] for p in pts], dtype=float)
    ts = np.array([p[0] for p in pts], dtype=float)
    med_r = float(np.median(ys))
    t0 = int(ts[0])
    span_sec = float(ts[-1] - ts[0])
    span_days = span_sec / 86_400.0

    intercept_sec: float | None = med_r
    drift_ppm: float | None = None
    mad_sec = float(np.median(np.abs(ys - med_r)))
    significant = False

    if len(pts) >= 6 and span_sec >= 2.0 * 86_400.0:
        xs = ts - float(t0)
        try:
            res = stats.theilslopes(ys, xs, alpha=0.90)
            slope = float(res.slope)
            intercept_sec = float(res.intercept)
            lo_s = float(res.low_slope)
            hi_s = float(res.high_slope)
            preds = intercept_sec + slope * xs
            mad_sec = float(np.median(np.abs(ys - preds)))
            raw_ppm = slope * 1e6
            if abs(raw_ppm) <= 2000.0:
                drift_ppm = round(raw_ppm, 2)
                ci_nonzero = (lo_s > 0 and hi_s > 0) or (lo_s < 0 and hi_s < 0)
                if abs(raw_ppm) >= 20.0 and ci_nonzero and mad_sec <= 240.0:
                    significant = True
        except Exception:
            drift_ppm = None

    if abs(med_r) >= 300.0 and mad_sec <= max(240.0, 0.45 * abs(med_r)):
        significant = True

    return {
        "n_bracketed": len(pts),
        "t0": t0,
        "span_days": round(span_days, 2),
        "median_residual_sec": round(med_r, 1),
        "mad_sec": round(mad_sec, 1),
        "intercept_sec": round(intercept_sec, 1) if intercept_sec is not None else None,
        "drift_ppm": drift_ppm,
        "confirmed_outlier_spikes": confirmed_spikes,
        "significant_clock_signal": significant,
    }
