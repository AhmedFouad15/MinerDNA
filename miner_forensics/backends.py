"""Pluggable Electrum, Bitcoin Core RPC, Bitcoin script helpers, and per-host rate limiter."""

from __future__ import annotations

import hashlib
import json
import socket
import ssl
import struct
import threading
import time
from typing import Any, Callable
from urllib.parse import unquote, urlparse, urlunparse

import requests

from miner_forensics.extractor import classify_scriptpubkey_hex
from miner_forensics.models import TxInput, TxOutput, TxRecord

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_MAP = {ch: idx for idx, ch in enumerate(_BECH32_CHARSET)}
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
DEFAULT_HOST_BUDGETS: dict[str, tuple[float, float]] = {
    "blockchain.info": (1.5, 6.0),
    "api.whatsonchain.com": (2.0, 6.0),
    "api.blockchain.info": (3.0, 8.0),
    "blockstream.info": (5.0, 10.0),
    "mempool.space": (5.0, 10.0),
}


def _pure_ripemd160(data: bytes) -> bytes:
    """Pure-Python RIPEMD-160 fallback for environments where OpenSSL disables ripemd160."""
    def _rol(x: int, n: int) -> int:
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    def _f(j: int, x: int, y: int, z: int) -> int:
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | (~x & z)
        if j < 48:
            return (x | ~y) ^ z
        if j < 64:
            return (x & z) | (y & ~z)
        return x ^ (y | ~z)

    r_l = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
        3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
        1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
        4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
    ]
    r_r = [
        5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
        6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
        15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
        8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
        12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
    ]
    s_l = [
        11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
        7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
        11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
        11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
        9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
    ]
    s_r = [
        8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
        9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
        9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
        15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
        8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
    ]
    k_l = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    k_r = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]

    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0)
    padded.extend(bit_len.to_bytes(8, "little"))

    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    for off in range(0, len(padded), 64):
        x = struct.unpack_from("<16I", padded, off)
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            rnd = j // 16
            t = (_rol((al + _f(j, bl, cl, dl) + x[r_l[j]] + k_l[rnd]) & 0xFFFFFFFF, s_l[j]) + el) & 0xFFFFFFFF
            al, bl, cl, dl, el = el, t, bl, _rol(cl, 10), dl
            tr = (_rol((ar + _f(79 - j, br, cr, dr) + x[r_r[j]] + k_r[rnd]) & 0xFFFFFFFF, s_r[j]) + er) & 0xFFFFFFFF
            ar, br, cr, dr, er = er, tr, br, _rol(cr, 10), dr
        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


def _ripemd160(data: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", data).digest()
    except (ValueError, TypeError):
        return _pure_ripemd160(data)


def hash160(data: bytes) -> bytes:
    """Compute Bitcoin HASH160 = RIPEMD160(SHA256(data))."""
    return _ripemd160(hashlib.sha256(data).digest())


def encode_base58check(version_byte: int, payload: bytes) -> str:
    """Encode version byte + payload bytes into a canonical Base58Check address string."""
    full = bytes([version_byte]) + payload
    raw = full + double_sha256(full)[:4]
    num = int.from_bytes(raw, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_BASE58_ALPHABET[rem])
    for b in raw:
        if b == 0:
            chars.append("1")
        else:
            break
    return "".join(reversed(chars))


def derive_p2pk_address(scriptpubkey_hex: str) -> str | None:
    """Derive canonical mainnet 1... Base58 address from raw uncompressed/compressed P2PK scriptPubKey."""
    if not scriptpubkey_hex:
        return None
    s = scriptpubkey_hex.strip().lower()
    if not s.endswith("ac"):
        return None
    if len(s) == 134 and s.startswith("41") and s[2:4] == "04":
        pub_hex = s[2:132]
    elif len(s) == 70 and s.startswith("21") and s[2:4] in ("02", "03"):
        pub_hex = s[2:68]
    else:
        return None
    try:
        pub_bytes = bytes.fromhex(pub_hex)
    except ValueError:
        return None
    return encode_base58check(0x00, hash160(pub_bytes))


def double_sha256(data: bytes) -> bytes:
    """Compute Bitcoin standard double-SHA256 digest."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def decode_base58check(addr: str) -> tuple[int, bytes]:
    """Decode a Base58Check Bitcoin address into (version_byte, hash_bytes)."""
    num = 0
    for ch in addr:
        if ch not in _BASE58_MAP:
            raise ValueError(f"Invalid Base58 character {ch!r} in address {addr!r}")
        num = num * 58 + _BASE58_MAP[ch]

    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    leading_zeros = len(addr) - len(addr.lstrip("1"))
    decoded = b"\x00" * leading_zeros + raw
    if len(decoded) != 25:
        raise ValueError(f"Invalid Base58Check length ({len(decoded)} bytes) for {addr!r}")

    payload, checksum = decoded[:-4], decoded[-4:]
    if double_sha256(payload)[:4] != checksum:
        raise ValueError(f"Invalid Base58Check checksum for {addr!r}")
    return payload[0], payload[1:]


def _bech32_polymod(values: list[int]) -> int:
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convert_bits(data: list[int], from_bits: int, to_bits: int, pad: bool = True) -> list[int] | None:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << to_bits) - 1
    max_acc = (1 << (from_bits + to_bits - 1)) - 1
    for value in data:
        if value < 0 or (value >> from_bits):
            return None
        acc = ((acc << from_bits) | value) & max_acc
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (to_bits - bits)) & maxv)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & maxv):
        return None
    return ret


def decode_segwit_address(addr: str) -> tuple[int, bytes]:
    """Decode and validate a mainnet Bech32/Bech32m SegWit address into (witness_version, program)."""
    if any(ord(x) < 33 or ord(x) > 126 for x in addr):
        raise ValueError(f"Invalid characters in SegWit address {addr!r}")
    if addr.lower() != addr and addr.upper() != addr:
        raise ValueError(f"Mixed case in SegWit address {addr!r}")
    lowered = addr.lower()
    pos = lowered.rfind("1")
    if pos < 1 or pos + 7 > len(lowered) or len(lowered) > 90:
        raise ValueError(f"Malformed SegWit address {addr!r}")

    hrp = lowered[:pos]
    if hrp != "bc":
        raise ValueError(f"Only Bitcoin mainnet ('bc1...') addresses are supported, got {addr!r}")

    data_part = lowered[pos + 1 :]
    if any(ch not in _BECH32_MAP for ch in data_part):
        raise ValueError(f"Invalid Bech32 character in {addr!r}")

    values = [_BECH32_MAP[ch] for ch in data_part]
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + values)
    if polymod == _BECH32_CONST:
        spec = "bech32"
    elif polymod == _BECH32M_CONST:
        spec = "bech32m"
    else:
        raise ValueError(f"Invalid Bech32/Bech32m checksum for {addr!r}")

    witver = values[0]
    program_bytes_list = _convert_bits(values[1:-6], 5, 8, False)
    if program_bytes_list is None or not (2 <= len(program_bytes_list) <= 40):
        raise ValueError(f"Invalid witness program length in {addr!r}")
    if witver > 16:
        raise ValueError(f"Unsupported witness version {witver} in {addr!r}")
    if witver == 0 and len(program_bytes_list) not in (20, 32):
        raise ValueError(f"Witness v0 must be 20 or 32 bytes in {addr!r}")
    if witver == 0 and spec != "bech32":
        raise ValueError(f"Witness v0 must use Bech32 (not Bech32m) in {addr!r}")
    if witver != 0 and spec != "bech32m":
        raise ValueError(f"Witness v{witver} must use Bech32m in {addr!r}")

    return witver, bytes(program_bytes_list)


def address_to_scriptpubkey_hex(address: str) -> str:
    """Convert any valid mainnet Bitcoin address (1..., 3..., bc1...) into its scriptPubKey hex."""
    cleaned = address.strip()
    if cleaned.lower().startswith("bc1"):
        witver, prog = decode_segwit_address(cleaned)
        ver_op = 0x00 if witver == 0 else (0x50 + witver)
        return (bytes([ver_op, len(prog)]) + prog).hex()
    if cleaned.startswith("1"):
        ver, h20 = decode_base58check(cleaned)
        if ver != 0x00 or len(h20) != 20:
            raise ValueError(f"Invalid P2PKH payload for {address!r}")
        return "76a914" + h20.hex() + "88ac"
    if cleaned.startswith("3"):
        ver, h20 = decode_base58check(cleaned)
        if ver != 0x05 or len(h20) != 20:
            raise ValueError(f"Invalid P2SH payload for {address!r}")
        return "a914" + h20.hex() + "87"
    raise ValueError(f"Unsupported Bitcoin address format for scriptPubKey conversion: {address!r}")


def address_to_scripthash(address: str) -> str:
    """Compute Electrum protocol reversed SHA-256 scripthash hex for a mainnet Bitcoin address."""
    spk_bytes = bytes.fromhex(address_to_scriptpubkey_hex(address))
    return hashlib.sha256(spk_bytes).digest()[::-1].hex()


def bits_to_difficulty(bits: int) -> float:
    """Compute Bitcoin difficulty from compact nBits integer."""
    exponent = (bits >> 24) & 0xFF
    mantissa = bits & 0x007FFFFF
    if (bits & 0x00800000) or mantissa == 0:
        return 0.0
    target = mantissa * (256 ** (exponent - 3)) if exponent >= 3 else mantissa / (256 ** (3 - exponent))
    if target <= 0:
        return 0.0
    genesis_target = 0x00FFFF * (256 ** (0x1D - 3))
    return float(genesis_target / target)


def parse_raw_block_header_hex(header_hex: str, height: int) -> dict[str, Any]:
    """Decode an 80-byte raw Bitcoin block header hex string into Esplora-compatible metadata."""
    raw = bytes.fromhex(header_hex.strip())
    if len(raw) != 80:
        raise ValueError(f"Expected 80-byte raw block header, got {len(raw)} bytes at height {height}")
    version, prev_le, merkle_le, ts, bits, nonce = struct.unpack("<I32s32sIII", raw)
    block_hash = double_sha256(raw)[::-1].hex()
    prev_hash = None if prev_le == (b"\x00" * 32) else prev_le[::-1].hex()
    merkle_root = merkle_le[::-1].hex()
    return {
        "id": block_hash,
        "height": height,
        "version": int(version),
        "timestamp": int(ts),
        "mediantime": int(ts),
        "nonce": int(nonce),
        "bits": int(bits),
        "difficulty": round(bits_to_difficulty(bits), 8),
        "tx_count": 0,
        "size": 80,
        "weight": 320,
        "merkle_root": merkle_root,
        "previousblockhash": prev_hash,
    }


def _btc_to_sats(val: Any) -> int:
    if val is None:
        return 0
    return int(round(float(val) * 100_000_000))


def _extract_rpc_spk_address(spk: dict[str, Any]) -> str | None:
    addr = spk.get("address")
    if addr:
        return str(addr)
    addrs = spk.get("addresses")
    if isinstance(addrs, list) and addrs:
        return str(addrs[0])
    sp_hex = str(spk.get("hex") or "")
    return derive_p2pk_address(sp_hex)


def rpc_coinbase_to_esplora_dict(raw_cb: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Bitcoin Core / Electrum verbose coinbase tx dict for `build_coinbase_info`."""
    raw_vins = raw_cb.get("vin") or []
    vins: list[dict[str, Any]] = []
    for idx, vin in enumerate(raw_vins):
        is_cb = bool("coinbase" in vin or (idx == 0 and not vin.get("txid")))
        ss_hex = str(vin.get("coinbase") or (vin.get("scriptSig") or {}).get("hex") or "")
        vins.append(
            {
                "is_coinbase": is_cb,
                "scriptsig": ss_hex,
                "sequence": int(vin.get("sequence") or 0),
                "witness": list(vin.get("txinwitness") or []),
            }
        )

    vouts: list[dict[str, Any]] = []
    for out in raw_cb.get("vout") or []:
        spk = out.get("scriptPubKey") or {}
        sp_hex = str(spk.get("hex") or "")
        sp_type = classify_scriptpubkey_hex(sp_hex)
        if sp_type == "unknown" and spk.get("type"):
            raw_t = str(spk["type"]).lower()
            if raw_t == "pubkey":
                sp_type = "p2pk"
            elif raw_t == "pubkeyhash":
                sp_type = "p2pkh"
            elif raw_t == "scripthash":
                sp_type = "p2sh"
            elif raw_t == "witness_v0_keyhash":
                sp_type = "v0_p2wpkh"
            elif raw_t == "witness_v0_scripthash":
                sp_type = "v0_p2wsh"
            elif raw_t == "witness_v1_taproot":
                sp_type = "v1_p2tr"
            elif raw_t == "nulldata":
                sp_type = "op_return"
        vouts.append(
            {
                "scriptpubkey": sp_hex,
                "scriptpubkey_type": sp_type,
                "scriptpubkey_address": _extract_rpc_spk_address(spk),
                "value": _btc_to_sats(out.get("value")),
            }
        )

    return {
        "txid": str(raw_cb.get("txid") or ""),
        "version": int(raw_cb.get("version") or 1),
        "locktime": int(raw_cb.get("locktime") or 0),
        "vin": vins,
        "vout": vouts,
    }


def normalize_rpc_tx(
    raw: dict[str, Any],
    block_height: int | None = None,
    block_hash: str | None = None,
    block_time: int | None = None,
    prevout_lookup: Callable[[str, int], dict[str, Any] | None] | None = None,
) -> TxRecord:
    """Normalize a Bitcoin Core / Electrum verbose transaction into a `TxRecord`."""
    raw_vins = raw.get("vin") or []
    raw_vouts = raw.get("vout") or []
    is_cb = bool(raw_vins and ("coinbase" in raw_vins[0] or not raw_vins[0].get("txid")))

    inputs: list[TxInput] = []
    total_in_sats = 0
    have_all_in_values = True

    for idx, vin in enumerate(raw_vins):
        vin_is_cb = bool("coinbase" in vin or (is_cb and idx == 0))
        if vin_is_cb:
            inputs.append(
                TxInput(
                    txid="",
                    vout=0,
                    address=None,
                    value=0,
                    is_coinbase=True,
                    sequence=int(vin.get("sequence") or 0),
                    scriptsig_hex=str(vin.get("coinbase") or ""),
                    prev_scriptpubkey_type="",
                )
            )
            continue

        prev_txid = str(vin.get("txid") or "")
        prev_vout = int(vin.get("vout") if vin.get("vout") is not None else 0)
        ss_hex = str((vin.get("scriptSig") or {}).get("hex") or vin.get("scriptsig") or "")

        prevout = vin.get("prevout") if isinstance(vin.get("prevout"), dict) else None
        if prevout is None and prevout_lookup is not None and prev_txid:
            prevout = prevout_lookup(prev_txid, prev_vout)

        prev_addr: str | None = None
        prev_val = 0
        prev_sp_type = ""
        if prevout is not None:
            spk = prevout.get("scriptPubKey") if isinstance(prevout.get("scriptPubKey"), dict) else prevout
            prev_sp_hex = str(spk.get("hex") or prevout.get("scriptpubkey") or "")
            prev_addr = _extract_rpc_spk_address(spk) or prevout.get("scriptpubkey_address")
            if "value" in prevout:
                raw_v = prevout.get("value")
                # Support either BTC float or pre-converted integer sats when scriptpubkey is from Esplora
                if isinstance(raw_v, int) and "scriptpubkey" in prevout:
                    prev_val = raw_v
                else:
                    prev_val = _btc_to_sats(raw_v)
                total_in_sats += prev_val
            else:
                have_all_in_values = False
            prev_sp_type = classify_scriptpubkey_hex(prev_sp_hex)
        else:
            have_all_in_values = False

        inputs.append(
            TxInput(
                txid=prev_txid,
                vout=prev_vout,
                address=prev_addr,
                value=prev_val,
                is_coinbase=False,
                sequence=int(vin.get("sequence") or 0),
                scriptsig_hex=ss_hex,
                prev_scriptpubkey_type=prev_sp_type,
            )
        )

    outputs: list[TxOutput] = []
    total_out_sats = 0
    for idx, vout in enumerate(raw_vouts):
        spk = vout.get("scriptPubKey") if isinstance(vout.get("scriptPubKey"), dict) else {}
        sp_hex = str(spk.get("hex") or "")
        sp_type = classify_scriptpubkey_hex(sp_hex)
        val_sats = _btc_to_sats(vout.get("value"))
        total_out_sats += val_sats
        outputs.append(
            TxOutput(
                n=int(vout.get("n") if vout.get("n") is not None else idx),
                address=_extract_rpc_spk_address(spk),
                value=val_sats,
                scriptpubkey_type=sp_type,
                scriptpubkey_hex=sp_hex,
            )
        )

    raw_fee = raw.get("fee")
    if raw_fee is not None:
        fee_sats = _btc_to_sats(raw_fee)
    elif not is_cb and have_all_in_values and total_in_sats >= total_out_sats:
        fee_sats = total_in_sats - total_out_sats
    else:
        fee_sats = 0

    eff_time = block_time if block_time is not None else raw.get("blocktime")
    eff_hash = block_hash if block_hash is not None else raw.get("blockhash")
    confirmed = (block_height is not None) or bool(raw.get("confirmations", 0) > 0)
    size = int(raw.get("size") or 0)
    weight = int(raw.get("weight") or (int(raw.get("vsize") or size) * 4 if size else 0))

    return TxRecord(
        txid=str(raw.get("txid") or ""),
        version=int(raw.get("version") or 1),
        locktime=int(raw.get("locktime") or 0),
        size=size,
        weight=weight,
        fee=fee_sats,
        confirmed=confirmed,
        block_height=block_height,
        block_hash=str(eff_hash) if eff_hash else None,
        block_time=int(eff_time) if eff_time is not None else None,
        is_coinbase=is_cb,
        inputs=inputs,
        outputs=outputs,
    )


def parse_retry_after(header_val: str | None) -> float | None:
    """Parse numeric HTTP Retry-After seconds safely."""
    if not header_val:
        return None
    try:
        val = float(header_val.strip())
        return val if val > 0.0 else None
    except ValueError:
        return None


class HostRateLimiter:
    """Thread-safe per-hostname token bucket & Retry-After cooldown coordinator."""

    def __init__(
        self,
        budgets: dict[str, tuple[float, float]] | None = None,
        default_budget: tuple[float, float] = (10.0, 20.0),
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._budgets = dict(DEFAULT_HOST_BUDGETS)
        if budgets:
            self._budgets.update(budgets)
        self._default_budget = default_budget
        self._clock = clock_fn
        self._lock = threading.Lock()
        # host -> [tokens, last_ts, cooldown_until]
        self._states: dict[str, list[float]] = {}

    @staticmethod
    def _extract_host(url: str) -> str:
        host = (urlparse(url).hostname or "").strip().lower()
        return host.strip("[]")

    def acquire(self, url: str, sleep_fn: Callable[[float], None] = time.sleep) -> float:
        """Reserve a token for `url`, sleeping via `sleep_fn` outside locks when throttled."""
        host = self._extract_host(url)
        if not host or host in _LOCAL_HOSTS:
            return 0.0
        rate_rps, burst = self._budgets.get(host, self._default_budget)
        if rate_rps <= 0.0:
            return 0.0

        with self._lock:
            now = self._clock()
            state = self._states.get(host)
            if state is None:
                state = [burst, now, 0.0]
                self._states[host] = state

            tokens = min(burst, state[0] + (now - state[1]) * rate_rps)
            tokens -= 1.0
            state[0] = tokens
            state[1] = now

            token_wait = (-tokens / rate_rps) if tokens < 0.0 else 0.0
            cd_wait = max(0.0, state[2] - now)
            wait_sec = max(token_wait, cd_wait)

        if wait_sec > 0.0:
            sleep_fn(wait_sec)
        return wait_sec

    def record_rate_limit(self, url: str, retry_after: float | None = None) -> None:
        """React to HTTP 429 by draining host tokens and extending host cooldown."""
        host = self._extract_host(url)
        if not host or host in _LOCAL_HOSTS:
            return
        rate_rps, _ = self._budgets.get(host, self._default_budget)
        if rate_rps <= 0.0:
            return

        delay = 1.5 if retry_after is None else max(0.5, min(30.0, float(retry_after)))
        with self._lock:
            now = self._clock()
            state = self._states.get(host)
            if state is None:
                state = [0.0, now, 0.0]
                self._states[host] = state
            state[2] = max(state[2], now + delay)
            state[0] = min(state[0], 1.0 - delay * rate_rps)
            state[1] = now

    def cooldown_remaining(self, url: str) -> float:
        """Return active HTTP 429 cooldown seconds remaining for the URL's host."""
        host = self._extract_host(url)
        if not host or host in _LOCAL_HOSTS:
            return 0.0
        with self._lock:
            state = self._states.get(host)
            if state is None:
                return 0.0
            return max(0.0, state[2] - self._clock())


class ElectrumClient:
    """Thread-safe newline-delimited JSON-RPC 2.0 client for Electrs / Fulcrum servers."""

    def __init__(self, url: str, timeout: int = 15) -> None:
        self.url = url.strip()
        self.timeout = timeout
        parsed = urlparse(self.url if "://" in self.url else f"tcp://{self.url}")
        scheme = parsed.scheme.lower()
        if scheme not in ("tcp", "ssl"):
            raise ValueError(f"Unsupported Electrum scheme {scheme!r}; expected tcp:// or ssl://")
        if not parsed.hostname:
            raise ValueError(f"Missing hostname in Electrum URL {url!r}")
        self.use_ssl = scheme == "ssl"
        self.host = parsed.hostname
        self.port = int(parsed.port or (50002 if self.use_ssl else 50001))

        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._buf = bytearray()
        self._msg_id = 0
        self._handshook = False

    def _connect_locked(self) -> None:
        raw_sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        if self.use_ssl:
            ctx = ssl.create_default_context()
            raw_sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
        raw_sock.settimeout(self.timeout)
        self._sock = raw_sock
        self._buf.clear()
        self._handshook = False

    def _reset_socket_locked(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._buf.clear()
        self._handshook = False

    def close(self) -> None:
        with self._lock:
            self._reset_socket_locked()

    def __enter__(self) -> ElectrumClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _raw_rpc_locked(self, method: str, params: list[Any]) -> Any:
        if self._sock is None:
            raise OSError("Electrum socket is not connected")
        self._msg_id += 1
        req_id = self._msg_id
        payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}) + "\n"
        self._sock.sendall(payload.encode("utf-8"))

        while True:
            while b"\n" not in self._buf:
                chunk = self._sock.recv(4096)
                if not chunk:
                    raise EOFError("Electrum server closed connection")
                self._buf.extend(chunk)
            nl_idx = self._buf.index(b"\n")
            line = bytes(self._buf[:nl_idx]).decode("utf-8", errors="replace").strip()
            del self._buf[: nl_idx + 1]
            if not line:
                continue
            resp = json.loads(line)
            if resp.get("id") != req_id:
                continue
            if resp.get("error"):
                raise RuntimeError(f"Electrum RPC error on {method}: {resp['error']}")
            return resp.get("result")

    def call(self, method: str, params: list[Any] | None = None) -> Any:
        """Execute one Electrum JSON-RPC method with lazy connection, handshake, and 1 reconnect retry."""
        rpc_params = list(params or [])
        with self._lock:
            last_err: Exception | None = None
            for attempt in range(2):
                try:
                    if self._sock is None:
                        self._connect_locked()
                    if not self._handshook and method != "server.version":
                        self._raw_rpc_locked("server.version", ["MinerDNA/0.2", "1.4"])
                        self._handshook = True
                    res = self._raw_rpc_locked(method, rpc_params)
                    if method == "server.version":
                        self._handshook = True
                    return res
                except (OSError, EOFError, ValueError) as exc:
                    last_err = exc
                    self._reset_socket_locked()
                    if attempt == 1:
                        break
            raise RuntimeError(f"Electrum request failed for {method}: {last_err}")

    def get_address_history(self, address: str) -> list[dict[str, Any]]:
        """Fetch complete confirmed+mempool transaction history for an address."""
        sh = address_to_scripthash(address)
        result = self.call("blockchain.scripthash.get_history", [sh])
        return list(result or [])

    def get_transaction(self, txid: str, verbose: bool = True) -> Any:
        """Fetch transaction JSON (verbose=True) or raw hex via Electrum."""
        return self.call("blockchain.transaction.get", [txid, verbose])

    def get_block_header(self, height: int) -> dict[str, Any]:
        """Fetch and decode 80-byte raw block header at `height`."""
        hdr_hex = str(self.call("blockchain.block.header", [height]))
        return parse_raw_block_header_hex(hdr_hex, height=height)


class BitcoinRpcClient:
    """Thread-safe JSON-RPC client for local or remote Bitcoin Core nodes."""

    def __init__(self, url: str, timeout: int = 20) -> None:
        raw = url.strip()
        parsed = urlparse(raw)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid Bitcoin Core RPC URL {url!r}; expected http://user:pass@host:port")

        self.username = unquote(parsed.username) if parsed.username is not None else ""
        self.password = unquote(parsed.password) if parsed.password is not None else ""
        netloc = parsed.hostname
        if ":" in netloc and not netloc.startswith("["):
            netloc = f"[{netloc}]"
        if parsed.port is not None:
            netloc = f"{netloc}:{parsed.port}"
        self.endpoint_url = urlunparse((parsed.scheme, netloc, parsed.path or "/", "", "", ""))
        self.timeout = timeout
        self._lock = threading.Lock()
        self._msg_id = 0
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": "MinerDNA-RPC/0.2", "Content-Type": "application/json"})
        if parsed.username is not None or parsed.password is not None:
            self._session.auth = (self.username, self.password)

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> BitcoinRpcClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def call(self, method: str, params: list[Any] | None = None) -> Any:
        """Invoke a Bitcoin Core JSON-RPC 1.0 method."""
        with self._lock:
            self._msg_id += 1
            req_id = self._msg_id
            payload = {"jsonrpc": "1.0", "id": req_id, "method": method, "params": list(params or [])}
            resp = self._session.post(self.endpoint_url, json=payload, timeout=self.timeout)
        resp.raise_for_status()
        body = resp.json()
        if body.get("error"):
            raise RuntimeError(f"Bitcoin RPC error on {method}: {body['error']}")
        return body.get("result")

    def get_block_hash(self, height: int) -> str:
        """Resolve block hash at `height` via getblockhash."""
        return str(self.call("getblockhash", [height]))

    @staticmethod
    def _normalize_rpc_header(blk: dict[str, Any]) -> dict[str, Any]:
        bits_raw = blk.get("bits", 0)
        bits_int = int(bits_raw, 16) if isinstance(bits_raw, str) else int(bits_raw or 0)
        ts = int(blk.get("time") or blk.get("timestamp") or 0)
        mt = int(blk.get("mediantime") or ts)
        tx_list = blk.get("tx")
        tx_cnt = int(blk.get("nTx") or (len(tx_list) if isinstance(tx_list, list) else 0))
        size = int(blk.get("size") or 0)
        weight = int(blk.get("weight") or (size * 4 if size else 0))
        return {
            "id": str(blk.get("hash") or blk.get("id") or ""),
            "height": int(blk["height"]),
            "version": int(blk.get("version") or 1),
            "timestamp": ts,
            "mediantime": mt,
            "nonce": int(blk.get("nonce") or 0),
            "bits": bits_int,
            "difficulty": float(blk.get("difficulty") or 0.0),
            "tx_count": tx_cnt,
            "size": size,
            "weight": weight,
            "merkle_root": str(blk.get("merkleroot") or blk.get("merkle_root") or ""),
            "previousblockhash": blk.get("previousblockhash"),
        }

    def get_block_header(self, block_hash: str) -> dict[str, Any]:
        """Fetch verbose block header via getblockheader."""
        blk = self.call("getblockheader", [block_hash, True])
        return self._normalize_rpc_header(blk)

    def get_block_with_coinbase(self, block_hash: str) -> tuple[dict[str, Any], dict[str, Any]]:
        """Fetch verbose block header and normalized coinbase tx dict via getblock(hash, 2)."""
        blk = self.call("getblock", [block_hash, 2])
        header = self._normalize_rpc_header(blk)
        txs = blk.get("tx") or []
        if not txs or not isinstance(txs[0], dict):
            raise RuntimeError(f"Bitcoin RPC getblock({block_hash}, 2) missing verbose coinbase tx")
        cb_tx = rpc_coinbase_to_esplora_dict(txs[0])
        return header, cb_tx

    def get_raw_transaction(self, txid: str) -> dict[str, Any]:
        """Fetch verbose decoded transaction via getrawtransaction."""
        return dict(self.call("getrawtransaction", [txid, True]))
