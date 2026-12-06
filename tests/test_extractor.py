"""Unit tests for target validation, coinbase/header extractors, and SQLite cache."""

from __future__ import annotations

import time

import pytest

from miner_forensics.cache import ForensicCache
from miner_forensics.extractor import (
    build_coinbase_info,
    decode_op_returns,
    detect_pool_from_tags,
    extract_version_rolling,
    is_patoshi_lsb,
    parse_scriptsig,
)
from miner_forensics.fetcher import validate_target


def test_validate_target_valid_and_invalid() -> None:
    assert validate_target("12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S") == (
        "p2pkh_or_p2pk",
        "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S",
    )
    assert validate_target("37jKPSmbEGwgfacCr2nayn1wTaqMAbA94Z") == (
        "p2sh",
        "37jKPSmbEGwgfacCr2nayn1wTaqMAbA94Z",
    )
    assert validate_target("bc1qte0s6pz7gsdlqq2cf6hv5mxcfksykyyyjkdfd5") == (
        "p2wpkh",
        "bc1qte0s6pz7gsdlqq2cf6hv5mxcfksykyyyjkdfd5",
    )
    assert validate_target(
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    ) == ("p2tr", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")
    assert validate_target("block:10") == ("block", "10")

    invalid_inputs = [
        "",
        "block:-1",
        "block:abc",
        "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3X",  # bad Base58 checksum
        "bc1qte0s6pz7gsdlqq2cf6hv5mxcfksykyyyjkdfd6",  # bad Bech32 checksum
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcs",  # bad Bech32m checksum
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",  # testnet rejected
    ]
    for bad in invalid_inputs:
        with pytest.raises(ValueError):
            validate_target(bad)


def test_pre_bip34_scriptsig_parsing() -> None:
    p9 = parse_scriptsig("04ffff001d0134", height=9)
    assert p9["bip34_height"] is None
    assert p9["extra_nonce_int"] == 52
    assert p9["extra_nonce_len"] == 1
    assert p9["detected_pool"] is None

    p_two_byte = parse_scriptsig("04ffff001d02a101", height=250)
    assert p_two_byte["extra_nonce_int"] == 417
    assert p_two_byte["extra_nonce_len"] == 2

    # OP_5 (0x55) compact small integer push in early blocks
    p_op5 = parse_scriptsig("04ffff001d55", height=3)
    assert p_op5["extra_nonce_int"] == 5


def test_post_bip34_block900000_coinbase_and_op_returns() -> None:
    scriptsig_900000 = (
        "03a0bb0d162f5669614254432f4d696e6564206279206e6476312f2cfabe6d6df2d93a8929b144c3"
        "7681bb0dbd323c2f2be9558c4ac93a4648ee3bea5f070d50100000000000000010ac16650078daec"
        "1bf295d508a963000000000000"
    )
    parsed = parse_scriptsig(scriptsig_900000, height=900_000)
    assert parsed["bip34_height"] == 900_000
    assert parsed["detected_pool"] == "ViaBTC"
    assert parsed["has_auxpow"] is True
    assert parsed["auxpow_hash"] is not None

    vouts = [
        {"scriptpubkey_type": "p2pkh", "scriptpubkey": "76a914fb37342f6275b13936799def06f2eb4c0f20151588ac"},
        {"scriptpubkey_type": "op_return", "scriptpubkey": "6a27737973c247ca537630"},
        {"scriptpubkey_type": "op_return", "scriptpubkey": "6a124558534154011508"},
        {"scriptpubkey_type": "op_return", "scriptpubkey": "6a2952534b424c4f434b3a1ebb"},
        {"scriptpubkey_type": "op_return", "scriptpubkey": "6a24aa21a9edbecd3534"},
    ]
    protos = decode_op_returns(vouts)
    assert protos == ["syscoin", "EXSAT", "RSKBLOCK", "witness_commitment"]

    cb_info = build_coinbase_info(
        {
            "version": 1,
            "locktime": 0,
            "vin": [{"scriptsig": scriptsig_900000, "sequence": 4294967295, "witness": ["00" * 32]}],
            "vout": vouts,
        },
        height=900_000,
    )
    assert cb_info.detected_pool == "ViaBTC"
    assert cb_info.op_return_protocols == protos
    assert cb_info.payout_script_types == ["p2pkh"]


def test_patoshi_lsb_and_version_rolling() -> None:
    assert is_patoshi_lsb(0x534F4028) is True  # LSB=40
    assert is_patoshi_lsb(0x6DEDE005) is True  # LSB=5
    assert is_patoshi_lsb(0x0000000F) is False  # LSB=15
    assert is_patoshi_lsb(0x000000C8) is False  # LSB=200

    v_std = extract_version_rolling(0x20ABA000)
    assert v_std["base"] == 0x20000000
    assert v_std["non_bip320_bits"] == 0
    assert v_std["bip320_bits"] == 0x00ABA000

    v_nonstd = extract_version_rolling(0x3FFF0004)
    assert v_nonstd["non_bip320_bits"] == 4

    v_leg = extract_version_rolling(1)
    assert v_leg["base"] == 1
    assert v_leg["rolled_bits"] == 0


def test_sqlite_cache_roundtrip_and_ttl() -> None:
    with ForensicCache(":memory:", ttl_seconds=60) as cache:
        cache.set_block_hash(9, "hash9")
        assert cache.get_block_hash(9) == "hash9"
        cache.set_block("hash9", {"height": 9, "nonce": 1397702696})
        assert cache.get_block("hash9")["nonce"] == 1397702696
        cache.set_address_data("addr:1test", {"n_tx": 1})
        assert cache.get_address_data("addr:1test") == {"n_tx": 1}
        cache.clear()
        assert cache.get_block_hash(9) is None

    # Expired TTL returns None
    with ForensicCache(":memory:", ttl_seconds=1) as short_cache:
        short_cache.set_address_data("k", {"v": 42})
        time.sleep(1.05)
        assert short_cache.get_address_data("k") is None


def test_historical_2011_2014_pool_detection_and_50btc_boundary() -> None:
    assert detect_pool_from_tags(["Hi from 50BTC.com 13"]) == "50BTC"
    assert detect_pool_from_tags(["/BTC.com/"]) == "BTC.com"
    assert detect_pool_from_tags(["Mined by BTC Guild"]) == "BTC Guild"
    assert detect_pool_from_tags(["EMC EU"]) == "EclipseMC"
    assert detect_pool_from_tags(["KnCMinerB-P1N"]) == "KnCMiner"
    assert detect_pool_from_tags(["Mined By ASICMiner"]) == "ASICMiner"
    assert detect_pool_from_tags(["by polmine.pl"]) == "Polmine"
    assert detect_pool_from_tags(["deepbit"]) == "DeepBit"
