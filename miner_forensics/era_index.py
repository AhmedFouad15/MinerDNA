"""Local SQLite pre-BIP34 era block/coinbase index (#0..#227,835) and offline RANSAC slope discovery."""

from __future__ import annotations

import json
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from miner_forensics.context_cloud import fit_ransac_extranonce_tracks
from miner_forensics.extractor import BIP34_ACTIVATION_HEIGHT, is_patoshi_lsb
from miner_forensics.models import BlockRecord, CoinbaseInfo
from miner_forensics.patoshi import PATOSHI_MAX_HEIGHT

DEFAULT_ERA_INDEX_PATH = Path(__file__).resolve().parent.parent / "era_index.sqlite"


def _deserialize_block_record(raw_json: str) -> BlockRecord:
    d = json.loads(raw_json)
    cb_d = d["coinbase"]
    cb = CoinbaseInfo(
        bip34_height=cb_d.get("bip34_height"),
        push_tokens=list(cb_d.get("push_tokens") or []),
        ascii_tags=list(cb_d.get("ascii_tags") or []),
        detected_pool=cb_d.get("detected_pool"),
        has_auxpow=bool(cb_d.get("has_auxpow")),
        auxpow_hash=cb_d.get("auxpow_hash"),
        extra_nonce_int=cb_d.get("extra_nonce_int"),
        extra_nonce_hex=str(cb_d.get("extra_nonce_hex") or ""),
        extra_nonce_len=int(cb_d.get("extra_nonce_len") or 0),
        tx_version=int(cb_d.get("tx_version") or 1),
        tx_locktime=int(cb_d.get("tx_locktime") or 0),
        sequence=int(cb_d.get("sequence") or 0),
        witness_hex=str(cb_d.get("witness_hex") or ""),
        op_return_protocols=list(cb_d.get("op_return_protocols") or []),
        payout_script_types=list(cb_d.get("payout_script_types") or []),
        vout_count=int(cb_d.get("vout_count") or 0),
        scriptsig_hex=str(cb_d.get("scriptsig_hex") or ""),
        auxpow_merkle_size=cb_d.get("auxpow_merkle_size"),
        auxpow_merkle_nonce=cb_d.get("auxpow_merkle_nonce"),
        coinbase_pubkey_format=str(cb_d.get("coinbase_pubkey_format") or ""),
        coinbase_pubkey_hex=str(cb_d.get("coinbase_pubkey_hex") or ""),
        non_minimal_push=bool(cb_d.get("non_minimal_push")),
        extra_nonce_offset=cb_d.get("extra_nonce_offset"),
        witness_reserved_nonzero=bool(cb_d.get("witness_reserved_nonzero")),
        output_order_signature=str(cb_d.get("output_order_signature") or ""),
        coinbase_payout_sats=int(cb_d.get("coinbase_payout_sats") or 0),
    )
    return BlockRecord(
        block_hash=str(d["block_hash"]),
        height=int(d["height"]),
        version=int(d["version"]),
        timestamp=int(d["timestamp"]),
        mediantime=int(d["mediantime"]),
        prev_block_timestamp=d.get("prev_block_timestamp"),
        nonce=int(d["nonce"]),
        bits=int(d["bits"]),
        difficulty=float(d["difficulty"]),
        tx_count=int(d["tx_count"]),
        size=int(d["size"]),
        weight=int(d["weight"]),
        merkle_root=str(d["merkle_root"]),
        previousblockhash=d.get("previousblockhash"),
        coinbase=cb,
        payout_addresses=list(d.get("payout_addresses") or []),
        block_template=dict(d.get("block_template") or {}),
        next_block_timestamp=d.get("next_block_timestamp"),
    )


def _block_to_row(block: BlockRecord) -> tuple[Any, ...]:
    payout = block.payout_addresses[0] if block.payout_addresses else None
    tag = block.coinbase.detected_pool or (", ".join(block.coinbase.ascii_tags[:2]) if block.coinbase.ascii_tags else None)
    return (
        int(block.height),
        block.block_hash,
        int(block.version),
        int(block.timestamp),
        int(block.mediantime),
        block.prev_block_timestamp,
        int(block.nonce),
        int(block.bits),
        float(block.difficulty),
        int(block.tx_count),
        int(block.size),
        int(block.weight),
        block.merkle_root,
        block.previousblockhash,
        block.coinbase.extra_nonce_int,
        block.coinbase.extra_nonce_hex,
        int(block.coinbase.extra_nonce_len),
        payout,
        tag,
        1 if is_patoshi_lsb(block.nonce) else 0,
        json.dumps(asdict(block)),
    )


class EraIndex:
    """Thread-safe local SQLite index of immutable pre-BIP34 headers & coinbase metadata."""

    _INSERT_SQL = """
        INSERT OR REPLACE INTO era_blocks (
            height, block_hash, version, timestamp, mediantime, prev_block_timestamp,
            nonce, bits, difficulty, tx_count, size, weight, merkle_root, previousblockhash,
            extra_nonce_int, extra_nonce_hex, extra_nonce_len, payout_address, coinbase_tag,
            patoshi_lsb, block_record_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """

    def __init__(self, db_path: str | Path = DEFAULT_ERA_INDEX_PATH) -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS era_blocks (
                    height INTEGER PRIMARY KEY,
                    block_hash TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    timestamp INTEGER NOT NULL,
                    mediantime INTEGER NOT NULL,
                    prev_block_timestamp INTEGER,
                    nonce INTEGER NOT NULL,
                    bits INTEGER NOT NULL,
                    difficulty REAL NOT NULL,
                    tx_count INTEGER NOT NULL,
                    size INTEGER NOT NULL,
                    weight INTEGER NOT NULL,
                    merkle_root TEXT NOT NULL,
                    previousblockhash TEXT,
                    extra_nonce_int INTEGER,
                    extra_nonce_hex TEXT NOT NULL,
                    extra_nonce_len INTEGER NOT NULL,
                    payout_address TEXT,
                    coinbase_tag TEXT,
                    patoshi_lsb INTEGER NOT NULL,
                    block_record_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_era_payout ON era_blocks(payout_address);
                CREATE INDEX IF NOT EXISTS idx_era_timestamp ON era_blocks(timestamp);
                CREATE INDEX IF NOT EXISTS idx_era_patoshi_height ON era_blocks(patoshi_lsb, height);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> EraIndex:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def put_block(self, block: BlockRecord) -> None:
        if block.height >= BIP34_ACTIVATION_HEIGHT:
            return
        with self._lock:
            self._conn.execute(self._INSERT_SQL, _block_to_row(block))
            self._conn.commit()

    def put_blocks(self, blocks: list[BlockRecord]) -> int:
        rows = [_block_to_row(b) for b in blocks if b.height < BIP34_ACTIVATION_HEIGHT]
        if not rows:
            return 0
        with self._lock:
            self._conn.executemany(self._INSERT_SQL, rows)
            self._conn.commit()
        return len(rows)

    def get_block(self, height: int) -> BlockRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT block_record_json FROM era_blocks WHERE height = ?",
                (height,),
            ).fetchone()
            return _deserialize_block_record(row[0]) if row else None

    def get_range(self, start_height: int, end_height: int) -> list[BlockRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT block_record_json FROM era_blocks WHERE height BETWEEN ? AND ? ORDER BY height ASC",
                (start_height, end_height),
            ).fetchall()
            return [_deserialize_block_record(r[0]) for r in rows]

    def get_heights_by_payout(self, address: str) -> list[int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT height FROM era_blocks WHERE payout_address = ? ORDER BY height ASC",
                (address,),
            ).fetchall()
            return [int(r[0]) for r in rows]

    def find_missing_heights(self, start_height: int, end_height: int) -> list[int]:
        lo = max(0, int(start_height))
        hi = min(BIP34_ACTIVATION_HEIGHT - 1, int(end_height))
        if hi < lo:
            return []
        with self._lock:
            rows = self._conn.execute(
                "SELECT height FROM era_blocks WHERE height BETWEEN ? AND ?",
                (lo, hi),
            ).fetchall()
        existing = {int(r[0]) for r in rows}
        return [h for h in range(lo, hi + 1) if h not in existing]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            total, min_h, max_h, pat_lsb = self._conn.execute(
                "SELECT COUNT(*), MIN(height), MAX(height), COALESCE(SUM(patoshi_lsb), 0) FROM era_blocks"
            ).fetchone()
            pat_win = self._conn.execute(
                "SELECT COUNT(*) FROM era_blocks WHERE height <= ?",
                (PATOSHI_MAX_HEIGHT,),
            ).fetchone()[0]
            distinct_addrs = self._conn.execute(
                "SELECT COUNT(DISTINCT payout_address) FROM era_blocks "
                "WHERE payout_address IS NOT NULL AND payout_address != ''"
            ).fetchone()[0]

        total_i = int(total or 0)
        pat_win_i = int(pat_win or 0)
        return {
            "db_path": self.db_path,
            "total_blocks": total_i,
            "min_height": int(min_h) if min_h is not None else None,
            "max_height": int(max_h) if max_h is not None else None,
            "patoshi_lsb_blocks": int(pat_lsb or 0),
            "patoshi_window_blocks": pat_win_i,
            "distinct_payout_addresses": int(distinct_addrs or 0),
            "patoshi_window_coverage_pct": round((pat_win_i / (PATOSHI_MAX_HEIGHT + 1)) * 100.0, 2),
            "pre_bip34_coverage_pct": round((total_i / BIP34_ACTIVATION_HEIGHT) * 100.0, 2),
        }

    def discover_same_slope_blocks(
        self,
        target_height: int,
        window: int = 200,
        residual_tol: float = 5.0,
        min_inliers: int = 4,
    ) -> dict[str, Any]:
        """Run RANSAC extraNonce decomposition locally over `EraIndex` to discover same-rig siblings."""
        lo = max(1, target_height - window)
        hi = min(BIP34_ACTIVATION_HEIGHT - 1, target_height + window)
        blocks = self.get_range(lo, hi)
        tracks = fit_ransac_extranonce_tracks(blocks, residual_tol=residual_tol, min_inliers=min_inliers)

        matched_track: dict[str, Any] | None = None
        for tr in tracks:
            if target_height in tr.get("heights", []):
                matched_track = tr
                break

        by_height = {b.height: b for b in blocks}
        sibling_blocks: list[dict[str, Any]] = []
        if matched_track is not None:
            for h in matched_track["heights"]:
                b = by_height.get(h)
                if b is None:
                    continue
                sibling_blocks.append(
                    {
                        "height": b.height,
                        "timestamp": b.timestamp,
                        "extra_nonce_int": b.coinbase.extra_nonce_int,
                        "nonce_lsb": b.nonce & 0xFF,
                        "patoshi_lsb": is_patoshi_lsb(b.nonce),
                        "payout_addresses": list(b.payout_addresses),
                    }
                )

        return {
            "target_height": target_height,
            "window_blocks_scanned": len(blocks),
            "tracks_recovered": len(tracks),
            "matched_track": matched_track,
            "sibling_blocks": sibling_blocks,
        }

    def index_height_range(
        self,
        fetcher: Any,
        start_height: int,
        end_height: int,
        batch_size: int = 50,
        progress_cb: Callable[[int, int], None] | None = None,
    ) -> dict[str, Any]:
        """Resumably index pre-BIP34 blocks `[start_height .. end_height]` via any `BitcoinFetcher` backend."""
        lo = max(0, int(start_height))
        hi = min(BIP34_ACTIVATION_HEIGHT - 1, int(end_height))
        if hi < lo:
            raise ValueError(f"Invalid pre-BIP34 height range {start_height}..{end_height}")

        span_count = hi - lo + 1
        missing = self.find_missing_heights(lo, hi)
        already_indexed = span_count - len(missing)
        if not missing:
            return {
                "start": lo,
                "end": hi,
                "already_indexed": already_indexed,
                "newly_indexed": 0,
                "failed_heights": [],
            }

        # Pre-warm Esplora block headers 10-at-a-time when RPC/Electrum is not used
        if getattr(fetcher, "rpc_client", None) is None and getattr(fetcher, "electrum_client", None) is None:
            header_pending = set(missing)
            while header_pending:
                top_h = max(header_pending)
                try:
                    batch = fetcher.fetch_blocks_batch(top_h)
                    fetched = {int(hdr["height"]) for hdr in batch if "height" in hdr}
                    if not fetched:
                        header_pending.discard(top_h)
                    else:
                        header_pending -= fetched
                except Exception:
                    header_pending.discard(top_h)

        # Seed previous-block timestamp map from any already-indexed neighbors
        prev_ts_map: dict[int, int] = {
            b.height: b.timestamp for b in self.get_range(max(0, lo - 1), hi)
        }
        newly_indexed = 0
        failed_heights: list[int] = []
        workers = max(1, int(getattr(fetcher, "max_workers", 4)))
        chunk_len = max(1, int(batch_size))

        def _build_no_commit(target_h: int) -> BlockRecord:
            try:
                return fetcher.build_block_record(height=target_h, fetch_prev_timestamp=False, persist_era_index=False)
            except TypeError:
                return fetcher.build_block_record(height=target_h, fetch_prev_timestamp=False)

        for pos in range(0, len(missing), chunk_len):
            chunk = missing[pos : pos + chunk_len]
            chunk_blocks: list[BlockRecord] = []
            with ThreadPoolExecutor(max_workers=workers) as pool:
                fut_to_h = {
                    pool.submit(_build_no_commit, h): h
                    for h in chunk
                }
                for fut in as_completed(fut_to_h):
                    h = fut_to_h[fut]
                    try:
                        chunk_blocks.append(fut.result())
                    except Exception:
                        failed_heights.append(h)

            chunk_blocks.sort(key=lambda b: b.height)
            for b in chunk_blocks:
                prev_ts_map[b.height] = b.timestamp
            for b in chunk_blocks:
                if b.prev_block_timestamp is None and (b.height - 1) in prev_ts_map:
                    b.prev_block_timestamp = prev_ts_map[b.height - 1]

            newly_indexed += self.put_blocks(chunk_blocks)
            if progress_cb is not None:
                progress_cb(newly_indexed, len(missing))

        return {
            "start": lo,
            "end": hi,
            "already_indexed": already_indexed,
            "newly_indexed": newly_indexed,
            "failed_heights": sorted(failed_heights),
        }
