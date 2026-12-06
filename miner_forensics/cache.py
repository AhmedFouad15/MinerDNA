"""Thread-safe SQLite caching for Bitcoin headers, coinbase txs, and address lookups."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

DEFAULT_CACHE_PATH = Path(__file__).resolve().parent.parent / "cache.sqlite"


class ForensicCache:
    """Local SQLite cache with permanent storage for immutable blocks and TTL for addresses."""

    def __init__(
        self,
        db_path: str | Path = DEFAULT_CACHE_PATH,
        ttl_seconds: int = 3600,
    ) -> None:
        self.db_path = str(db_path)
        self.ttl_seconds = ttl_seconds
        self._lock = threading.RLock()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS block_heights (
                    height INTEGER PRIMARY KEY,
                    block_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS blocks (
                    block_hash TEXT PRIMARY KEY,
                    json_data TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS coinbase_txs (
                    block_hash TEXT PRIMARY KEY,
                    json_data TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS address_cache (
                    cache_key TEXT PRIMARY KEY,
                    json_data TEXT NOT NULL,
                    fetched_at REAL NOT NULL
                );
                """
            )
            self._conn.commit()

    def get_block_hash(self, height: int) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT block_hash FROM block_heights WHERE height = ?",
                (height,),
            ).fetchone()
            return row[0] if row else None

    def set_block_hash(self, height: int, block_hash: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO block_heights (height, block_hash) VALUES (?, ?)",
                (height, block_hash),
            )
            self._conn.commit()

    def get_block(self, block_hash: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT json_data FROM blocks WHERE block_hash = ?",
                (block_hash,),
            ).fetchone()
            return json.loads(row[0]) if row else None

    def set_block(self, block_hash: str, data: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO blocks (block_hash, json_data) VALUES (?, ?)",
                (block_hash, json.dumps(data)),
            )
            self._conn.commit()

    def get_coinbase_tx(self, block_hash: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT json_data FROM coinbase_txs WHERE block_hash = ?",
                (block_hash,),
            ).fetchone()
            return json.loads(row[0]) if row else None

    def set_coinbase_tx(self, block_hash: str, data: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO coinbase_txs (block_hash, json_data) VALUES (?, ?)",
                (block_hash, json.dumps(data)),
            )
            self._conn.commit()

    def get_address_data(self, cache_key: str) -> Any | None:
        if self.ttl_seconds <= 0:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT json_data, fetched_at FROM address_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            raw_json, fetched_at = row
            if (time.time() - fetched_at) > self.ttl_seconds:
                self._conn.execute(
                    "DELETE FROM address_cache WHERE cache_key = ?",
                    (cache_key,),
                )
                self._conn.commit()
                return None
            return json.loads(raw_json)

    def set_address_data(self, cache_key: str, data: Any) -> None:
        if self.ttl_seconds <= 0:
            return
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO address_cache (cache_key, json_data, fetched_at) VALUES (?, ?, ?)",
                (cache_key, json.dumps(data), time.time()),
            )
            self._conn.commit()

    def clear(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                DELETE FROM block_heights;
                DELETE FROM blocks;
                DELETE FROM coinbase_txs;
                DELETE FROM address_cache;
                """
            )
            self._conn.commit()

    def stats(self) -> dict[str, int]:
        with self._lock:
            counts: dict[str, int] = {}
            for table in ("block_heights", "blocks", "coinbase_txs", "address_cache"):
                row = self._conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
                counts[table] = int(row[0]) if row else 0
            return counts

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> ForensicCache:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
