"""Cross-chain hard-fork key reuse checker (Bitcoin Cash & Bitcoin SV post-fork sweeps)."""

from __future__ import annotations

import threading
import time
from typing import Any

import requests
from requests.adapters import HTTPAdapter

from miner_forensics.backends import HostRateLimiter, parse_retry_after
from miner_forensics.cache import ForensicCache

BCH_FORK_HEIGHT = 478_558
BSV_FORK_HEIGHT = 556_766
HASKOIN_BCH_API = "https://api.blockchain.info/haskoin-store/bch"
WOC_BSV_API = "https://api.whatsonchain.com/v1/bsv/main"


class CrossChainForkFetcher:
    """Query public BCH (Haskoin) and BSV (WhatsOnChain) APIs for post-fork key reuse."""

    def __init__(
        self,
        cache: ForensicCache,
        timeout: int = 12,
        rate_limiter: HostRateLimiter | None = None,
    ) -> None:
        self.cache = cache
        self.timeout = timeout
        self.rate_limiter = rate_limiter or HostRateLimiter()
        self._thread_local = threading.local()
        self._sessions: list[requests.Session] = []
        self._sessions_lock = threading.Lock()

    def _get_session(self) -> requests.Session:
        session = getattr(self._thread_local, "session", None)
        if session is None:
            session = requests.Session()
            adapter = HTTPAdapter(pool_connections=6, pool_maxsize=6)
            session.mount("https://", adapter)
            session.headers.update({"User-Agent": "MinerDNA/0.2"})
            self._thread_local.session = session
            with self._sessions_lock:
                self._sessions.append(session)
        return session

    def close(self) -> None:
        with self._sessions_lock:
            for s in self._sessions:
                s.close()
            self._sessions.clear()

    def _get_json(self, url: str) -> Any:
        last_err: Exception | None = None
        session = self._get_session()
        for attempt in range(2):
            self.rate_limiter.acquire(url, sleep_fn=time.sleep)
            try:
                resp = session.get(url, timeout=self.timeout)
                if resp.status_code == 429:
                    headers = getattr(resp, "headers", None)
                    retry_after = parse_retry_after(headers.get("Retry-After")) if headers else None
                    self.rate_limiter.record_rate_limit(url, retry_after)
                    time.sleep(0.5 * (2**attempt))
                    last_err = requests.HTTPError(f"HTTP 429 for {url}", response=resp)
                    continue
                if resp.status_code in (500, 502, 503, 504):
                    time.sleep(0.5 * (2**attempt))
                    last_err = requests.HTTPError(f"HTTP {resp.status_code} for {url}", response=resp)
                    continue
                resp.raise_for_status()
                return resp.json()
            except (requests.RequestException, ValueError) as exc:
                last_err = exc
                if attempt == 0:
                    time.sleep(0.35)
        raise RuntimeError(f"Fork API request failed for {url}: {last_err}")

    def _fetch_bch(self, address: str) -> dict[str, Any]:
        bal_key = f"bch_bal:{address}"
        bal = self.cache.get_address_data(bal_key)
        if bal is None:
            bal = self._get_json(f"{HASKOIN_BCH_API}/address/{address}/balance")
            self.cache.set_address_data(bal_key, bal)

        cashaddr = str(bal.get("address") or address)
        txs_key = f"bch_full:{address}"
        txs = self.cache.get_address_data(txs_key)
        if txs is None:
            txs = self._get_json(f"{HASKOIN_BCH_API}/address/{address}/transactions/full?limit=50&offset=0")
            self.cache.set_address_data(txs_key, txs)

        post_fork_spend_txids: list[str] = []
        co_inputs: set[str] = set()
        sweep_dests: set[str] = set()
        direct_recips: set[str] = set()

        for tx in txs or []:
            blk = tx.get("block") or {}
            height = int(blk.get("height") or 0)
            if height < BCH_FORK_HEIGHT:
                continue
            inputs = tx.get("inputs") or []
            in_addrs = {str(inp.get("address")) for inp in inputs if inp.get("address")}
            if cashaddr in in_addrs or address in in_addrs:
                txid = str(tx.get("txid") or "")
                if txid:
                    post_fork_spend_txids.append(txid)
                co_inputs.update(in_addrs - {cashaddr, address})
                for out in tx.get("outputs") or []:
                    out_addr = out.get("address")
                    val = int(out.get("value") or 0)
                    if out_addr and out_addr not in (cashaddr, address):
                        direct_recips.add(str(out_addr))
                        if val >= 50_000:
                            sweep_dests.add(str(out_addr))

        return {
            "cashaddr": cashaddr,
            "total_txs": int(bal.get("txs") or 0),
            "post_fork_spend_txids": post_fork_spend_txids,
            "co_input_addresses": sorted(co_inputs),
            "sweep_destinations": sorted(sweep_dests),
            "direct_recipients": sorted(direct_recips),
        }

    def _fetch_bsv(self, address: str) -> dict[str, Any]:
        hist_key = f"bsv_hist:{address}"
        hist = self.cache.get_address_data(hist_key)
        if hist is None:
            hist = self._get_json(f"{WOC_BSV_API}/address/{address}/history")
            self.cache.set_address_data(hist_key, hist)

        post_fork_items = [
            item for item in (hist or []) if int(item.get("height") or 0) >= BSV_FORK_HEIGHT
        ]
        post_fork_items.sort(key=lambda x: int(x.get("height") or 0), reverse=True)

        post_fork_txids: list[str] = [str(item.get("tx_hash") or "") for item in post_fork_items]
        post_fork_spend_txids: list[str] = []
        sweep_dests: set[str] = set()

        for item in post_fork_items[:12]:
            txid = str(item.get("tx_hash") or "")
            if not txid:
                continue
            tx_key = f"bsv_tx:{txid}"
            raw_tx = self.cache.get_address_data(tx_key)
            if raw_tx is None:
                raw_tx = self._get_json(f"{WOC_BSV_API}/tx/hash/{txid}")
                self.cache.set_address_data(tx_key, raw_tx)

            # In WhatsOnChain history txs, if `address` is not a recipient in vout, it was an input signer.
            out_addrs_all: list[tuple[str, int]] = []
            addr_received_sats = 0
            for vout in raw_tx.get("vout") or []:
                sats = int(round(float(vout.get("value") or 0.0) * 1e8))
                spk = vout.get("scriptPubKey") or {}
                for oa in spk.get("addresses") or []:
                    out_addrs_all.append((str(oa), sats))
                    if oa == address:
                        addr_received_sats += sats

            # Only treat as outgoing sweep if address wasn't merely receiving small dust in a batch tx
            is_likely_dust_receipt = (
                addr_received_sats > 0 and addr_received_sats < 50_000 and len(out_addrs_all) >= 2
            )
            if not is_likely_dust_receipt:
                if addr_received_sats == 0:
                    post_fork_spend_txids.append(txid)
                for oa, sats in out_addrs_all:
                    if oa != address and sats >= 50_000:
                        sweep_dests.add(oa)

        return {
            "total_history": len(hist or []),
            "post_fork_txids": post_fork_txids[:50],
            "post_fork_spend_txids": post_fork_spend_txids,
            "sweep_destinations": sorted(sweep_dests),
        }

    def check_address(self, address: str, address_type: str) -> dict[str, Any]:
        """Inspect BCH and BSV post-fork activity for a legacy 1.../3... address safely."""
        if address_type not in ("p2pkh_or_p2pk", "p2sh"):
            return {
                "checked": False,
                "reason": f"Cross-chain BTC<->BCH/BSV fork check applies to pre-fork 1.../3... addresses, not {address_type}.",
                "bch": {},
                "bsv": {},
                "errors": [],
            }

        errors: list[str] = []
        bch_data: dict[str, Any] = {}
        bsv_data: dict[str, Any] = {}

        try:
            bch_data = self._fetch_bch(address)
        except Exception as exc:
            errors.append(f"BCH check failed: {exc}")

        try:
            bsv_data = self._fetch_bsv(address)
        except Exception as exc:
            errors.append(f"BSV check failed: {exc}")

        return {
            "checked": True,
            "bch": bch_data,
            "bsv": bsv_data,
            "errors": errors,
        }
