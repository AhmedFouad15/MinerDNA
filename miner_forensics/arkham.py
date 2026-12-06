"""Optional Arkham Intelligence OSINT lookup client with SQLite caching and source-wallet provenance."""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from typing import Any

import requests

from miner_forensics.cache import ForensicCache
from miner_forensics.models import ClusterEntityAttribution, EntityAttribution, WalletProfile

ARKHAM_API_BASE = "https://api.arkm.com"
_UNLABELED_SENTINEL = "_arkham_unlabeled"


def _unwrap_arkham_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Unwrap chain-keyed Arkham responses (e.g. /all) when top-level entity/label keys are absent."""
    if "arkhamEntity" in payload or "arkhamLabel" in payload or "populatedTags" in payload:
        return payload
    for key in ("bitcoin", "btc"):
        nested = payload.get(key)
        if isinstance(nested, dict):
            return nested
    return payload


def parse_arkham_address_payload(payload: dict[str, Any], source_wallet: str) -> EntityAttribution | None:
    """Parse an Arkham address intelligence JSON payload into an EntityAttribution."""
    if not isinstance(payload, dict) or payload.get(_UNLABELED_SENTINEL) is True:
        return None

    body = _unwrap_arkham_payload(payload)
    entity = body.get("arkhamEntity") if isinstance(body.get("arkhamEntity"), dict) else {}
    label = body.get("arkhamLabel") if isinstance(body.get("arkhamLabel"), dict) else {}

    raw_entity_name = str(entity.get("name") or "").strip()
    raw_label_name = str(label.get("name") or "").strip()

    tags: list[str] = []
    raw_tags = body.get("populatedTags")
    if isinstance(raw_tags, list):
        for tag in raw_tags:
            if isinstance(tag, dict):
                lbl = str(tag.get("label") or "").strip()
                if lbl and lbl not in tags:
                    tags.append(lbl)

    if raw_entity_name:
        entity_name = raw_entity_name
        address_label = (
            raw_label_name
            if raw_label_name and raw_label_name.lower() != raw_entity_name.lower()
            else None
        )
    elif raw_label_name:
        entity_name = raw_label_name
        address_label = None
    else:
        return None

    entity_id = str(entity.get("id") or "").strip() or None
    entity_type = str(entity.get("type") or "").strip() or None

    return EntityAttribution(
        entity_name=entity_name,
        source="Arkham",
        source_wallet=source_wallet,
        entity_id=entity_id,
        entity_type=entity_type,
        address_label=address_label,
        tags=tags,
    )


def format_entity_attribution(attr: EntityAttribution) -> str:
    """Format an EntityAttribution showing name, Arkham source, and the exact wallet address."""
    base = f"{attr.entity_name} — {attr.address_label}" if attr.address_label else attr.entity_name
    wallet_ref = attr.source_wallet or "unknown"
    return f"{base} (fetched from {attr.source} — wallet: {wallet_ref})"


def format_cluster_attribution(ca: ClusterEntityAttribution) -> str | None:
    """Format aggregated entity attribution across wallets in a cluster, preserving exact source wallets."""
    if not ca.attributions:
        return None

    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for attr in ca.attributions:
        key = (attr.source or "Arkham", attr.entity_name.strip().lower())
        grp = grouped.get(key)
        if grp is None:
            grp = {
                "display_name": attr.entity_name.strip(),
                "source": attr.source or "Arkham",
                "entries": [],
                "seen_wallets": set(),
            }
            grouped[key] = grp
        w_addr = attr.source_wallet.strip()
        if w_addr and w_addr not in grp["seen_wallets"]:
            grp["seen_wallets"].add(w_addr)
            grp["entries"].append((w_addr, (attr.address_label or "").strip() or None))

    parts: list[str] = []
    for grp in grouped.values():
        entries: list[tuple[str, str | None]] = grp["entries"]
        wallets = [w for w, _ in entries]
        labels = [lbl for _, lbl in entries if lbl]
        display = grp["display_name"]
        if labels and len(set(labels)) == 1 and all(lbl == labels[0] for _, lbl in entries):
            display = f"{display} — {labels[0]}"

        if len(wallets) == 1:
            parts.append(f"{display} (fetched from {grp['source']} — wallet: {wallets[0]})")
        else:
            parts.append(f"{display} (fetched from {grp['source']} — wallets: {', '.join(wallets)})")

    if not parts:
        return None
    joined = " vs. ".join(parts)
    if ca.conflict:
        joined += " [CONFLICTING ENTITIES]"
    return joined


class ArkhamClient:
    """HTTP + SQLite-cached client for official api.arkm.com address intelligence lookups."""

    def __init__(
        self,
        api_key: str | None = None,
        cache: ForensicCache | None = None,
        base_url: str = ARKHAM_API_BASE,
        timeout: int = 12,
    ) -> None:
        raw_key = api_key if api_key is not None else os.environ.get("ARKHAM_API_KEY", "")
        self.api_key = raw_key.strip()
        self.cache = cache
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._lock = threading.RLock()
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": "MinerDNA/0.2"})
        if self.api_key:
            self._session.headers.update({"API-Key": self.api_key})

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> ArkhamClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def lookup_address(self, address: str) -> tuple[EntityAttribution | None, str | None]:
        """Look up one address on api.arkm.com and return (EntityAttribution | None, error | None)."""
        if not self.api_key:
            return None, "skipped_no_api_key"

        cache_key = f"arkham_intel:{address}"
        if self.cache is not None:
            cached = self.cache.get_address_data(cache_key)
            if isinstance(cached, dict):
                if cached.get(_UNLABELED_SENTINEL) is True:
                    return None, None
                return parse_arkham_address_payload(cached, address), None

        url = f"{self.base_url}/intelligence/address/{address}"
        last_err: str | None = None

        with self._lock:
            for attempt in range(3):
                try:
                    resp = self._session.get(url, timeout=self.timeout)
                except requests.RequestException as exc:
                    last_err = f"Arkham API request failed for {address}: {exc}"
                    if attempt < 2:
                        time.sleep(0.4 * (2**attempt))
                    continue

                if resp.status_code in (401, 403):
                    return None, f"Arkham API authentication failed (HTTP {resp.status_code})"

                if resp.status_code == 404:
                    if self.cache is not None:
                        self.cache.set_address_data(cache_key, {_UNLABELED_SENTINEL: True})
                    return None, None

                if resp.status_code in (429, 500, 502, 503, 504):
                    last_err = f"HTTP {resp.status_code} from {url}"
                    if attempt < 2:
                        time.sleep(0.5 * (2**attempt))
                    continue

                if resp.status_code != 200:
                    last_err = f"Unexpected HTTP {resp.status_code} from {url}"
                    if attempt < 2:
                        time.sleep(0.4 * (2**attempt))
                    continue

                try:
                    payload = resp.json()
                except ValueError as exc:
                    last_err = f"Invalid JSON from Arkham for {address}: {exc}"
                    if attempt < 2:
                        time.sleep(0.4 * (2**attempt))
                    continue

                if not isinstance(payload, dict):
                    if self.cache is not None:
                        self.cache.set_address_data(cache_key, {_UNLABELED_SENTINEL: True})
                    return None, None

                attr = parse_arkham_address_payload(payload, address)
                if self.cache is not None:
                    self.cache.set_address_data(
                        cache_key,
                        payload if attr is not None else {_UNLABELED_SENTINEL: True},
                    )
                return attr, None

        return None, last_err


def _resolve_lookup_address(profile: WalletProfile) -> str | None:
    """Resolve the underlying Bitcoin address for a wallet or block:<height> target."""
    if profile.is_block_target:
        if profile.mined_blocks and profile.mined_blocks[0].payout_addresses:
            return profile.mined_blocks[0].payout_addresses[0]
        return None
    return profile.target_id


def enrich_profiles_with_arkham(
    profiles: list[WalletProfile],
    cache: ForensicCache | None = None,
    api_key: str | None = None,
    base_url: str = ARKHAM_API_BASE,
    timeout: int = 12,
    progress_callback: Callable[[int, int, str], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Attach optional Arkham entity names + source-wallet provenance to WalletProfile targets."""
    effective_key = (api_key if api_key is not None else os.environ.get("ARKHAM_API_KEY", "")).strip()
    if not effective_key:
        return {
            "status": "skipped_no_api_key",
            "queried": 0,
            "matched": 0,
            "errors": ["ARKHAM_API_KEY not set"],
        }

    lookup_memo: dict[str, tuple[EntityAttribution | None, str | None]] = {}
    queried = 0
    matched = 0
    errors: list[str] = []
    auth_failed = False
    total_profiles = len(profiles)

    with ArkhamClient(api_key=effective_key, cache=cache, base_url=base_url, timeout=timeout) as client:
        for idx, profile in enumerate(profiles, start=1):
            if cancel_check is not None and cancel_check():
                raise InterruptedError("Analysis cancelled")
            addr = _resolve_lookup_address(profile)
            if addr:
                if addr not in lookup_memo:
                    queried += 1
                    attr, err = client.lookup_address(addr)
                    lookup_memo[addr] = (attr, err)
                    if err:
                        errors.append(err)
                        if "authentication failed" in err.lower():
                            auth_failed = True
                            if progress_callback is not None:
                                progress_callback(idx, total_profiles, addr or profile.target_id)
                            break
                else:
                    attr, _ = lookup_memo[addr]

                if attr is not None:
                    profile.entity_attribution = attr
                    matched += 1
                    note_line = f"Real-world entity: {format_entity_attribution(attr)}"
                    if note_line not in profile.notes:
                        profile.notes.append(note_line)

            if progress_callback is not None:
                progress_callback(idx, total_profiles, addr or profile.target_id)

    return {
        "status": "auth_error" if auth_failed else "queried",
        "queried": queried,
        "matched": matched,
        "errors": errors,
    }
