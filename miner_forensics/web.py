"""Minimalist stdlib ThreadingHTTPServer & JSON/export API for the MinerDNA web frontend."""

from __future__ import annotations

import base64
import html as html_lib
import io
import json
import os
import re
import tempfile
import threading
import urllib.parse
import uuid
import webbrowser
import xml.etree.ElementTree as ET
import zipfile
from collections import OrderedDict
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from miner_forensics.arkham import enrich_profiles_with_arkham
from miner_forensics.cache import DEFAULT_CACHE_PATH, ForensicCache
from miner_forensics.era_index import DEFAULT_ERA_INDEX_PATH, EraIndex
from miner_forensics.extractor import BIP34_ACTIVATION_HEIGHT
from miner_forensics.fetcher import BitcoinFetcher, validate_target
from miner_forensics.patoshi import assess_satoshi_attribution
from miner_forensics.report import (
    PATOSHI_CHECK_EXPLANATIONS,
    SIGNAL_EXPLANATIONS,
    export_html,
    export_inspect_pdf,
    export_pdf,
)
from miner_forensics.scorer import analyze_wallets

STATIC_DIR = Path(__file__).resolve().parent / "static"
EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
ALLOWED_STATIC_FILES: dict[str, str] = {
    "index.html": "text/html; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
    "minerdna-logo.png": "image/png",
    "minerdna-mark.png": "image/png",
}
ALLOWED_STATIC_EXT_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}
MAX_BODY_BYTES = 262_144
MAX_IMPORT_BYTES = 2_097_152
MAX_COMPARE_TARGETS = 200

SAMPLE_WALLETS_TEMPLATE: list[dict[str, str]] = [
    {
        "address": "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S",
        "label": "Satoshi Block 9",
        "notes": "Jan 9, 2009 Patoshi coinbase",
    },
    {
        "address": "15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy",
        "label": "Satoshi Block 10",
        "notes": "Jan 9, 2009 Patoshi coinbase",
    },
    {
        "address": "16pLdM4yWFkW4XSGJv5RT9HzL7J8bUapjM",
        "label": "Dec 2009 Blk 30178",
        "notes": "Arkham Dec 2009 awakening miner #1",
    },
    {
        "address": "1NWSAnv355LZG9rv15eVezs8EPRKgK4dU",
        "label": "Dec 2009 Sibling",
        "notes": "Arkham Dec 2009 awakening miner #2",
    },
    {
        "address": "1AiBYt8XbsdyPAELFpcSwRpu45eb2bArMf",
        "label": "Hal Finney Blk 78",
        "notes": "Jan 11, 2009 non-Patoshi negative control",
    },
    {
        "address": "1NEU779yvLaFk39k4Q3QdLjwpWTdWCbzqL",
        "label": "Slush/Braiins 2012",
        "notes": "2012-2013 /slush/ pool coinbase",
    },
]

PRESETS: list[dict[str, Any]] = [
    {
        "id": "satoshi_blk9_blk10",
        "title": "Satoshi Block 9 vs Block 10",
        "subtitle": "Patoshi LSB + +-20 neighbor RANSAC slope recovery",
        "targets": ["12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", "15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy"],
        "labels": {
            "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S": "Satoshi Block 9",
            "15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy": "Satoshi Block 10",
        },
        "deep": True,
        "trace_hops": 2,
        "neighbor_window": 20,
        "cross_chain": True,
    },
    {
        "id": "satoshi_vs_finney",
        "title": "Satoshi vs Hal Finney",
        "subtitle": "Block 9 Patoshi vs Block 78 non-Patoshi early CPU",
        "targets": ["12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", "block:78"],
        "labels": {
            "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S": "Satoshi Block 9",
            "block:78": "Hal Finney Blk 78",
        },
        "deep": False,
        "trace_hops": 1,
        "neighbor_window": 20,
        "cross_chain": False,
    },
    {
        "id": "whales_2011",
        "title": "2011 Awakening Whales",
        "subtitle": "Synchronized 14y awakening + dust & hub protection",
        "targets": ["12tLs9c9RsALt4ockxa1hB4iTCTSmxj2me", "1KbrSKrT3GeEruTuuYYUSQ35JwKbrAWJYm"],
        "labels": {
            "12tLs9c9RsALt4ockxa1hB4iTCTSmxj2me": "Owen Gunden #1",
            "1KbrSKrT3GeEruTuuYYUSQ35JwKbrAWJYm": "Owen Gunden #2",
        },
        "deep": True,
        "trace_hops": 2,
        "neighbor_window": 0,
        "cross_chain": True,
    },
    {
        "id": "arkham_2009_2014",
        "title": "2009-2014 Arkham Miners (8 Wallets)",
        "subtitle": "Satoshi 2009, Dec09 Awakening, Slush/Braiins 2012-14, BTC Guild 2011-12",
        "targets": [
            "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S",
            "15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy",
            "16pLdM4yWFkW4XSGJv5RT9HzL7J8bUapjM",
            "1NWSAnv355LZG9rv15eVezs8EPRKgK4dU",
            "1NEU779yvLaFk39k4Q3QdLjwpWTdWCbzqL",
            "1AqTMY7kmHZxBuLUR5wJjPFUvqGs23sesr",
            "1KUCp7YP5FP8ViRxhfszSUJCTAajK6viGy",
            "1K4jCTyKSkATCXB6sXAwN3nkyvQveRMqPZ",
        ],
        "labels": {
            "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S": "Satoshi Blk 9",
            "15yN7NPEpu82sHhB6TzCW5z5aXoamiKeGy": "Satoshi Blk 10",
            "16pLdM4yWFkW4XSGJv5RT9HzL7J8bUapjM": "Dec09 Blk 30178",
            "1NWSAnv355LZG9rv15eVezs8EPRKgK4dU": "Dec09 Sibling",
            "1NEU779yvLaFk39k4Q3QdLjwpWTdWCbzqL": "Braiins 2012",
            "1AqTMY7kmHZxBuLUR5wJjPFUvqGs23sesr": "Braiins 2014",
            "1KUCp7YP5FP8ViRxhfszSUJCTAajK6viGy": "BTC Guild 2011",
            "1K4jCTyKSkATCXB6sXAwN3nkyvQveRMqPZ": "BTC Guild 2012",
        },
        "deep": True,
        "trace_hops": 2,
        "neighbor_window": 20,
        "cross_chain": True,
    },
]


class _ReportStore:
    """Thread-safe bounded LRU cache for recent analysis & inspect results."""

    def __init__(self, max_items: int = 20) -> None:
        self._max_items = max(1, max_items)
        self._lock = threading.Lock()
        self._items: OrderedDict[str, tuple[str, Any]] = OrderedDict()

    def put(self, kind: str, obj: Any) -> str:
        item_id = uuid.uuid4().hex
        with self._lock:
            self._items[item_id] = (kind, obj)
            self._items.move_to_end(item_id)
            while len(self._items) > self._max_items:
                self._items.popitem(last=False)
        return item_id

    def get(self, item_id: str) -> tuple[str, Any] | None:
        with self._lock:
            entry = self._items.get(item_id)
            if entry is not None:
                self._items.move_to_end(item_id)
            return entry


class _ServerContext:
    def __init__(self, cache_path: str | Path, era_index_path: str | Path | None) -> None:
        self.cache_path = str(cache_path)
        self.era_index_path = str(era_index_path) if era_index_path else None
        self.store = _ReportStore(max_items=20)


def _clean_opt_str(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    return s or None


def _open_optional_era_index(
    explicit_path: str | None,
    server_default: str | None,
    cache_path: str,
) -> EraIndex | None:
    if explicit_path:
        return EraIndex(explicit_path)
    if server_default:
        return EraIndex(server_default)
    if cache_path != ":memory:" and DEFAULT_ERA_INDEX_PATH.exists():
        return EraIndex(DEFAULT_ERA_INDEX_PATH)
    return None


def _resolve_status_path(explicit_path: str | None, server_default: str | None) -> Path:
    if explicit_path:
        return Path(explicit_path)
    if server_default:
        return Path(server_default)
    return DEFAULT_ERA_INDEX_PATH


def _zero_era_stats(db_path: Path) -> dict[str, Any]:
    return {
        "db_path": str(db_path),
        "exists": False,
        "total_blocks": 0,
        "min_height": None,
        "max_height": None,
        "patoshi_lsb_blocks": 0,
        "patoshi_window_blocks": 0,
        "distinct_payout_addresses": 0,
        "patoshi_window_coverage_pct": 0.0,
        "pre_bip34_coverage_pct": 0.0,
    }


def _col_ref_to_idx(cell_ref: str) -> int | None:
    m = re.match(r"^\$?([A-Za-z]+)", str(cell_ref or "").strip())
    if not m:
        return None
    idx = 0
    for ch in m.group(1).upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _local_tag(elem_tag: str) -> str:
    return elem_tag.rsplit("}", 1)[-1]


def _extract_raw_rows_from_xlsx(raw_bytes: bytes) -> list[list[str]]:
    """Read rows from the first worksheet of an .xlsx workbook using Python stdlib only."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid Excel (.xlsx) archive.") from exc

    with zf:
        names_lower = {name.lower(): name for name in zf.namelist()}

        def read_xml_opt(rel_path: str) -> ET.Element | None:
            actual = names_lower.get(rel_path.lower())
            if not actual:
                return None
            return ET.fromstring(zf.read(actual))

        shared_strings: list[str] = []
        sst_root = read_xml_opt("xl/sharedStrings.xml")
        if sst_root is not None:
            for si in sst_root:
                if _local_tag(si.tag) != "si":
                    continue
                parts = [node.text or "" for node in si.iter() if _local_tag(node.tag) == "t"]
                shared_strings.append("".join(parts))

        # Resolve first sheet path from workbook.xml + workbook.xml.rels when available
        sheet_rel = "xl/worksheets/sheet1.xml"
        wb_root = read_xml_opt("xl/workbook.xml")
        rels_root = read_xml_opt("xl/_rels/workbook.xml.rels")
        if wb_root is not None and rels_root is not None:
            rid_to_target: dict[str, str] = {}
            for rel in rels_root:
                if _local_tag(rel.tag) == "Relationship":
                    rid = rel.attrib.get("Id", "")
                    tgt = rel.attrib.get("Target", "")
                    if rid and tgt:
                        rid_to_target[rid] = tgt
            for node in wb_root.iter():
                if _local_tag(node.tag) == "sheet":
                    rid = next((v for k, v in node.attrib.items() if _local_tag(k) == "id"), "")
                    tgt = rid_to_target.get(rid, "")
                    if tgt:
                        norm = tgt.lstrip("/")
                        sheet_rel = norm if norm.lower().startswith("xl/") else f"xl/{norm}"
                    break

        sheet_root = read_xml_opt(sheet_rel) or read_xml_opt("xl/worksheets/sheet1.xml")
        if sheet_root is None:
            raise ValueError("Excel workbook contains no readable worksheet.")

        rows: list[list[str]] = []
        for row_elem in sheet_root.iter():
            if _local_tag(row_elem.tag) != "row":
                continue
            cells: dict[int, str] = {}
            fallback_col = 0
            for c_elem in row_elem:
                if _local_tag(c_elem.tag) != "c":
                    continue
                col_idx = _col_ref_to_idx(c_elem.attrib.get("r", ""))
                if col_idx is None:
                    col_idx = fallback_col
                fallback_col = col_idx + 1

                cell_type = c_elem.attrib.get("t", "")
                val_text = ""
                if cell_type == "inlineStr":
                    val_text = "".join(t.text or "" for t in c_elem.iter() if _local_tag(t.tag) == "t")
                else:
                    v_node = next((ch for ch in c_elem if _local_tag(ch.tag) == "v"), None)
                    raw_val = (v_node.text or "") if v_node is not None else ""
                    if cell_type == "s" and raw_val.isdigit():
                        idx = int(raw_val)
                        val_text = shared_strings[idx] if 0 <= idx < len(shared_strings) else ""
                    else:
                        val_text = raw_val
                cells[col_idx] = val_text.strip()

            if cells:
                max_col = max(cells.keys())
                row_list = [cells.get(c, "") for c in range(max_col + 1)]
                if any(row_list):
                    rows.append(row_list)
        return rows


def _extract_wallet_entries_from_rows(rows: list[list[str]]) -> list[tuple[int, str, str | None]]:
    if not rows:
        return []
    addr_keys = {"address", "wallet", "wallet_address", "target", "btc_address"}
    label_keys = {"label", "name", "entity", "tag"}

    header_norm = [c.strip().lower() for c in rows[0]]
    addr_col = next((i for i, k in enumerate(header_norm) if k in addr_keys), None)
    start_row = 0
    if addr_col is not None:
        label_col = next((i for i, k in enumerate(header_norm) if k in label_keys), None)
        start_row = 1
    else:
        addr_col = 0
        label_col = 1

    extracted: list[tuple[int, str, str | None]] = []
    for r_offset, row in enumerate(rows[start_row:], start=start_row + 1):
        addr = row[addr_col].strip() if addr_col < len(row) else ""
        if not addr:
            continue
        lbl_raw = row[label_col].strip() if (label_col is not None and label_col < len(row)) else ""
        extracted.append((r_offset, addr, lbl_raw or None))
    return extracted


def _extract_wallet_entries_from_json(raw_bytes: bytes) -> list[tuple[int, str, str | None]]:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON file: {exc}") from exc

    if isinstance(parsed, dict):
        items = parsed.get("wallets") or parsed.get("targets") or parsed.get("addresses")
        if items is None:
            raise ValueError("JSON object must contain a 'wallets', 'targets', or 'addresses' array.")
    elif isinstance(parsed, list):
        items = parsed
    else:
        raise ValueError("JSON root must be an array or an object with a 'wallets' array.")

    if not isinstance(items, list):
        raise ValueError("'wallets' field must be an array.")

    extracted: list[tuple[int, str, str | None]] = []
    for idx, entry in enumerate(items, start=1):
        if isinstance(entry, str):
            val = entry.strip()
            if val:
                extracted.append((idx, val, None))
        elif isinstance(entry, dict):
            val = str(entry.get("address") or entry.get("wallet") or entry.get("target") or "").strip()
            lbl = str(entry.get("label") or entry.get("name") or entry.get("entity") or "").strip()
            if val:
                extracted.append((idx, val, lbl or None))
    return extracted


def _validate_and_dedup_imported_wallets(
    raw_entries: list[tuple[int, str, str | None]],
    limit: int = MAX_COMPARE_TARGETS,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    accepted: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    seen: set[str] = set()

    for row_num, addr, label in raw_entries:
        if addr in seen:
            skipped.append({"row": row_num, "value": addr, "reason": "Duplicate target"})
            continue
        try:
            validate_target(addr)
        except ValueError as exc:
            skipped.append({"row": row_num, "value": addr, "reason": str(exc)})
            continue
        if len(accepted) >= limit:
            skipped.append({"row": row_num, "value": addr, "reason": f"Exceeded maximum {limit} targets per comparison"})
            continue
        seen.add(addr)
        item: dict[str, Any] = {"address": addr}
        if label:
            item["label"] = label[:60]
        accepted.append(item)
    return accepted, skipped


def _build_minimal_sample_xlsx_bytes(rows: list[dict[str, str]]) -> bytes:
    """Fallback stdlib .xlsx archive builder if examples/sample_wallets.xlsx is absent."""
    sheet_rows = ['<row r="1"><c r="A1" t="inlineStr"><is><t>address</t></is></c><c r="B1" t="inlineStr"><is><t>label</t></is></c><c r="C1" t="inlineStr"><is><t>notes</t></is></c></row>']
    for r_i, item in enumerate(rows, start=2):
        a = html_lib.escape(item.get("address", ""))
        l = html_lib.escape(item.get("label", ""))
        n = html_lib.escape(item.get("notes", ""))
        sheet_rows.append(
            f'<row r="{r_i}">'
            f'<c r="A{r_i}" t="inlineStr"><is><t>{a}</t></is></c>'
            f'<c r="B{r_i}" t="inlineStr"><is><t>{l}</t></is></c>'
            f'<c r="C{r_i}" t="inlineStr"><is><t>{n}</t></is></c>'
            "</row>"
        )

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows)}</sheetData>'
        "</worksheet>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Wallets" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    wb_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    root_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    ct_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", ct_xml)
        zf.writestr("_rels/.rels", root_rels_xml)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return buf.getvalue()


def _make_handler(ctx: _ServerContext) -> type[BaseHTTPRequestHandler]:
    class MinerDnaHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            # Suppress noisy default stderr access logs during tests / CLI usage
            return

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, payload: Any) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self._send_bytes(status, raw, "application/json; charset=utf-8")

        def _read_json_body(self, max_bytes: int = MAX_BODY_BYTES) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length")
            if not raw_len:
                return {}
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header") from exc
            if length < 0 or length > max_bytes:
                raise ValueError(f"Request body too large (max {max_bytes} bytes)")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            if not raw:
                return {}
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Expected JSON object payload")
            return parsed

        def _serve_static(self, rel_name: str) -> None:
            if (
                not rel_name
                or "/" in rel_name
                or "\\" in rel_name
                or rel_name in (".", "..")
                or rel_name.startswith(".")
            ):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Static asset not found"})
                return
            fpath = (STATIC_DIR / rel_name).resolve()
            content_type = ALLOWED_STATIC_FILES.get(
                rel_name
            ) or ALLOWED_STATIC_EXT_TYPES.get(fpath.suffix.lower())
            if not content_type:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Static asset not found"})
                return
            if not fpath.is_file() or fpath.parent != STATIC_DIR.resolve():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Static asset missing"})
                return
            self._send_bytes(HTTPStatus.OK, fpath.read_bytes(), content_type)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path in ("/", "/investigate", "/inspect", "/era-index"):
                self._serve_static("index.html")
                return

            if path == "/favicon.ico":
                self._serve_static("minerdna-mark.png")
                return

            if path.startswith("/static/"):
                rel = path[len("/static/") :]
                self._serve_static(rel)
                return

            if path == "/api/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "version": "0.1.0",
                        "arkham_env_configured": bool(os.environ.get("ARKHAM_API_KEY", "").strip()),
                    },
                )
                return

            if path == "/api/presets":
                self._send_json(HTTPStatus.OK, {"presets": PRESETS})
                return

            if path == "/api/sample-import":
                fmt = ((qs.get("format") or ["json"])[0] or "json").strip().lower()
                if fmt == "json":
                    sample_json = EXAMPLES_DIR / "sample_wallets.json"
                    if sample_json.is_file():
                        data = sample_json.read_bytes()
                    else:
                        data = json.dumps(
                            {
                                "description": "MinerDNA wallet import template. Required: 'address'. Optional: 'label', 'notes'.",
                                "wallets": SAMPLE_WALLETS_TEMPLATE,
                            },
                            indent=2,
                        ).encode("utf-8")
                    self._send_bytes(
                        HTTPStatus.OK,
                        data,
                        "application/json; charset=utf-8",
                        {"Content-Disposition": 'attachment; filename="minerdna_sample_wallets.json"'},
                    )
                    return
                if fmt == "xlsx":
                    sample_xlsx = EXAMPLES_DIR / "sample_wallets.xlsx"
                    data = sample_xlsx.read_bytes() if sample_xlsx.is_file() else _build_minimal_sample_xlsx_bytes(SAMPLE_WALLETS_TEMPLATE)
                    self._send_bytes(
                        HTTPStatus.OK,
                        data,
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        {"Content-Disposition": 'attachment; filename="minerdna_sample_wallets.xlsx"'},
                    )
                    return
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unsupported sample format {fmt!r}; expected xlsx or json."})
                return

            if path == "/api/era-index/status":
                explicit_p = _clean_opt_str((qs.get("path") or [None])[0])
                target_p = _resolve_status_path(explicit_p, ctx.era_index_path)
                if not target_p.exists():
                    self._send_json(HTTPStatus.OK, _zero_era_stats(target_p))
                    return
                with EraIndex(target_p) as idx:
                    st = idx.stats()
                    st["exists"] = True
                self._send_json(HTTPStatus.OK, st)
                return

            if path.startswith("/api/export/"):
                item_id = path[len("/api/export/") :].strip("/")
                entry = ctx.store.get(item_id)
                if entry is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Report or inspection ID not found (expired or invalid)."})
                    return
                kind, obj = entry
                fmt = ((qs.get("format") or ["json"])[0] or "json").strip().lower()
                if fmt not in ("json", "html", "pdf"):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unsupported export format {fmt!r}; expected json, html, or pdf."})
                    return

                if fmt == "json":
                    payload = obj.to_dict() if kind == "analysis" else asdict(obj)
                    data = json.dumps(payload, indent=2).encode("utf-8")
                    self._send_bytes(
                        HTTPStatus.OK,
                        data,
                        "application/json; charset=utf-8",
                        {"Content-Disposition": f'attachment; filename="minerdna_{kind}.json"'},
                    )
                    return

                if fmt == "html":
                    if kind != "analysis":
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "HTML dashboard export is available for Compare analyses; use PDF or JSON for Inspect."},
                        )
                        return
                    with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as tmp:
                        tmp_path = Path(tmp.name)
                    try:
                        export_html(obj, tmp_path)
                        raw_html = tmp_path.read_bytes()
                    finally:
                        tmp_path.unlink(missing_ok=True)
                    self._send_bytes(
                        HTTPStatus.OK,
                        raw_html,
                        "text/html; charset=utf-8",
                        {"Content-Disposition": 'attachment; filename="minerdna_report.html"'},
                    )
                    return

                # PDF export via pre-built pdf-creator skill
                with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
                    tmp_pdf = Path(tmp.name)
                try:
                    if kind == "analysis":
                        export_pdf(obj, tmp_pdf)
                    else:
                        export_inspect_pdf(obj, tmp_pdf)
                    raw_pdf = tmp_pdf.read_bytes()
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"PDF export failed: {exc}"})
                    return
                finally:
                    tmp_pdf.unlink(missing_ok=True)

                self._send_bytes(
                    HTTPStatus.OK,
                    raw_pdf,
                    "application/pdf",
                    {"Content-Disposition": f'attachment; filename="minerdna_{kind}.pdf"'},
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint {path!r}"})

        def do_POST(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            max_bytes = MAX_IMPORT_BYTES if path == "/api/import-wallets" else MAX_BODY_BYTES
            try:
                body = self._read_json_body(max_bytes=max_bytes)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if path == "/api/import-wallets":
                self._handle_import_wallets(body)
                return
            if path == "/api/analyze":
                self._handle_analyze(body)
                return
            if path == "/api/inspect":
                self._handle_inspect(body)
                return
            if path == "/api/era-index/index":
                self._handle_era_index(body)
                return
            if path == "/api/era-index/find-slope":
                self._handle_find_slope(body)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint {path!r}"})

        def _handle_import_wallets(self, body: dict[str, Any]) -> None:
            filename = str(body.get("filename") or "").strip().lower()
            b64_data = body.get("content_base64")
            raw_text = body.get("text")

            if isinstance(b64_data, str) and b64_data.strip():
                try:
                    raw_bytes = base64.b64decode(b64_data, validate=True)
                except Exception:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid base64 file content."})
                    return
            elif isinstance(raw_text, str) and raw_text.strip():
                raw_bytes = raw_text.encode("utf-8")
            else:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Provide 'content_base64' or 'text' for wallet import."})
                return

            if filename.endswith(".xlsx") or raw_bytes[:2] == b"PK":
                fmt = "xlsx"
                try:
                    rows = _extract_raw_rows_from_xlsx(raw_bytes)
                    raw_entries = _extract_wallet_entries_from_rows(rows)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
            elif filename.endswith(".json") or raw_bytes.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] in (b"{", b"["):
                fmt = "json"
                try:
                    raw_entries = _extract_wallet_entries_from_json(raw_bytes)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
            else:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Unsupported file format. Upload an Excel (.xlsx) or JSON (.json) file."},
                )
                return

            accepted, skipped = _validate_and_dedup_imported_wallets(raw_entries, limit=MAX_COMPARE_TARGETS)
            if not accepted:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "error": "No valid Bitcoin addresses or block:<height> targets found in uploaded file.",
                        "skipped": skipped,
                    },
                )
                return

            self._send_json(
                HTTPStatus.OK,
                {
                    "format": fmt,
                    "wallets": accepted,
                    "skipped": skipped,
                },
            )

        def _handle_analyze(self, body: dict[str, Any]) -> None:
            raw_targets = body.get("targets")
            if not isinstance(raw_targets, list):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'targets' must be a list of Bitcoin addresses or block:<height>."})
                return
            targets = [str(t).strip() for t in raw_targets if str(t).strip()]
            if not (2 <= len(targets) <= MAX_COMPARE_TARGETS):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": f"Provide between 2 and {MAX_COMPARE_TARGETS} valid targets to compare."},
                )
                return
            for t in targets:
                try:
                    validate_target(t)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

            try:
                deep = bool(body.get("deep", False))
                trace_hops = int(body.get("trace_hops", 2 if deep else 1))
                if not (1 <= trace_hops <= 4):
                    raise ValueError("trace_hops must be between 1 and 4")
                if deep:
                    trace_hops = max(2, trace_hops)
                default_nw = 50 if deep else 0
                neighbor_window = max(0, min(200, int(body.get("neighbor_window", default_nw))))
                cross_chain = bool(body.get("cross_chain", False)) or deep
                max_blocks = max(1, min(100, int(body.get("max_blocks", 10))))
                max_txs = max(10, min(1000, int(body.get("max_txs", 250))))
                threshold = max(0.0, min(100.0, float(body.get("threshold", 65.0))))
            except (TypeError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid parameter: {exc}"})
                return

            arkham_key = _clean_opt_str(body.get("arkham_api_key"))
            use_arkham = bool(body.get("use_arkham", False)) or bool(arkham_key)
            esplora_url = _clean_opt_str(body.get("esplora_url"))
            electrum_url = _clean_opt_str(body.get("electrum_url"))
            rpc_url = _clean_opt_str(body.get("rpc_url"))
            era_path = _clean_opt_str(body.get("era_index"))

            era_idx = _open_optional_era_index(era_path, ctx.era_index_path, ctx.cache_path)
            arkham_meta: dict[str, Any] | None = None
            try:
                with ForensicCache(ctx.cache_path) as cache:
                    fetcher = BitcoinFetcher(
                        cache=cache,
                        max_blocks=max_blocks,
                        max_txs=max_txs,
                        esplora_url=esplora_url,
                        electrum_url=electrum_url,
                        rpc_url=rpc_url,
                        era_index=era_idx,
                    )
                    try:
                        profiles = [
                            fetcher.fetch_target(
                                t,
                                neighbor_window=neighbor_window,
                                check_forks=cross_chain,
                                trace_hops=trace_hops,
                            )
                            for t in targets
                        ]
                    finally:
                        fetcher.close()

                    if use_arkham:
                        arkham_meta = enrich_profiles_with_arkham(profiles, cache=cache, api_key=arkham_key)
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"Blockchain fetch failed: {exc}"})
                return
            finally:
                if era_idx is not None:
                    era_idx.close()

            report = analyze_wallets(profiles, cluster_threshold=threshold)
            report_id = ctx.store.put("analysis", report)
            self._send_json(
                HTTPStatus.OK,
                {
                    "report_id": report_id,
                    "report": report.to_dict(),
                    "arkham_status": arkham_meta,
                    "signal_explanations": SIGNAL_EXPLANATIONS,
                    "patoshi_check_explanations": PATOSHI_CHECK_EXPLANATIONS,
                },
            )

        def _handle_inspect(self, body: dict[str, Any]) -> None:
            target = str(body.get("target") or "").strip()
            try:
                validate_target(target)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            try:
                deep = bool(body.get("deep", False))
                trace_hops = int(body.get("trace_hops", 2 if deep else 1))
                if not (1 <= trace_hops <= 4):
                    raise ValueError("trace_hops must be between 1 and 4")
                if deep:
                    trace_hops = max(2, trace_hops)
                default_nw = 50 if deep else 0
                neighbor_window = max(0, min(200, int(body.get("neighbor_window", default_nw))))
                cross_chain = bool(body.get("cross_chain", False)) or deep
                max_blocks = max(1, min(100, int(body.get("max_blocks", 10))))
                max_txs = max(10, min(1000, int(body.get("max_txs", 250))))
            except (TypeError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid parameter: {exc}"})
                return

            arkham_key = _clean_opt_str(body.get("arkham_api_key"))
            use_arkham = bool(body.get("use_arkham", False)) or bool(arkham_key)
            esplora_url = _clean_opt_str(body.get("esplora_url"))
            electrum_url = _clean_opt_str(body.get("electrum_url"))
            rpc_url = _clean_opt_str(body.get("rpc_url"))
            era_path = _clean_opt_str(body.get("era_index"))

            era_idx = _open_optional_era_index(era_path, ctx.era_index_path, ctx.cache_path)
            arkham_meta: dict[str, Any] | None = None
            try:
                with ForensicCache(ctx.cache_path) as cache:
                    fetcher = BitcoinFetcher(
                        cache=cache,
                        max_blocks=max_blocks,
                        max_txs=max_txs,
                        esplora_url=esplora_url,
                        electrum_url=electrum_url,
                        rpc_url=rpc_url,
                        era_index=era_idx,
                    )
                    try:
                        profile = fetcher.fetch_target(
                            target,
                            neighbor_window=neighbor_window,
                            check_forks=cross_chain,
                            trace_hops=trace_hops,
                        )
                    finally:
                        fetcher.close()

                    if use_arkham:
                        arkham_meta = enrich_profiles_with_arkham([profile], cache=cache, api_key=arkham_key)
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"Blockchain fetch failed: {exc}"})
                return
            finally:
                if era_idx is not None:
                    era_idx.close()

            sa = assess_satoshi_attribution(profile)
            inspect_id = ctx.store.put("inspect", profile)
            self._send_json(
                HTTPStatus.OK,
                {
                    "inspect_id": inspect_id,
                    "profile": asdict(profile),
                    "satoshi_assessment": asdict(sa),
                    "arkham_status": arkham_meta,
                    "patoshi_check_explanations": PATOSHI_CHECK_EXPLANATIONS,
                },
            )

        def _handle_era_index(self, body: dict[str, Any]) -> None:
            try:
                start_h = int(body.get("start", 0))
                end_h = int(body.get("end"))
            except (TypeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'start' and 'end' block heights must be integers."})
                return

            if start_h < 0 or end_h >= BIP34_ACTIVATION_HEIGHT or end_h < start_h:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": f"Heights must satisfy 0 <= start <= end < {BIP34_ACTIVATION_HEIGHT}."},
                )
                return
            if (end_h - start_h + 1) > 500:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Web batch limit is 500 blocks per request; use CLI `minerdna index-era` for larger spans."},
                )
                return

            explicit_p = _clean_opt_str(body.get("path"))
            target_p = _resolve_status_path(explicit_p, ctx.era_index_path)
            esplora_url = _clean_opt_str(body.get("esplora_url"))
            rpc_url = _clean_opt_str(body.get("rpc_url"))

            try:
                with EraIndex(target_p) as era_idx:
                    with ForensicCache(ctx.cache_path) as cache:
                        fetcher = BitcoinFetcher(
                            cache=cache,
                            max_workers=4,
                            esplora_url=esplora_url,
                            rpc_url=rpc_url,
                            era_index=era_idx,
                        )
                        try:
                            idx_res = era_idx.index_height_range(fetcher, start_h, end_h, batch_size=25)
                        finally:
                            fetcher.close()
                    st = era_idx.stats()
                    st["exists"] = True
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"Era indexing failed: {exc}"})
                return

            self._send_json(HTTPStatus.OK, {"index_result": idx_res, "stats": st})

        def _handle_find_slope(self, body: dict[str, Any]) -> None:
            try:
                height = int(body.get("height"))
                window = int(body.get("window", 200))
            except (TypeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'height' and 'window' must be integers."})
                return

            if not (1 <= height < BIP34_ACTIVATION_HEIGHT):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": f"Block height must be between 1 and {BIP34_ACTIVATION_HEIGHT - 1}."},
                )
                return
            window = max(10, min(1000, window))

            explicit_p = _clean_opt_str(body.get("path"))
            target_p = _resolve_status_path(explicit_p, ctx.era_index_path)
            if not target_p.exists():
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "target_height": height,
                        "window_blocks_scanned": 0,
                        "tracks_recovered": 0,
                        "matched_track": None,
                        "sibling_blocks": [],
                        "warning": "No local era index found yet at that path; index a block range first.",
                    },
                )
                return

            with EraIndex(target_p) as era_idx:
                res = era_idx.discover_same_slope_blocks(height, window=window)
            self._send_json(HTTPStatus.OK, res)

    return MinerDnaHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    cache_path: str | Path = DEFAULT_CACHE_PATH,
    era_index_path: str | Path | None = None,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer instance without starting its loop."""
    ctx = _ServerContext(cache_path=cache_path, era_index_path=era_index_path)
    handler_cls = _make_handler(ctx)
    ThreadingHTTPServer.allow_reuse_address = True
    return ThreadingHTTPServer((host, port), handler_cls)


def serve_web(
    host: str = "127.0.0.1",
    port: int = 8000,
    cache_path: str | Path = DEFAULT_CACHE_PATH,
    era_index_path: str | Path | None = None,
    open_browser: bool = True,
) -> int:
    """Run the MinerDNA local web UI server until interrupted."""
    server = create_server(
        host=host,
        port=port,
        cache_path=cache_path,
        era_index_path=era_index_path,
    )
    actual_port = int(server.server_address[1])
    url = f"http://{host}:{actual_port}/"
    print(f"MinerDNA Web UI running at {url}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down MinerDNA Web UI...")
    finally:
        server.shutdown()
        server.server_close()
    return 0
