# FILE: src/analizator/plugins/standard/browsers.py
"""Browser history and downloads (T-027): Safari, Chromium family, Firefox; macOS, Windows and Linux paths.

- Safari: ~/Library/Safari/History.db (history_items + history_visits, Cocoa seconds) and
  Downloads.plist (DownloadHistory).
- Chromium (Chrome, Chromium, Edge, Brave, Vivaldi, Opera): <profile>/History (urls + visits,
  downloads + downloads_url_chains; WebKit microseconds since 1601).
- Firefox: <profile>/places.sqlite (moz_places + moz_historyvisits, Unix microseconds).
SQLite snapshots include committed WAL frames when available.
"""
import plistlib
import re
import sqlite3
from collections.abc import Iterable, Iterator
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from analizator.artifacts.sqlite_mem import (
    MAX_DB,
    SQLITE_MAGIC,
    ArtifactDbError,
    columns,
    open_bytes,
    read_all,
    text,
)
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import from_cocoa, from_filetime, from_unix_us, from_webkit_us

MODULE = "browser"
DEEP_MODULE = "browser.deep_search"
MAX_ROWS = 500_000
MAX_PLIST = 32 << 20
_USER = r"(?P<user>/Users/[^/]+|/home/[^/]+|/root)"
SAFARI_DB = re.compile(_USER + r"/Library/(?:Containers/com\.apple\.Safari/Data/Library/)?Safari/History\.db$")
SAFARI_DL = re.compile(_USER + r"/Library/(?:Containers/com\.apple\.Safari/Data/Library/)?Safari/Downloads\.plist$")
CHROMIUM = re.compile(_USER + r"/(?:Library/Application Support|\.config|snap/[^/]+/common/\.config)/"
                      r"(?P<browser>Google/Chrome|google-chrome|Chromium|chromium|Microsoft Edge|microsoft-edge|"
                      r"BraveSoftware/Brave-Browser|Vivaldi|vivaldi|com\.operasoftware\.Opera|opera)"
                      r"/(?P<profile>[^/]+)/History$")
FIREFOX = re.compile(_USER + r"/(?:Library/Application Support/Firefox|\.mozilla/firefox|snap/firefox/common/"
                     r"\.mozilla/firefox)/(?:Profiles/)?(?P<profile>[^/]+)/places\.sqlite$")
WIN_CHROME = re.compile(_USER + r"/AppData/Local/(?P<browser>Google/Chrome|Microsoft/Edge|Chromium|"
                        r"BraveSoftware/Brave-Browser|Vivaldi)/User Data/(?P<profile>[^/]+)/(?:Archived )?History$",
                        re.I)
WIN_FF = re.compile(_USER + r"/AppData/Roaming/Mozilla/Firefox/Profiles/(?P<profile>[^/]+)/places\.sqlite$", re.I)
WIN_OPERA = re.compile(_USER + r"/AppData/Roaming/Opera Software/(?P<browser>Opera[^/]*)/"
                       r"(?:(?P<profile>[^/]+)/)?History$", re.I)
_DATE_MAX = 1 << 62


def _ts(conv: Any, v: Any) -> int | None:
    if not isinstance(v, int | float) or not 0 < v < _DATE_MAX:
        return None
    try:
        ns = conv(v)
    except (OverflowError, ValueError):
        return None
    return ns if 0 < ns < 4_102_444_800 * 10**9 else None  # before 2100


def _visit(path: str, user: str, browser: str, profile: str | None, ts: int | None, url: Any,
           title: Any, extra: dict[str, object]) -> Artifact:
    return Artifact(MODULE, "browser_visit", path, ts, {
        "severity": "info", "browser": browser, "user": user.rsplit("/", 1)[-1], "profile": profile,
        "url": text(url, 4096), "title": text(title, 1000), **extra})


def safari(con: sqlite3.Connection, path: str, user: str) -> Iterator[Artifact]:
    if not {"history_item", "visit_time"} <= columns(con, "history_visits"):
        raise ArtifactDbError("history_visits missing or unknown schema")
    title = "v.title" if "title" in columns(con, "history_visits") else "NULL"
    count = "i.visit_count" if "visit_count" in columns(con, "history_items") else "NULL"
    q = (f"SELECT v.visit_time, {title}, i.url, {count} FROM history_visits v "
         f"JOIN history_items i ON i.id = v.history_item ORDER BY v.visit_time LIMIT {MAX_ROWS}")
    for r in con.execute(q):
        yield _visit(path, user, "safari", None, _ts(from_cocoa, r[0]), r[2], r[1], {"visit_count": r[3]})


def chromium(con: sqlite3.Connection, path: str, user: str, browser: str, profile: str) -> Iterator[Artifact]:
    if {"url", "visit_time"} <= columns(con, "visits"):
        urls = columns(con, "urls")
        title = "u.title" if "title" in urls else "NULL"
        count = "u.visit_count" if "visit_count" in urls else "NULL"
        transition = "v.transition" if "transition" in columns(con, "visits") else "NULL"
        q = (f"SELECT v.visit_time, u.url, {title}, {transition}, {count} FROM visits v "
             f"JOIN urls u ON u.id = v.url ORDER BY v.visit_time LIMIT {MAX_ROWS}")
        for r in con.execute(q):
            yield _visit(path, user, browser, profile, _ts(from_webkit_us, r[0]), r[1], r[2],
                         {"transition": (r[3] & 0xFF) if isinstance(r[3], int) else None, "visit_count": r[4]})
    cols = columns(con, "downloads")
    if {"id", "target_path", "start_time"} <= cols:
        chains = _chains(con)
        opt = [c for c in ("end_time", "received_bytes", "total_bytes", "state", "danger_type", "referrer",
                           "tab_url", "mime_type") if c in cols]
        q = f"SELECT id, target_path, start_time, {', '.join(opt) or 'NULL'} FROM downloads LIMIT {MAX_ROWS}"
        for r in con.execute(q):
            d = dict(zip(opt, r[3:], strict=False))
            yield Artifact(MODULE, "browser_download", path, _ts(from_webkit_us, r[2]), {
                "severity": "info", "browser": browser, "user": user.rsplit("/", 1)[-1], "profile": profile,
                "target_path": text(r[1], 4096), "urls": chains.get(r[0], []),
                "end_ns": _ts(from_webkit_us, d.pop("end_time", None)),
                **{k: (text(v, 4096) if isinstance(v, str | bytes) else v) for k, v in d.items()}})


def _chains(con: sqlite3.Connection) -> dict[int, list[str]]:
    if not {"id", "chain_index", "url"} <= columns(con, "downloads_url_chains"):
        return {}
    out: dict[int, list[str]] = {}
    for r in con.execute(f"SELECT id, url FROM downloads_url_chains ORDER BY id, chain_index LIMIT {MAX_ROWS}"):
        chain = out.setdefault(r[0], [])
        if len(chain) < 20:
            chain.append(text(r[1], 4096) or "")
    return out


def firefox(con: sqlite3.Connection, path: str, user: str, profile: str) -> Iterator[Artifact]:
    if not {"place_id", "visit_date"} <= columns(con, "moz_historyvisits"):
        raise ArtifactDbError("moz_historyvisits missing or unknown schema")
    places = columns(con, "moz_places")
    title = "p.title" if "title" in places else "NULL"
    count = "p.visit_count" if "visit_count" in places else "NULL"
    transition = "v.visit_type" if "visit_type" in columns(con, "moz_historyvisits") else "NULL"
    q = (f"SELECT v.visit_date, p.url, {title}, {transition}, {count} FROM moz_historyvisits v "
         f"JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date LIMIT {MAX_ROWS}")
    for r in con.execute(q):
        yield _visit(path, user, "firefox", profile, _ts(from_unix_us, r[0]), r[1], r[2],
                     {"transition": r[3], "visit_count": r[4]})


def safari_downloads(data: bytes, path: str, user: str) -> Iterator[Artifact]:
    root = plistlib.loads(data)
    items = root.get("DownloadHistory", []) if isinstance(root, dict) else []
    for it in items[:MAX_ROWS] if isinstance(items, list) else []:
        if not isinstance(it, dict):
            continue
        added = it.get("DownloadEntryDateAddedKey")
        done = it.get("DownloadEntryDateFinishedKey")
        yield Artifact(MODULE, "browser_download", path, _dt(added), {
            "severity": "info", "browser": "safari", "user": user.rsplit("/", 1)[-1], "profile": None,
            "target_path": text(it.get("DownloadEntryPath"), 4096), "urls": [text(it.get("DownloadEntryURL"), 4096)],
            "end_ns": _dt(done), "total_bytes": it.get("DownloadEntryProgressTotalToLoad")
            if isinstance(it.get("DownloadEntryProgressTotalToLoad"), int | float) else None})


def _dt(v: Any) -> int | None:
    """plistlib returns NAIVE datetimes in UTC; .timestamp() on a naive value would apply the
    examiner's local time zone (Safari Downloads.plist dates were off by the host's UTC offset)."""
    if not isinstance(v, datetime):
        return None
    v = v if v.tzinfo else v.replace(tzinfo=UTC)
    return int(v.timestamp() * 1e9)


def _db(entry: FileEntry) -> tuple[str, dict[str, str]] | None:
    if m := re.fullmatch(_USER + r"/AppData/Local/Microsoft/Windows/WebCache/WebCacheV(?:01|24)\.dat",
                         entry.path, re.I):
        return "webcache", m.groupdict()
    if m := re.fullmatch(_USER + r"/Library/Safari/History\.plist", entry.path, re.I):
        return "safari", m.groupdict()
    for kind, rx in (("safari", SAFARI_DB), ("chromium", CHROMIUM), ("firefox", FIREFOX),
                     ("chromium", WIN_CHROME), ("chromium", WIN_OPERA), ("firefox", WIN_FF)):
        if m := rx.match(entry.path):
            return kind, m.groupdict()
    return None


def _browser_name(raw: str) -> str:
    low = raw.lower()
    for key in ("edge", "brave", "vivaldi", "opera", "chromium", "chrome"):
        if key in low:
            return key
    return low


def scan_browsers(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        if e.kind != "file" or not e.allocated:
            continue
        try:
            if m := SAFARI_DL.match(e.path):
                if e.size > MAX_PLIST:
                    raise ArtifactDbError(f"{e.size} bytes exceeds {MAX_PLIST}")
                yield from safari_downloads(read_all(fs, e.path, e.size), e.path, m["user"])
                continue
            if _db(e) is None:
                continue
            yield from history(fs, e, errors)
        except (OSError, ArtifactDbError, sqlite3.Error, plistlib.InvalidFileException, ValueError) as exc:
            errors.append(f"{e.path}: {exc}")


def deep_candidate(entry: FileEntry) -> bool:
    """Only allocated non-profile files large enough to have a SQLite database header."""
    return (entry.kind == "file" and entry.allocated and entry.size >= 100
            and _db(entry) is None and SAFARI_DL.match(entry.path) is None)


def scan_deep_browsers(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    """Probe the magic, then parse only SQLite files with a supported browser schema."""
    read_header = getattr(fs, "read_header", None)
    for entry in entries:
        if not deep_candidate(entry):
            continue
        try:
            prefix = (read_header(entry, len(SQLITE_MAGIC)) if read_header is not None
                      else fs.read(entry.path, 0, len(SQLITE_MAGIC)))
            if len(prefix) != len(SQLITE_MAGIC):
                raise ArtifactDbError("short file header")
            if prefix != SQLITE_MAGIC:
                continue
            yield from deep_history(fs, entry, errors)
        except (OSError, ArtifactDbError, sqlite3.Error, ValueError) as exc:
            errors.append(f"{entry.path}: {exc}")


def deep_history(fs: FileSystem, entry: FileEntry, errors: list[str]) -> Iterator[Artifact]:
    for hit in history(fs, entry, errors, deep=True):
        # A relocated database does not identify a user or profile.
        yield replace(hit, module=DEEP_MODULE,
                      data={**hit.data, "user": None, "profile": None, "discovery": "sqlite_schema"})


def _deep_schema(con: sqlite3.Connection) -> str | None:
    tables = {r["name"]: r["type"] for r in con.execute("PRAGMA main.table_list")}

    def has(table: str, *fields: str) -> bool:
        return tables.get(table) == "table" and set(fields) <= columns(con, table)

    if has("moz_places", "id", "url") and has("moz_historyvisits", "place_id", "visit_date"):
        return "firefox"
    if has("history_items", "id", "url") and has("history_visits", "history_item", "visit_time"):
        return "safari"
    if has("urls", "id", "url") and has("visits", "url", "visit_time") and all(
            tables.get(name, "table") == "table" for name in ("downloads", "downloads_url_chains")):
        return "chromium"
    # A generic "downloads" table alone does not identify a browser database.
    return None


def history(fs: FileSystem, entry: FileEntry, errors: list[str], *, deep: bool = False) -> Iterator[Artifact]:
    """One selected history, even from a copied profile. Identify the schema in the worker."""
    from analizator.preview.sqlite_wal import apply_wal

    path = entry.path
    hit = _db(entry)
    meta = hit[1] if hit else {}
    user = meta.get("user", "")
    profile = meta.get("profile") or path.rpartition("/")[0].rpartition("/")[2]
    if not deep and path.lower().endswith(("/webcachev01.dat", "/webcachev24.dat")):
        yield from webcache(fs, entry, user, errors)
        return
    data = read_all(fs, path, entry.size)
    if not deep and path.lower().endswith("/history.plist"):
        root = plistlib.loads(data)
        items = root.get("WebHistoryDates", []) if isinstance(root, dict) else []
        if not isinstance(items, list):
            raise ArtifactDbError("unknown history plist")
        for item in items[:MAX_ROWS]:
            if isinstance(item, dict) and item.get(""):
                try:
                    date = float(item.get("lastVisitedDate", 0))
                except (TypeError, ValueError, OverflowError):
                    date = 0
                yield _visit(path, user, "safari", None, _ts(from_cocoa, date), item[""], item.get("title"), {})
        return
    if deep and not data.startswith(SQLITE_MAGIC):
        raise ArtifactDbError("SQLite header changed during read")
    if data[18:20] == b"\x02\x02" and data.startswith(SQLITE_MAGIC):
        try:
            wal = fs.stat(path + "-wal")
        except (OSError, AttributeError):
            wal = None
        if wal and wal.kind == "file" and wal.allocated and wal.size:
            try:
                raw = read_all(fs, wal.path, wal.size, 64 << 20)
                size = int.from_bytes(data[16:18], "big")
                if int.from_bytes(raw[8:12], "big") != (65536 if size == 1 else size):
                    raise ArtifactDbError("WAL page size mismatch")
                result = apply_wal(data, raw, MAX_DB)
                if result is None:
                    raise ArtifactDbError("invalid or oversized WAL")
                data = result.data
                if result.ignored:
                    errors.append(f"{path}: ignored {result.ignored} WAL frames")
            except (OSError, ArtifactDbError) as exc:
                errors.append(f"{path}: main database only ({exc})")
        # deserialize() cannot open a WAL sidecar. Change the private snapshot only.
        data = data[:18] + b"\x01\x01" + data[20:]
    con = open_bytes(data)
    try:
        schema = _deep_schema(con) if deep else None
        if deep and schema is None:
            return  # ordinary SQLite database, not an error
        if schema == "firefox" or (not deep and columns(con, "moz_historyvisits")):
            yield from firefox(con, path, user, profile)
        elif schema == "safari" or (not deep and columns(con, "history_visits")):
            yield from safari(con, path, user)
        elif schema == "chromium" or (not deep and (columns(con, "visits") or columns(con, "downloads"))):
            yield from chromium(con, path, user, _browser_name(meta.get("browser", "chromium")), profile)
        else:
            raise ArtifactDbError("unrecognized browser history schema")
    finally:
        con.close()


def webcache(fs: FileSystem, entry: FileEntry, user: str, errors: list[str]) -> Iterator[Artifact]:
    """Only IE/legacy Edge History containers. Cached resources are not evidence of a visit."""
    from analizator.preview.ese_db import EseError, catalog, rows
    from analizator.preview.ese_pages import Pages, read_header

    class Source:
        size = entry.size

        def read(self, offset: int, length: int) -> bytes:
            return fs.read(entry.path, offset, length)

    src = Source()
    header = read_header(src)
    if header.state != 3:
        errors.append(f"{entry.path}: unclean ESE database, transaction logs not applied")
    pages = Pages(src, header)
    tables = {t.name.casefold(): t for t in catalog(pages)}
    if "containers" not in tables:
        raise ArtifactDbError("Missing WebCache Containers")

    def records(key: str) -> Iterator[dict[str, Any]]:
        table = tables[key]
        names = [(col.name or "").casefold() for col in table.columns]
        for values in rows(pages, table, MAX_ROWS):
            yield dict(zip(names, values, strict=True))

    for container in records("containers"):
        if str(container.get("name", "")).rstrip("\0").casefold() != "history":
            continue
        key = f"container_{container.get('containerid')}"
        if key not in tables:
            continue
        try:
            for item in records(key):
                url = text(item.get("url"), 4096)
                if url:
                    clean = re.sub(r"^Visited: [^@]*@(?=[a-z]+:)", "", url, flags=re.I)
                    count = item.get("accesscount")
                    yield _visit(entry.path, user, "WebCache", key, _ts(from_filetime, item.get("accessedtime")),
                                 clean, None, {"visit_count": count if type(count) is int else None, "raw_url": url})
        except EseError as exc:
            errors.append(f"{entry.path}: {key}: {exc}")
