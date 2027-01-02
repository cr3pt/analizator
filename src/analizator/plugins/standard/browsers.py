# FILE: src/analizator/plugins/standard/browsers.py
"""Browser history and downloads (T-027): Safari, Chromium family, Firefox; macOS, Windows and Linux paths.

- Safari: ~/Library/Safari/History.db (history_items + history_visits, Cocoa seconds) and
  Downloads.plist (DownloadHistory).
- Chromium (Chrome, Chromium, Edge, Brave, Vivaldi, Opera): <profile>/History (urls + visits,
  downloads + downloads_url_chains; WebKit microseconds since 1601).
- Firefox: <profile>/places.sqlite (moz_places + moz_historyvisits, Unix microseconds).
SQLite snapshots include committed WAL frames when available.
"""
import io
import plistlib
import re
import sqlite3
from collections.abc import Callable, Iterable, Iterator
from dataclasses import replace
from datetime import UTC, datetime
from itertools import batched, groupby
from typing import Any
from xml.parsers.expat import ExpatError

from analizator.artifacts.sqlite_evidence import open_evidence
from analizator.artifacts.sqlite_mem import (
    SQLITE_MAGIC,
    ArtifactDbError,
    QueryDb,
    columns,
    text,
)
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.native_core import kernel
from analizator.timeutil import from_cocoa, from_filetime, from_unix_us, from_webkit_us

_history_schema = kernel("history_schema")


MODULE = "browser"
DEEP_MODULE = "browser.deep_search"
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


def _ordered(values: str, source: str, stamp: str, tie: str) -> str:
    """Keep source rows in ascending timestamp order with unknown values first."""
    # These are fixed expressions chosen here, never SQL assembled from DB values.
    when = f"CASE WHEN typeof({stamp}) IN ('integer', 'real') AND {stamp} > 0 AND {stamp} < {_DATE_MAX} THEN {stamp} END"
    return (f"SELECT {values}, {when} AS browser_stamp, {tie} AS browser_tie {source} "
            f"ORDER BY browser_stamp ASC, browser_tie ASC")


def safari(con: QueryDb, path: str, user: str, errors: list[str]) -> Iterator[Artifact]:
    visits = columns(con, "history_visits")
    if not {"history_item", "visit_time"} <= visits:
        raise ArtifactDbError("history_visits missing or unknown schema")
    title = "v.title" if "title" in visits else "NULL"
    count = "i.visit_count" if "visit_count" in columns(con, "history_items") else "NULL"
    tie = "v.id" if "id" in visits else "v.history_item"
    source = "FROM history_visits v JOIN history_items i ON i.id = v.history_item"
    query = _ordered(f"v.visit_time, {title}, i.url, {count}", source, "v.visit_time", tie)
    for r in con.execute(query):
        yield _visit(path, user, "safari", None, _ts(from_cocoa, r[0]), r[2], r[1], {"visit_count": r[3]})


def chromium(con: QueryDb, path: str, user: str, browser: str, profile: str,
             errors: list[str]) -> Iterator[Artifact]:
    visits = columns(con, "visits")
    if {"url", "visit_time"} <= visits:
        urls = columns(con, "urls")
        title = "u.title" if "title" in urls else "NULL"
        count = "u.visit_count" if "visit_count" in urls else "NULL"
        transition = "v.transition" if "transition" in visits else "NULL"
        tie = "v.id" if "id" in visits else "v.url"
        source = "FROM visits v JOIN urls u ON u.id = v.url"
        values = f"v.visit_time, u.url, {title}, {transition}, {count}"
        query = _ordered(values, source, "v.visit_time", tie)
        for r in con.execute(query):
            yield _visit(path, user, browser, profile, _ts(from_webkit_us, r[0]), r[1], r[2],
                         {"transition": (r[3] & 0xFF) if isinstance(r[3], int) else None, "visit_count": r[4]})
    cols = columns(con, "downloads")
    if {"id", "target_path", "start_time"} <= cols:
        source = "FROM downloads"
        opt = [c for c in ("end_time", "received_bytes", "total_bytes", "state", "danger_type", "referrer",
                           "tab_url", "mime_type") if c in cols]
        values = ", ".join(["id", "target_path", "start_time", *opt])
        query = _ordered(values, source, "start_time", "id")
        chain_start = 5 + len(opt)
        if {"id", "chain_index", "url"} <= columns(con, "downloads_url_chains"):
            query = (f"SELECT d.*, c.id, c.url FROM ({query}) d LEFT JOIN downloads_url_chains c ON c.id = d.id "
                     f"ORDER BY d.browser_stamp, d.browser_tie, c.chain_index, c.url COLLATE BINARY")
        for download_id, rows in groupby(con.execute(query), key=lambda row: row[0]):
            r = next(rows)
            opt_values = dict(zip(opt, r[3:3 + len(opt)], strict=True))
            # The first row was consumed with next(); continue this same iterator.
            pages = batched(_redirect_urls(r, rows, chain_start), 20, strict=False)  # noqa: B031
            ts = _ts(from_webkit_us, r[2])
            details = {"severity": "info", "browser": browser, "user": user.rsplit("/", 1)[-1],
                       "profile": profile, "target_path": text(r[1], 4096), "download_id": download_id}
            yield Artifact(MODULE, "browser_download", path, ts, {
                **details, "urls": list(next(pages, ())),
                "end_ns": _ts(from_webkit_us, opt_values.pop("end_time", None)),
                **{k: (text(v, 4096) if isinstance(v, str | bytes) else v) for k, v in opt_values.items()}})
            for i, page in enumerate(pages, 1):
                yield Artifact(MODULE, "browser_download_redirects", path, ts, {
                    **details, "urls": list(page), "redirect_offset": i * 20})


def _redirect_urls(first: sqlite3.Row, others: Iterator[sqlite3.Row], index: int) -> Iterator[str]:
    if len(first) <= index or first[index] is None:
        return
    yield text(first[index + 1], 4096) or ""
    for row in others:
        yield text(row[index + 1], 4096) or ""


def firefox(con: QueryDb, path: str, user: str, profile: str, errors: list[str]) -> Iterator[Artifact]:
    visits = columns(con, "moz_historyvisits")
    if not {"place_id", "visit_date"} <= visits:
        raise ArtifactDbError("moz_historyvisits missing or unknown schema")
    places = columns(con, "moz_places")
    title = "p.title" if "title" in places else "NULL"
    count = "p.visit_count" if "visit_count" in places else "NULL"
    transition = "v.visit_type" if "visit_type" in visits else "NULL"
    tie = "v.id" if "id" in visits else "v.place_id"
    source = "FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id"
    values = f"v.visit_date, p.url, {title}, {transition}, {count}"
    query = _ordered(values, source, "v.visit_date", tie)
    for r in con.execute(query):
        yield _visit(path, user, "firefox", profile, _ts(from_unix_us, r[0]), r[1], r[2],
                     {"transition": r[3], "visit_count": r[4]})


class _PlistSource(io.RawIOBase):
    """Binary plists seek to the trailer and object offsets. XML reads sequentially."""

    def __init__(self, fs: FileSystem, entry: FileEntry) -> None:
        super().__init__()
        self.fs, self.entry, self.pos = fs, entry, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_CUR:
            offset += self.pos
        elif whence == io.SEEK_END:
            offset += self.entry.size
        elif whence != io.SEEK_SET:
            raise ValueError("invalid seek mode")
        if not 0 <= offset <= self.entry.size:
            raise OSError("invalid plist offset")
        self.pos = offset
        return offset

    def readinto(self, target) -> int:
        size = min(len(target), 1 << 20, self.entry.size - self.pos)
        if not size:
            return 0
        data = self.fs.read(self.entry.path, self.pos, size)
        if not data or len(data) > size:
            raise OSError("invalid or short plist read")
        target[:len(data)] = data
        self.pos += len(data)
        return len(data)


def _plist(fs: FileSystem, entry: FileEntry) -> Any:
    try:
        with io.BufferedReader(_PlistSource(fs, entry), buffer_size=64 << 10) as stream:
            return plistlib.load(stream)
    except (ValueError, OverflowError, RecursionError, ExpatError, plistlib.InvalidFileException, TypeError) as exc:
        raise ArtifactDbError("invalid Safari plist") from exc


def safari_downloads(data: bytes, path: str, user: str,
                     errors: list[str] | None = None) -> Iterator[Artifact]:
    yield from _downloads(plistlib.loads(data), path, user)


def _downloads(root: Any, path: str, user: str) -> Iterator[Artifact]:
    items = root.get("DownloadHistory") if isinstance(root, dict) else None
    if not isinstance(items, list):
        raise ArtifactDbError("unknown Safari download history plist")
    for it in items:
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


def classified_candidate(entry: FileEntry, file_type: str) -> bool:
    """A SQLite candidate must be inside a recognized browser profile; schema is checked later."""
    if entry.kind != "file" or not entry.allocated:
        return False
    if file_type == "sqlite":
        if _db(entry) is not None:
            return True
        parent = entry.path.rpartition("/")[0]
        if not parent or entry.path.endswith(("-wal", "-shm", "-journal")):
            return False
        return any(rx.match(parent + "/" + name) for rx, name in (
            (SAFARI_DB, "History.db"), (WIN_CHROME, "History"), (CHROMIUM, "History"),
            (WIN_OPERA, "History"), (FIREFOX, "places.sqlite"), (WIN_FF, "places.sqlite"),
        ))
    # Keep supported legacy/profile-specific sources that require a different parser.
    path = entry.path.casefold()
    return bool((path.endswith(("/webcachev01.dat", "/webcachev24.dat", "/history.plist"))
                 and _db(entry) is not None) or SAFARI_DL.match(entry.path))


def scan_browsers(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str], *,
                  trace: Any = None, classified: bool = False) -> Iterator[Artifact]:
    for e in entries:
        if e.kind != "file" or not e.allocated:
            continue
        m = SAFARI_DL.match(e.path)
        known = _db(e) is not None
        if not classified and m is None and not known:
            continue
        if trace is not None:
            trace.record(e, detector="browsers", state="assigned")
        before = len(errors), len(getattr(fs, "errors", ()))
        recognized = False

        def outcome(is_history: bool) -> None:
            nonlocal recognized
            recognized = is_history

        try:
            if m is not None:
                yield from _downloads(_plist(fs, e), e.path, m["user"])
                recognized = True
                records = iter(())
            elif known:
                records = history(fs, e, errors, outcome=outcome)
            else:
                records = (replace(row, data={**row.data, "user": None, "profile": None,
                                             "discovery": "profile_sqlite_schema"})
                           for row in history(fs, e, errors, deep=True, outcome=outcome))
            yield from records
        except (OSError, ArtifactDbError, sqlite3.Error, plistlib.InvalidFileException, ValueError) as exc:
            errors.append(f"{e.path}: {exc}")
        if trace is not None:
            if before != (len(errors), len(getattr(fs, "errors", ()))):
                trace.record(e, detector="browsers", state="failed", reason="parser_warning")
            elif recognized:
                trace.record(e, detector="browsers", state="checked")
            else:
                trace.record(e, detector="browsers", state="skipped", reason="not_browser_schema")


def standard_candidate(entry: FileEntry) -> bool:
    """A supported canonical browser location, before validating file format."""
    return entry.kind == "file" and entry.allocated and (_db(entry) is not None or SAFARI_DL.match(entry.path) is not None)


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


def _deep_schema(con: QueryDb) -> str | None:
    tables = {r["name"]: r["type"] for r in con.execute("PRAGMA main.table_list")}

    if _history_schema:
        return _history_schema(tables, lambda name: columns(con, name))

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


def history(fs: FileSystem, entry: FileEntry, errors: list[str], *, deep: bool = False,
            outcome: Callable[[bool], None] | None = None) -> Iterator[Artifact]:
    """One selected history, even from a copied profile. Identify the schema in the worker."""
    path = entry.path
    hit = _db(entry)
    meta = hit[1] if hit else {}
    user = meta.get("user", "")
    profile = meta.get("profile") or path.rpartition("/")[0].rpartition("/")[2]
    if not deep and path.lower().endswith(("/webcachev01.dat", "/webcachev24.dat")):
        yield from webcache(fs, entry, user, errors)
        if outcome is not None:
            outcome(True)
        return
    if not deep and path.lower().endswith("/history.plist"):
        root = _plist(fs, entry)
        items = root.get("WebHistoryDates") if isinstance(root, dict) else None
        if not isinstance(items, list):
            raise ArtifactDbError("unknown history plist")
        for item in items:
            if isinstance(item, dict) and item.get(""):
                try:
                    date = float(item.get("lastVisitedDate", 0))
                except (TypeError, ValueError, OverflowError):
                    date = 0
                yield _visit(path, user, "safari", None, _ts(from_cocoa, date), item[""], item.get("title"), {})
        if outcome is not None:
            outcome(True)
        return
    con = open_evidence(fs, entry, errors)
    try:
        schema = _deep_schema(con) if deep else None
        if deep and schema is None:
            if outcome is not None:
                outcome(False)
            return  # ordinary SQLite database, not an error
        if schema == "firefox" or (not deep and columns(con, "moz_historyvisits")):
            yield from firefox(con, path, user, profile, errors)
        elif schema == "safari" or (not deep and columns(con, "history_visits")):
            yield from safari(con, path, user, errors)
        elif schema == "chromium" or (not deep and (columns(con, "visits") or columns(con, "downloads"))):
            yield from chromium(con, path, user, _browser_name(meta.get("browser", "chromium")), profile, errors)
        else:
            raise ArtifactDbError("unrecognized browser history schema")
    finally:
        con.close()
    if outcome is not None:
        outcome(True)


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
        warnings: set[str] = set()
        try:
            for values in rows(pages, table, None, warnings=warnings):
                yield dict(zip(names, values, strict=True))
        finally:
            errors.extend(f"{entry.path}: WebCache table {key}: {warning}; results are partial"
                          for warning in sorted(warnings))

    for container in records("containers"):
        if str(container.get("name", "")).rstrip("\0").casefold() != "history":
            continue
        key = f"container_{container.get('containerid')}"
        if key not in tables:
            errors.append(f"{entry.path}: missing WebCache history table {key}; results are partial")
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
