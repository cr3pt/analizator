# FILE: src/analizator/artifacts/browsers.py
"""Browser history and downloads (T-027): Safari, Chromium family, Firefox; macOS and Linux paths.

- Safari: ~/Library/Safari/History.db (history_items + history_visits, Cocoa seconds) and
  Downloads.plist (DownloadHistory).
- Chromium (Chrome, Chromium, Edge, Brave, Vivaldi, Opera): <profile>/History (urls + visits,
  downloads + downloads_url_chains; WebKit microseconds since 1601).
- Firefox: <profile>/places.sqlite (moz_places + moz_historyvisits, Unix microseconds).
Databases are opened from bytes in memory (sqlite_mem); the -wal sidecar is not applied.
"""
import plistlib
import re
import sqlite3
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import Any

from analizator.artifacts.sqlite_mem import ArtifactDbError, columns, open_bytes, read_all, text
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import from_cocoa, from_unix_us, from_webkit_us

MODULE = "browser"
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
    q = ("SELECT v.visit_time, v.title, i.url, i.visit_count FROM history_visits v "
         f"JOIN history_items i ON i.id = v.history_item ORDER BY v.visit_time LIMIT {MAX_ROWS}")
    for r in con.execute(q):
        yield _visit(path, user, "safari", None, _ts(from_cocoa, r[0]), r[2], r[1], {"visit_count": r[3]})


def chromium(con: sqlite3.Connection, path: str, user: str, browser: str, profile: str) -> Iterator[Artifact]:
    if {"url", "visit_time"} <= columns(con, "visits"):
        q = ("SELECT v.visit_time, u.url, u.title, v.transition, u.visit_count FROM visits v "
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
    q = ("SELECT v.visit_date, p.url, p.title, v.visit_type, p.visit_count FROM moz_historyvisits v "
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
    for kind, rx in (("safari", SAFARI_DB), ("chromium", CHROMIUM), ("firefox", FIREFOX)):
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
            hit = _db(e)
            if hit is None:
                continue
            kind, g = hit
            con = open_bytes(read_all(fs, e.path, e.size))
            try:
                if kind == "safari":
                    yield from safari(con, e.path, g["user"])
                elif kind == "chromium":
                    yield from chromium(con, e.path, g["user"], _browser_name(g["browser"]), g["profile"])
                else:
                    yield from firefox(con, e.path, g["user"], g["profile"])
            finally:
                con.close()
        except (OSError, ArtifactDbError, sqlite3.Error, plistlib.InvalidFileException, ValueError) as exc:
            errors.append(f"{e.path}: {exc}")
