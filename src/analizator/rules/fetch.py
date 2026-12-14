# FILE: src/analizator/rules/fetch.py
"""HTTPS download with a size cap, hashing, resume and retries. Used ONLY by `rules update`.

A download goes to <dest>.part (+ <dest>.part.json with the server's validator). A broken or
stalled connection is retried (with mirrors in turn) and continues from the bytes already on disk
(Range + If-Range), also in a later run; a changed remote file restarts from zero."""
import hashlib
import http.client
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

CHUNK = 1 << 20
TIMEOUT = 60  # per socket operation: a stalled transfer fails after this and is retried
RETRIES = 8  # attempts in a row without progress; any progress resets the count
BACKOFF_MAX = 60
USER_AGENT = "analizator-rules-update"
Progress = Callable[[int, int | None], None]


@dataclass(frozen=True, slots=True)
class Download:
    url: str
    final_url: str  # after redirects; GitHub "latest" resolves to the release tag
    size: int
    sha256: str
    sha1: str
    fetched_utc: str
    etag: str = ""  # validators for the next conditional request (skip unchanged files)
    last_modified: str = ""


class Incomplete(OSError):
    """Transfer ended early; the bytes so far stay in the .part file."""


class _NotModified(Exception):
    pass


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def __init__(self, hops: list[str]) -> None:
        self.hops = hops

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not newurl.startswith("https://"):
            raise ValueError(f"refusing redirect to non-HTTPS URL {newurl}")
        self.hops.append(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener(hops: list[str] | None = None) -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()  # system trust store; SSL_CERT_FILE honoured
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _HttpsOnly(hops if hops is not None else []))


def _https(urls: Sequence[str]) -> None:
    for u in urls:
        if not u.startswith("https://"):
            raise ValueError(f"only HTTPS sources are allowed: {u}")


def _retryable(exc: BaseException) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in (408, 416, 425, 429) or exc.code >= 500  # 416: stale .part was dropped
    return isinstance(exc, (OSError, http.client.HTTPException))


def fetch(url: str, dest: Path, max_bytes: int, progress: Progress | None = None,
          etag: str = "", last_modified: str = "", mirrors: Sequence[str] = (),
          retries: int = RETRIES, say: Callable[[str], None] | None = None) -> Download | None:
    """Download url (or a mirror with the same file) into dest; ValueError when over max_bytes or
    not HTTPS. With etag/last_modified from the previous download: None when the server says the
    file is unchanged (304, or the same ETag); nothing is written then."""
    urls = [url, *mirrors]
    _https(urls)
    part = dest.with_name(dest.name + ".part")
    failures = 0
    while True:
        src = urls[failures % len(urls)]
        before = part.stat().st_size if part.exists() else 0
        try:
            return _attempt(src, url, dest, part, max_bytes, progress, etag, last_modified)
        except _NotModified:
            return None
        except Exception as exc:
            if not _retryable(exc):
                raise
            grew = part.exists() and part.stat().st_size > before
            failures = 1 if grew else failures + 1
            if failures > retries:
                raise
            wait = min(2 ** failures, BACKOFF_MAX)
            if say:
                have = part.stat().st_size >> 20 if part.exists() else 0
                say(f"{type(exc).__name__}: {exc}; {have} MiB kept, retry {failures}/{retries} in {wait} s"
                    + (f" via {urls[failures % len(urls)]}" if len(urls) > 1 else ""))
            time.sleep(wait)


def _meta_path(part: Path) -> Path:
    return part.with_name(part.name + ".json")


def resume_state(part: Path) -> tuple[int, str, int | None]:
    """Bytes already downloaded, their validator and the file's total (0, "", None = start anew)."""
    try:
        meta = json.loads(_meta_path(part).read_text(encoding="utf-8"))
        have = part.stat().st_size
    except (OSError, ValueError):
        return 0, "", None
    v = meta.get("validator") if isinstance(meta, dict) else None
    total = meta.get("total") if isinstance(meta, dict) and isinstance(meta.get("total"), int) else None
    return (have, v, total) if isinstance(v, str) and v and have > 0 else (0, "", None)


def keep_finished(dest: Path) -> None:
    """A finished download whose build was killed: turn it back into a complete .part, so the
    next fetch() reuses it without the network (NSRL: the published SHA-1 is checked anyway)."""
    part = dest.with_name(dest.name + ".part")
    meta = _meta_path(part)
    if dest.is_file() and meta.is_file():
        os.replace(dest, part)


def _request(src: str, have: int, validator: str, etag: str, last_modified: str) -> urllib.request.Request:
    req = urllib.request.Request(src, headers={"User-Agent": USER_AGENT})
    if have:
        req.add_header("Range", f"bytes={have}-")
        req.add_header("If-Range", validator)  # file changed on the server -> 200 with all of it
        return req
    if etag:
        req.add_header("If-None-Match", etag)
    if last_modified:
        req.add_header("If-Modified-Since", last_modified)
    return req


def _attempt(src: str, url: str, dest: Path, part: Path, max_bytes: int, progress: Progress | None,
             etag: str, last_modified: str) -> Download:
    have, validator, known = resume_state(part)
    if have and have == known:
        n, s256, s1 = _hash_file(part)
        os.replace(part, dest)
        return Download(url, url, n, s256, s1, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), validator, "")
    hops: list[str] = []
    try:
        resp = _opener(hops).open(_request(src, have, validator, etag, last_modified), timeout=TIMEOUT)
    except urllib.error.HTTPError as exc:
        if exc.code == 304 and not have and (etag or last_modified):
            exc.close()
            raise _NotModified from None
        if exc.code == 416 and have:  # range past the end: stale partial file
            _discard(part)
        raise
    with resp:
        new_etag = resp.headers.get("ETag") or ""
        if etag and not have and new_etag == etag:  # server ignored If-None-Match; same file
            raise _NotModified
        try:
            start, total = _span(url, resp, have, max_bytes)
        except ValueError:
            _discard(part)
            raise
        lm = resp.headers.get("Last-Modified") or ""
        _meta_path(part).write_text(json.dumps({"url": url, "validator": new_etag or lm, "total": total}),
                                    encoding="utf-8")
        hashes = _stream(url, resp, part, start, total, max_bytes, progress)
        # GitHub: latest -> releases/download/<tag>/... -> release-assets host; keep the tagged hop
        final = next((h for h in hops if "/releases/download/" in h), resp.geturl())
    n, s256, s1 = hashes if hashes else _hash_file(part)
    os.replace(part, dest)  # <dest>.part.json stays until the caller has built from dest (keep_finished)
    return Download(url, final, n, s256, s1, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), new_etag, lm)


def _discard(part: Path) -> None:
    part.unlink(missing_ok=True)
    _meta_path(part).unlink(missing_ok=True)


def _span(url: str, resp, have: int, max_bytes: int) -> tuple[int, int | None]:  # type: ignore[no-untyped-def]
    """(offset the body starts at, total file size or None)."""
    status = getattr(resp, "status", 200)
    total: int | None
    if status == 206:
        cr = resp.headers.get("Content-Range") or ""
        try:
            first, rest = cr.split(" ", 1)[1].split("-", 1)
            total = int(rest.split("/", 1)[1])
        except (IndexError, ValueError):
            raise ValueError(f"{url}: bad Content-Range {cr!r}") from None
        if int(first) != have:
            raise ValueError(f"{url}: server resumed at {first}, expected {have}")
    else:
        have, length = 0, resp.headers.get("Content-Length")
        total = int(length) if length and length.isdigit() else None
    if total is not None and total > max_bytes:
        raise ValueError(f"{url}: {total} bytes exceeds the limit of {max_bytes}")
    return have, total


def _stream(url: str, resp, part: Path, start: int, total: int | None, max_bytes: int,  # type: ignore[no-untyped-def]
            progress: Progress | None) -> tuple[int, str, str] | None:
    """Write the body at offset start. Hashes when the whole file came in this response, else None."""
    s256, s1, n = hashlib.sha256(), hashlib.sha1(), start
    with open(part, "ab" if start else "wb") as out:
        while chunk := resp.read(CHUNK):
            n += len(chunk)
            if n > max_bytes:
                _discard(part)
                raise ValueError(f"{url}: download exceeds the limit of {max_bytes} bytes")
            if not start:
                s256.update(chunk)
                s1.update(chunk)
            out.write(chunk)
            if progress:
                progress(n, total)
    if total is not None and n != total:
        raise Incomplete(f"{url}: got {n} of {total} bytes")
    return None if start else (n, s256.hexdigest(), s1.hexdigest())


def _hash_file(path: Path) -> tuple[int, str, str]:
    s256, s1, n = hashlib.sha256(), hashlib.sha1(), 0
    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK):
            n += len(chunk)
            s256.update(chunk)
            s1.update(chunk)
    return n, s256.hexdigest(), s1.hexdigest()


def fetch_text(url: str, max_bytes: int = 64 * 1024, mirrors: Sequence[str] = ()) -> str:
    urls = [url, *mirrors]
    _https(urls)
    for i, u in enumerate(urls):
        req = urllib.request.Request(u, headers={"User-Agent": USER_AGENT})
        try:
            with _opener().open(req, timeout=TIMEOUT) as resp:
                data = resp.read(max_bytes + 1)
            break
        except Exception as exc:
            if i == len(urls) - 1 or not _retryable(exc):
                raise
    if len(data) > max_bytes:
        raise ValueError(f"{url}: response larger than {max_bytes} bytes")
    return data.decode("utf-8", "replace")


def release_tag(final_url: str) -> str:
    """GitHub .../releases/download/<tag>/<file> -> <tag>; otherwise ""."""
    parts = final_url.split("/releases/download/", 1)
    return parts[1].split("/", 1)[0] if len(parts) == 2 else ""
