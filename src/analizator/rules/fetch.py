# FILE: src/analizator/rules/fetch.py
"""HTTPS download with a size cap, hashing while streaming. Used ONLY by `rules update`."""
import hashlib
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

CHUNK = 1 << 20
TIMEOUT = 60
USER_AGENT = "analizator-rules-update"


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


def _conditional(req: urllib.request.Request, etag: str, last_modified: str) -> None:
    if etag:
        req.add_header("If-None-Match", etag)
    if last_modified:
        req.add_header("If-Modified-Since", last_modified)


def fetch(url: str, dest: Path, max_bytes: int,
          progress: Callable[[int, int | None], None] | None = None,
          etag: str = "", last_modified: str = "") -> Download | None:
    """Stream url into dest (created exclusively). ValueError when over max_bytes or not HTTPS.
    With etag/last_modified from the previous download: None when the server says the file is
    unchanged (304, or the same ETag); nothing is written then."""
    if not url.startswith("https://"):
        raise ValueError(f"only HTTPS sources are allowed: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    _conditional(req, etag, last_modified)
    hops: list[str] = []
    try:
        resp = _opener(hops).open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as exc:
        if exc.code == 304 and (etag or last_modified):
            exc.close()
            return None
        raise
    with resp:
        new_etag = resp.headers.get("ETag") or ""
        if etag and new_etag == etag:  # server ignored If-None-Match but the file is the same
            return None
        n, s256, s1 = _stream(url, resp, dest, max_bytes, progress)
        # GitHub: latest -> releases/download/<tag>/... -> release-assets host; keep the tagged hop
        final = next((h for h in hops if "/releases/download/" in h), resp.geturl())
        lm = resp.headers.get("Last-Modified") or ""
    return Download(url, final, n, s256, s1, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), new_etag, lm)


def _stream(url: str, resp, dest: Path, max_bytes: int,  # type: ignore[no-untyped-def]
            progress: Callable[[int, int | None], None] | None) -> tuple[int, str, str]:
    s256, s1, n = hashlib.sha256(), hashlib.sha1(), 0
    total = resp.headers.get("Content-Length")
    expected = int(total) if total and total.isdigit() else None
    if expected is not None and expected > max_bytes:
        raise ValueError(f"{url}: {expected} bytes exceeds the limit of {max_bytes}")
    with open(dest, "xb") as out:
        while chunk := resp.read(CHUNK):
            n += len(chunk)
            if n > max_bytes:
                raise ValueError(f"{url}: download exceeds the limit of {max_bytes} bytes")
            s256.update(chunk)
            s1.update(chunk)
            out.write(chunk)
            if progress:
                progress(n, expected)
    if expected is not None and n != expected:
        raise ValueError(f"{url}: got {n} of {expected} bytes")
    return n, s256.hexdigest(), s1.hexdigest()


def fetch_text(url: str, max_bytes: int = 64 * 1024) -> str:
    if not url.startswith("https://"):
        raise ValueError(f"only HTTPS sources are allowed: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with _opener().open(req, timeout=TIMEOUT) as resp:
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{url}: response larger than {max_bytes} bytes")
    return data.decode("utf-8", "replace")


def release_tag(final_url: str) -> str:
    """GitHub .../releases/download/<tag>/<file> -> <tag>; otherwise ""."""
    parts = final_url.split("/releases/download/", 1)
    return parts[1].split("/", 1)[0] if len(parts) == 2 else ""
