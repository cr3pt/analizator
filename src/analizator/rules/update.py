# FILE: src/analizator/rules/update.py
"""`rules update`: download, check, build and install the selected sources (T-042a)."""
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from analizator.rules import build
from analizator.rules.catalog import Source
from analizator.rules.fetch import (
    Download,
    fetch,
    fetch_text,
    keep_finished,
    release_tag,
    resume_state,
)
from analizator.rules.store import Store

Say = Callable[[str], None]


def _say(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def plan(sources: list[Source], store: Store) -> list[str]:
    lines = [f"target: {store.root}"]
    for s in sources:
        cur = store.entry(s.name)
        have = f"installed {cur.get('version') or '?'}, fetched again only if changed" if cur else "not installed"
        lines.append(f"- {s.name} ({s.size_hint}, {have}): {s.url}\n    licence: {s.license}")
    return lines


def _progress(say: Say, name: str) -> Callable[[int, int | None], None]:
    step = [256 << 20]

    def tick(n: int, total: int | None) -> None:
        # large downloads only (NSRL): every 256 MiB, and the last chunk (else it stopped at 17664/17905)
        if n >= step[0] or (n == total and step[0] > 256 << 20):
            step[0] = n + (256 << 20)
            say(f"progress: {name}: {n >> 20} MiB" + (f" / {total >> 20} MiB" if total else ""))
    return tick


def _build(s: Source, dl: Download, path: Path, staged: Path, sandbox: bool, expected: str,
           say: Say = _say) -> dict[str, Any]:
    match s.kind:
        case "yara":
            return build.build_yara(s, path, staged, sandbox)
        case "sigma":
            return build.build_sigma(s, path, staged)
        case "attack":
            return build.build_attack(s, path, staged)
        case "nsrl":
            return build.build_nsrl(s, path, staged, expected, dl.sha1, say)
    raise ValueError(f"unknown kind {s.kind}")


def summary(stats: dict[str, Any]) -> str:
    return ", ".join(f"{k}={v}" for k, v in stats.items() if not isinstance(v, dict) and "sha" not in k)


def update_clamav(s: Source, store: Store, sandbox: bool, say: Say) -> dict[str, Any]:
    """No direct download: the host's freshclam fetches (incrementally) into the staging copy."""
    from analizator.rules.clamav import build_clamav

    with store.staging(s.name) as staged:
        stats = build_clamav(staged, store.path(s.name) if store.entry(s.name) else None, sandbox, say)
        entry = {"kind": s.kind, "url": s.url, "license": s.license, "version": stats.pop("version"),
                 "stats": stats}
        store.commit(s.name, staged, entry)
    say(f"{s.name}: installed {entry['version']} ({stats['signatures']} signatures, ClamAV {stats['engine']})")
    return entry


def _checksum_mirrors(s: Source) -> tuple[str, ...]:
    name = s.url.rsplit("/", 1)[1]
    return tuple(m[: -len(name)] + s.checksum_url.rsplit("/", 1)[1] for m in s.mirrors if m.endswith(name))


def _download_path(s: Source, store: Store, say: Say) -> Path:
    """<rules>/.download-<source>/<file>; keeps only this file's partial download (resumable)."""
    dl_dir = store.root / f".download-{s.name}"
    dl_dir.mkdir(parents=True, exist_ok=True)
    path = dl_dir / s.url.rsplit("/", 1)[1]
    keep_finished(path)  # a previous run was killed after the download (e.g. during the NSRL import)
    for old in dl_dir.iterdir():
        if not old.name.startswith(path.name + ".part"):  # finished file or another release
            shutil.rmtree(old) if old.is_dir() else old.unlink()
    part = path.with_name(path.name + ".part")
    if part.is_file() and part.stat().st_size:
        have, _, total = resume_state(part)
        say(f"{s.name}: " + ("reusing the finished download (checking it)" if have and have == total
                             else f"resuming an interrupted download at {part.stat().st_size >> 20} MiB"))
    return path


def _reusable(s: Source, store: Store, force: bool, say: Say) -> dict[str, Any] | None:
    """Installed entry that may be kept when the remote file is unchanged; None = download anew."""
    cur = store.entry(s.name)
    if force or not cur or cur.get("url") != s.url or not isinstance(cur.get("download"), dict):
        return None
    if problems := store.verify(s.name, quick=True):
        say(f"{s.name}: installed copy damaged ({problems[0]}); downloading again")
        return None
    return cur


def _keep(s: Source, store: Store, why: str, say: Say, validators: dict[str, str] | None = None) -> dict[str, Any]:
    store.record_check(s.name, validators or {})
    entry = store.entry(s.name) or {}
    say(f"{s.name}: up to date ({entry.get('version') or '?'}; {why}), not downloaded again")
    return entry


def update_one(s: Source, store: Store, sandbox: bool = True, say: Say = _say,
               force: bool = False) -> dict[str, Any]:
    """Install one source. Without force an intact installed copy is kept when the server reports
    the file unchanged (ETag/Last-Modified, NSRL: published SHA-1) or the download is identical."""
    if s.kind == "clamav":
        return update_clamav(s, store, sandbox, say)
    expected = ""
    if s.checksum_url:
        expected = build.parse_nsrl_sha(fetch_text(s.checksum_url, mirrors=_checksum_mirrors(s)),
                                        s.url.rsplit("/", 1)[1])
    cur = _reusable(s, store, force, say)
    prev: dict[str, Any] = cur["download"] if cur else {}
    if cur and expected and str(prev.get("sha1", "")).lower() == expected.lower():
        return _keep(s, store, "published SHA-1 matches the installed download", say)
    path = _download_path(s, store, say)
    try:
        say(f"{s.name}: {'checking' if cur else 'downloading'} {s.url}")
        dl = fetch(s.url, path, s.max_bytes, _progress(say, s.name),
                   str(prev.get("etag", "")), str(prev.get("last_modified", "")),
                   mirrors=s.mirrors, say=lambda m: say(f"{s.name}: {m}"))
        if dl is None:
            return _keep(s, store, "server: not modified", say)
        if cur and dl.sha256 == prev.get("sha256"):
            return _keep(s, store, "downloaded file identical to the installed one", say,
                         {"etag": dl.etag, "last_modified": dl.last_modified})
        entry = _install(s, store, dl, path, sandbox, expected, say)
    finally:  # a .part file (interrupted transfer) stays for the next run to resume
        path.unlink(missing_ok=True)
        if not path.with_name(path.name + ".part").exists():
            path.with_name(path.name + ".part.json").unlink(missing_ok=True)
        if not any(path.parent.iterdir()):
            path.parent.rmdir()
    say(f"{s.name}: installed {entry['version']}, {dl.size >> 10} KiB, sha256 {dl.sha256[:16]}... "
        f"({summary(entry['stats'])})")
    return entry


def _install(s: Source, store: Store, dl: Download, path: Path, sandbox: bool, expected: str,
             say: Say = _say) -> dict[str, Any]:
    with store.staging(s.name) as staged:
        stats = _build(s, dl, path, staged, sandbox, expected, say)
        entry = {"kind": s.kind, "url": s.url, "final_url": dl.final_url, "license": s.license,
                 "version": stats.pop("version", "") or release_tag(dl.final_url) or dl.fetched_utc[:10],
                 "download": {"size": dl.size, "sha256": dl.sha256, "sha1": dl.sha1,
                              "fetched_utc": dl.fetched_utc, "etag": dl.etag,
                              "last_modified": dl.last_modified}, "stats": stats}
        store.commit(s.name, staged, entry)
    return entry


def update(sources: list[Source], store: Store, sandbox: bool = True, say: Say = _say,
           force: bool = False) -> list[str]:
    """Install each source; a failing source keeps its previous version. Returns the failures."""
    store.ensure()
    failed = []
    for s in sources:
        try:
            update_one(s, store, sandbox, say, force)
        except (OSError, ValueError, RuntimeError) as exc:
            failed.append(s.name)
            say(f"{s.name}: FAILED ({type(exc).__name__}: {exc}); previous version kept")
    return failed
