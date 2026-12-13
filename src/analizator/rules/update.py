# FILE: src/analizator/rules/update.py
"""`rules update`: download, check, build and install the selected sources (T-042a)."""
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from analizator.rules import build
from analizator.rules.catalog import Source
from analizator.rules.fetch import Download, fetch, fetch_text, release_tag
from analizator.rules.store import Store

Say = Callable[[str], None]


def _say(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def plan(sources: list[Source], store: Store) -> list[str]:
    lines = [f"target: {store.root}"]
    for s in sources:
        cur = store.entry(s.name)
        have = f"installed {cur.get('version') or '?'}" if cur else "not installed"
        lines.append(f"- {s.name} ({s.size_hint}, {have}): {s.url}\n    licence: {s.license}")
    return lines


def _progress(say: Say, name: str) -> Callable[[int, int | None], None]:
    step = [256 << 20]

    def tick(n: int, total: int | None) -> None:
        if n >= step[0]:  # large downloads only (NSRL): every 256 MiB
            step[0] = n + (256 << 20)
            say(f"progress: {name}: {n >> 20} MiB" + (f" / {total >> 20} MiB" if total else ""))
    return tick


def _build(s: Source, dl: Download, path: Path, staged: Path, sandbox: bool, expected: str) -> dict[str, Any]:
    match s.kind:
        case "yara":
            return build.build_yara(s, path, staged, sandbox)
        case "sigma":
            return build.build_sigma(s, path, staged)
        case "attack":
            return build.build_attack(s, path, staged)
        case "nsrl":
            return build.build_nsrl(s, path, staged, expected, dl.sha1)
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


def update_one(s: Source, store: Store, sandbox: bool = True, say: Say = _say) -> dict[str, Any]:
    if s.kind == "clamav":
        return update_clamav(s, store, sandbox, say)
    expected = ""
    if s.checksum_url:
        expected = build.parse_nsrl_sha(fetch_text(s.checksum_url), s.url.rsplit("/", 1)[1])
    dl_dir = store.root / f".download-{s.name}"
    shutil.rmtree(dl_dir, ignore_errors=True)
    dl_dir.mkdir(parents=True)
    try:
        path = dl_dir / s.url.rsplit("/", 1)[1]
        say(f"{s.name}: downloading {s.url}")
        dl = fetch(s.url, path, s.max_bytes, _progress(say, s.name))
        with store.staging(s.name) as staged:
            stats = _build(s, dl, path, staged, sandbox, expected)
            entry = {"kind": s.kind, "url": s.url, "final_url": dl.final_url, "license": s.license,
                     "version": stats.pop("version", "") or release_tag(dl.final_url) or dl.fetched_utc[:10],
                     "download": {"size": dl.size, "sha256": dl.sha256, "sha1": dl.sha1,
                                  "fetched_utc": dl.fetched_utc}, "stats": stats}
            store.commit(s.name, staged, entry)
    finally:
        shutil.rmtree(dl_dir, ignore_errors=True)
    say(f"{s.name}: installed {entry['version']}, {dl.size >> 10} KiB, sha256 {dl.sha256[:16]}... ({summary(stats)})")
    return entry


def update(sources: list[Source], store: Store, sandbox: bool = True, say: Say = _say) -> list[str]:
    """Install each source; a failing source keeps its previous version. Returns the failures."""
    store.ensure()
    failed = []
    for s in sources:
        try:
            update_one(s, store, sandbox, say)
        except (OSError, ValueError, RuntimeError) as exc:
            failed.append(s.name)
            say(f"{s.name}: FAILED ({type(exc).__name__}: {exc}); previous version kept")
    return failed
