# FILE: src/analizator/rules/store.py
"""Local store of downloaded content: <data dir>/rules/<source>/ + manifest.json.

Data dir: $ANALIZATOR_DATA_DIR, else macOS ~/Library/Application Support/analizator,
Windows %LOCALAPPDATA%\\analizator, Linux $XDG_DATA_HOME/analizator (~/.local/share/analizator).
A source directory is replaced atomically (staging dir + rename) only after it was built.
"""
import hashlib
import json
import os
import shutil
import sys
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any

from analizator.filelock import locked

DATA_ENV = "ANALIZATOR_DATA_DIR"
MANIFEST = "manifest.json"
FORMAT = 1


class StoreBusy(RuntimeError):
    """An installed-rule reader or writer already owns the store lease."""


def data_dir() -> Path:
    if env := os.environ.get(DATA_ENV):
        return Path(env).expanduser()
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "analizator"
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local") / "analizator"
    return Path(os.environ.get("XDG_DATA_HOME") or home / ".local" / "share") / "analizator"


def rules_dir(base: Path | None = None) -> Path:
    return (base or data_dir()) / "rules"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


class Store:
    def __init__(self, root: Path | None = None) -> None:
        self.root = root or rules_dir()

    def ensure(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        if sys.platform == "darwin":  # rules contain malware strings: keep Spotlight out
            (self.root / ".metadata_never_index").touch(exist_ok=True)

    @contextmanager
    def lease(self, *, shared: bool = False, timeout: float = 0.0) -> Iterator[None]:
        """Keep installed files stable while a case command reads them."""
        self.ensure()
        with ExitStack() as stack:
            try:
                stack.enter_context(locked(str(self.root / ".update.lock"), timeout=timeout, shared=shared))
            except TimeoutError:
                raise StoreBusy("Rules and databases are busy. Try again after the update or scan finishes.") from None
            yield

    def manifest(self) -> dict[str, Any]:
        p = self.root / MANIFEST
        if not p.is_file():
            return {"format": FORMAT, "sources": {}}
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("format") != FORMAT or not isinstance(data.get("sources"), dict):
            raise ValueError(f"unsupported or damaged manifest: {p}")
        return data

    def entry(self, name: str) -> dict[str, Any] | None:
        e = self.manifest()["sources"].get(name)
        return e if isinstance(e, dict) else None

    def path(self, name: str) -> Path:
        return self.root / name

    def _write_manifest(self, data: dict[str, Any]) -> None:
        tmp = self.root / f".{MANIFEST}.{os.getpid()}"
        tmp.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.root / MANIFEST)

    @contextmanager
    def staging(self, name: str) -> Iterator[Path]:
        """Build area for one source; removed on error, swapped in by commit()."""
        self.ensure()
        for old in self.root.glob(f".staging-{name}-*"):  # left by a killed run (e.g. a long NSRL import)
            shutil.rmtree(old, ignore_errors=True)
        d = self.root / f".staging-{name}-{os.getpid()}"
        d.mkdir()
        try:
            yield d
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def commit(self, name: str, staged: Path, entry: dict[str, Any]) -> None:
        """Swap the staged directory in, record file hashes, then update the manifest."""
        entry = {**entry, "files": {p.relative_to(staged).as_posix(): {"sha256": sha256_file(p),
                                                                     "size": p.stat().st_size}
                                    for p in sorted(staged.rglob("*")) if p.is_file()},
                 "installed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        dest, old = self.path(name), self.root / f".old-{name}-{os.getpid()}"
        data = self.manifest()
        data["sources"][name] = entry
        data["updated_utc"] = entry["installed_utc"]
        had_old = dest.exists()
        if had_old:
            os.replace(dest, old)
        try:
            os.replace(staged, dest)
            try:
                self._write_manifest(data)
            except OSError:
                os.replace(dest, staged)
                raise
        except OSError:
            if had_old:
                os.replace(old, dest)
            raise
        shutil.rmtree(old, ignore_errors=True)

    def verify(self, name: str, quick: bool = False) -> list[str]:
        """Problems with an installed source: missing, changed or unexpected files.
        quick=True compares sizes only (used to decide whether a re-download can be skipped)."""
        e = self.entry(name)
        if e is None:
            return [f"{name}: not installed"]
        base, problems = self.path(name), []
        expected: dict[str, dict[str, Any]] = e.get("files", {})
        for rel, meta in expected.items():
            p = base / rel
            if not p.is_file():
                problems.append(f"{name}: missing {rel}")
            elif p.stat().st_size != meta.get("size") if quick else sha256_file(p) != meta.get("sha256"):
                problems.append(f"{name}: changed {rel}")
        extra = {p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file()} - set(expected)
        problems += [f"{name}: unexpected {rel}" for rel in sorted(extra)]
        return problems

    def record_check(self, name: str, download: dict[str, Any]) -> None:
        """Remote file unchanged: keep the installed copy, store fresh validators and check time."""
        data = self.manifest()
        e = data["sources"][name]
        e["download"] = {**e.get("download", {}), **{k: v for k, v in download.items() if v}}
        e["checked_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._write_manifest(data)

    def verified_file(self, name: str, rel: str, quick: bool = False) -> Path:
        """Path of one installed file after checking it against the manifest: SHA-256, or only the
        size with quick=True (multi-GB hash databases; `rules verify` still hashes them)."""
        e = self.entry(name)
        if e is None:
            raise ValueError(f"{name} is not installed; run `analizator rules update`")
        meta = e.get("files", {}).get(rel)
        p = self.path(name) / rel
        ok = isinstance(meta, dict) and p.is_file() and (
            p.stat().st_size == meta.get("size") if quick else sha256_file(p) == meta.get("sha256"))
        if not ok:
            raise ValueError(f"{name}/{rel} is missing or differs from the manifest; "
                             "run `analizator rules verify` / `rules update`")
        return p
