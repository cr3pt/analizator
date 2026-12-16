# FILE: src/analizator/rules/build.py
"""Turn one downloaded archive/file into the installed form of a source (staging directory)."""
import json
import re
import shutil
import time
import zipfile
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from analizator.rules.catalog import Source
from analizator.rules.unpack import extract
from analizator.rules.yara_build import compile_in_worker

YARC = "rules.yarc"
ATTACK = "enterprise.json"
NSRL_DB = "nsrl.hashdb"
_TID = re.compile(r"T\d{4}(\.\d{3})?")


def build_yara(src: Source, download: Path, staged: Path, sandbox: bool = True) -> dict[str, Any]:
    files = extract(download, staged / "src", (".yar", ".yara"), max_total=512 << 20)
    if not files:
        raise ValueError(f"{src.name}: no .yar/.yara files in the archive")
    built = compile_in_worker(files, staged / "src", sandbox=sandbox)
    (staged / YARC).write_bytes(built.data)
    if built.errors:
        (staged / "compile-errors.txt").write_text(
            "".join(f"{f}: {e}\n" for f, e in built.errors), encoding="utf-8")
    return {"rules": built.rules, "source_files": len(files), "source_files_failed": len(built.errors),
            "compiled_sha256": built.sha256, "compiled_in": "worker" if sandbox else "worker (no sandbox)"}


def build_sigma(src: Source, download: Path, staged: Path) -> dict[str, Any]:
    files = extract(download, staged, (".yml", ".yaml"), max_total=256 << 20, max_file=1 << 20)
    if not files:
        raise ValueError(f"{src.name}: no Sigma rules in the archive")
    per: Counter[str] = Counter()
    for f in files:
        parts = f.relative_to(staged).parts
        per[parts[1] if len(parts) > 2 and parts[0].startswith("rules") else parts[0]] += 1
    return {"rules": len(files), "by_product": dict(sorted(per.items()))}


def _techniques(objects: list[Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for o in objects:
        if not isinstance(o, dict) or o.get("type") != "attack-pattern" or o.get("revoked"):
            continue
        tid = next((r.get("external_id") for r in o.get("external_references", [])
                    if isinstance(r, dict) and r.get("source_name") == "mitre-attack"), None)
        if not isinstance(tid, str) or not _TID.fullmatch(tid) or not isinstance(o.get("name"), str):
            continue
        tactics = [p["phase_name"] for p in o.get("kill_chain_phases", [])
                   if isinstance(p, dict) and p.get("kill_chain_name") == "mitre-attack"
                   and isinstance(p.get("phase_name"), str)]
        out[tid] = {"name": o["name"][:200], "tactics": tactics[:16],
                    "description": str(o.get("description") or "")[:12000],
                    "platforms": [str(x)[:32] for x in o.get("x_mitre_platforms", [])][:16],
                    "deprecated": bool(o.get("x_mitre_deprecated", False))}
    for tid, t in out.items():  # "Parent: Sub" like attack.mitre.org
        if "." in tid and (parent := out.get(tid.split(".")[0])):
            t["name"] = f"{parent['name']}: {t['name']}"
    return out


def build_attack(src: Source, download: Path, staged: Path) -> dict[str, Any]:
    with open(download, encoding="utf-8") as fh:
        bundle = json.load(fh)
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    if not isinstance(objects, list):
        raise ValueError(f"{src.name}: not a STIX bundle")
    coll = next((o for o in objects if isinstance(o, dict) and o.get("type") == "x-mitre-collection"), {})
    tech = _techniques(objects)
    if len(tech) < 100:
        raise ValueError(f"{src.name}: only {len(tech)} techniques, refusing to install")
    version = str(coll.get("x_mitre_version", ""))[:16]
    (staged / ATTACK).write_text(json.dumps({"attack_version": version, "techniques": tech},
                                            sort_keys=True), encoding="utf-8")
    return {"version": version, "techniques": len(tech)}


def parse_nsrl_sha(text: str, filename: str) -> str:
    m = re.search(r"SHA1\(([^)]+)\)\s*=\s*([0-9a-fA-F]{40})", text)
    if not m or m.group(1).strip() != filename:
        raise ValueError(f"unexpected NSRL checksum file for {filename}: {text[:120]!r}")
    return m.group(2).lower()


def _nsrl_db_size(download: Path) -> int:
    with zipfile.ZipFile(download) as zf:
        return sum(i.file_size for i in zf.infolist() if i.filename.lower().endswith(".db"))


def _every(step: int, report: Callable[[int], None]) -> Callable[[int], None]:
    nxt = [step]

    def tick(n: int) -> None:
        if n >= nxt[0]:
            nxt[0] = n + step
            report(n)
    return tick


def build_nsrl(src: Source, download: Path, staged: Path, expected_sha1: str, sha1: str,
               say: Callable[[str], None] = lambda m: None) -> dict[str, Any]:
    """Check the published SHA-1, extract the .db (tens of GB), import into a HashDB: this takes
    long, so it reports each stage and its progress (a silent import looked like a hang)."""
    from analizator.detect.hashlist import HashDB

    if sha1 != expected_sha1:
        raise ValueError(f"{src.name}: SHA-1 {sha1} differs from the published {expected_sha1}")
    tmp = download.parent / "nsrl-extract"
    tmp.mkdir(exist_ok=True)
    size, free = _nsrl_db_size(download), shutil.disk_usage(tmp).free
    if free < size + (1 << 30):
        raise ValueError(f"{src.name}: extracting needs {size >> 30} GiB free in {tmp}, only {free >> 30} GiB free")
    say(f"{src.name}: download complete, SHA-1 matches NIST; extracting the database ({size >> 30} GiB)")
    gib = 1 << 30
    dbs = extract(download, tmp, (".db",), max_total=1 << 40,
                  progress=_every(4 * gib, lambda n: say(f"{src.name}: extracted {n >> 30} / {size >> 30} GiB")))
    if len(dbs) != 1:
        raise ValueError(f"{src.name}: expected one .db in the archive, found {len(dbs)}")
    say(f"{src.name}: importing hashes (MD5, SHA-1, SHA-256); this can take an hour or more")
    t0 = time.monotonic()

    def rows(n: int) -> None:
        rate = n / max(time.monotonic() - t0, 1)
        say(f"{src.name}: imported {n / 1e6:.0f} M files ({rate / 1e3:.0f}k/s); the database is still growing")
    hdb = HashDB(str(staged / NSRL_DB))
    try:
        stats = hdb.import_nsrl_sqlite(src.name, str(dbs[0]), disposition="good", progress=_every(1_000_000, rows))
    finally:
        hdb.close()
        dbs[0].unlink()
    return {"hashes": stats.added, "invalid": stats.invalid, "sha1_published": expected_sha1}
