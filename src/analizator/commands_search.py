# FILE: src/analizator/commands_search.py
"""CLI `search` (T-032): full-text / regex search in the worker; hits stored as case artifacts."""
import argparse
import json
import sqlite3
from contextlib import suppress
from typing import Any

from analizator import __version__
from analizator.case_index import Volume
from analizator.cli_output import print_row
from analizator.commands import EXIT_OK, _case
from analizator.commands_fs import _evidence_sha, _sandbox, _warn, opened
from analizator.contracts.types import Artifact
from analizator.detect.search import validate
from analizator.unlock import audit_details


def patterns(a: argparse.Namespace) -> list[dict[str, Any]]:
    specs = [{"kind": "text", "value": v, "ignore_case": a.ignore_case} for v in a.text or []]
    specs += [{"kind": "regex", "value": v, "ignore_case": a.ignore_case} for v in a.regex or []]
    if not specs:
        raise ValueError("give at least one --text or --regex")
    return validate(specs)


def cmd_search(a: argparse.Namespace) -> int:
    if not a.case:
        raise ValueError("--case is required for search")
    specs = patterns(a)
    case = _case(a)
    assert case is not None
    hits: list[Artifact] = []
    try:
        ids: list[int] = []
        vol = None
        with opened(a) as (img, fs, part):
            sha = _evidence_sha(case, a.image)
            if (sha and a.path == "/" and a.text and len(a.text) == 1 and not a.regex and a.ignore_case
                    and a.max_hits == 10_000 and a.max_size == 1 << 30):
                with suppress(OSError):
                    vol = Volume.for_source(case.dir, img, a.image, sha, part.index, getattr(a, "volume", 0) or 0,
                                            getattr(a, "snapshot", None), getattr(a, "shadow", None))
            case.audit.append(case.examiner, "search_start", a.image, sha256=sha,
                              details={"partition": part.index, "volume": getattr(a, "volume", 0),
                                       "patterns": specs, "max_hits": a.max_hits, "tool_version": __version__,
                                       "sandbox": _sandbox(a), **audit_details(a)})

            def sink(art: Artifact) -> None:
                ids.append(case.db.add_artifact(art))
                hits.append(art)

            errors = fs.search(specs, a.max_hits, a.max_size, sink, a.path)
            if vol:
                try:
                    vol.check(img)
                except (ValueError, OSError):
                    vol = None
        case.audit.append(case.examiner, "search_done", a.image,
                          details={"hits": len(hits), "errors": len(dict.fromkeys(errors))})
        if vol and all("skipped, size " in e or e.startswith("search: limit of ") for e in errors):
            with suppress(OSError, ValueError, sqlite3.Error):
                vol.results.put(vol.key, "query", a.text[0], [ids, len(errors)])
    except Exception as exc:
        case.audit.append(case.examiner, "search_failed", a.image, details={"error": str(exc)[:300]})
        raise
    finally:
        case.close()
    rows = [{"path": h.source_path, **{k: h.data.get(k) for k in ("pattern", "encoding", "offset", "context")}}
            for h in hits]
    if a.json:
        print(json.dumps({"hits": rows, "errors": len(dict.fromkeys(errors))}, indent=2, ensure_ascii=False))
    else:
        for r in rows:
            print_row(r["path"], r["offset"], f"{r['pattern']} [{r['encoding']}]", r["context"])
        print(f"hits={len(rows)}")
    _warn(errors)
    return EXIT_OK
