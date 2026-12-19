"""Case command for network logon correlation and offline relationship review."""
import argparse
import hashlib
import json
import tempfile
from html import escape
from itertools import chain, groupby
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from analizator.detect import engines, external
from analizator.detect.logons import Result, correlate
from analizator.private_output import private_directory, private_opener

if TYPE_CHECKING:
    from analizator.casedb import CaseDB


def graph(result: Result, verified: bool) -> str:
    parts = ["""<!doctype html><html lang="pl"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Analizator | Logowania</title>
<style>body{font:16px system-ui;max-width:72rem;margin:3rem auto;padding:1rem;color:#15304a}
details{margin:.8rem 0;border:1px solid #d3e2ec;padding:1rem;border-radius:.6rem}
summary{cursor:pointer;font-weight:bold}span{background:#e5f4f3;padding:.3rem;overflow-wrap:anywhere}
p{line-height:2}small{color:#485b6d}</style><h1>Logowania sieciowe Windows</h1>"""]
    if not verified:
        parts.append("<strong>Uszkodzony łańcuch audytu. Wyników nie zapisano w sprawie.</strong>")
    parts.append(f"<p>Alerty: {len(result.alerts)} · Pominięte rekordy: {result.skipped}</p>")
    parts.append("<p>Rozwiń adres IP, aby zobaczyć konta, hosty docelowe i liczbę prób.</p>")
    for ip, edges in groupby(sorted(result.edges), key=lambda e: e[0]):
        parts.append(f"<details><summary>{escape(ip)}</summary>")
        for edge in edges:
            _, user, host, mode, eid = edge
            status = "sukces" if eid == 4624 else "odmowa"
            parts.append(f"<p>↳ <span>{escape(user)}</span> → <span>{escape(host)}</span> "
                         f"<small>typ {mode} · {eid} · {status} × {result.edges[edge]}</small></p>")
        parts.append("</details>")
    if result.sessions:
        parts.append(f"<details><summary>Zakończone sesje ({len(result.sessions)})</summary>")
        for session in result.sessions:
            d = session.data
            seconds = int(str(d["duration_ns"])) / 1e9
            parts.append(f"<p>{escape(str(d['source_ip']))} → {escape(str(d['computer']))} · "
                         f"{escape(str(d['user']))} · {seconds:.3f} s · "
                         f"ID {escape(str(d['artifact_ids']))}</p>")
        parts.append("</details>")
    parts.append("<h2>Alerty i identyfikatory artefaktów źródłowych</h2>")
    for alert in result.alerts:
        parts.append("<p>" + escape(json.dumps(alert.data, ensure_ascii=False)) + "</p>")
    return "".join(parts) + "</html>"


def cmd_correlate(a: argparse.Namespace) -> int:
    from analizator.commands import EXIT_INTEGRITY, EXIT_OK
    from analizator.commands_report import _open

    case, db, res, _ = _open(a, "correlate")
    try:
        result = correlate(db.iter_evtx(), a.window, a.threshold)
        digest = None
        if a.out:
            content = graph(result, res.ok).encode("utf-8")
            with open(a.out, "xb", opener=private_opener) as fh:
                fh.write(content)
            digest = hashlib.sha256(content).hexdigest()
        stored = sessions_stored = 0
        if case:
            stored, sessions_stored = db.append_logon_results(chain(result.alerts, result.sessions))
        summary: dict[str, object] = {
            "alerts": len(result.alerts), "stored": stored, "sessions": len(result.sessions),
            "sessions_stored": sessions_stored, "skipped": result.skipped, "edges": len(result.edges),
            "audit_ok": res.ok, "threshold": a.threshold, "window_seconds": a.window,
        }
        if case:
            case.audit.append(case.examiner, "correlate", a.out or "windows.evtx",
                              sha256=digest, details=summary)
    finally:
        db.close()
    if a.json:
        print(json.dumps({**summary, "findings": [art.data for art in result.alerts],
                          "completed_sessions": [art.data for art in result.sessions]}))
    else:
        print(f"{len(result.alerts)} alerts, {summary['stored']} new, {len(result.sessions)} sessions, {result.skipped} skipped"
              + ("" if res.ok else " (audit chain BROKEN)"))
    return EXIT_OK if res.ok else EXIT_INTEGRITY


def _import(db: CaseDB, engine: str, raw: bytes, path: Path, verified: bool,
            *, generated: bool = False) -> dict[str, Any]:
    empty = generated and (raw.strip() == b"[]" or (engine == "hayabusa" and not raw))
    results, skipped = ([], 0) if empty else external.parse(engine, raw, db.iter_evtx(), str(path))
    stored, shared = db.append_external(results) if verified and results else (0, 0)
    return {"engine": engine, "found": len(results), "skipped_rows": skipped,
            "linked": sum("artifact_id" in art.data for art in results), "shared_rule_event": shared,
            "stored": stored, "audit_ok": verified}


def cmd_import_detections(a: argparse.Namespace) -> int:
    from analizator.commands import EXIT_INTEGRITY, EXIT_OK
    from analizator.commands_report import _open

    path = Path(a.input)
    if not path.is_file():
        raise ValueError("expected an exported JSON file")
    with path.open("rb") as fh:
        raw = fh.read(external.MAX_BYTES + 1)
    case, db, res, _ = _open(a, "import-detections")
    try:
        summary = _import(db, a.engine, raw, path, res.ok)
        if case:
            case.audit.append(case.examiner, "import_detections", str(path),
                              sha256=hashlib.sha256(raw).hexdigest(), details=summary)
    finally:
        db.close()
    print(json.dumps(summary) if a.json else f"{summary['found']} findings, {summary['stored']} new, "
          f"{summary['linked']} linked, {summary['skipped_rows']} skipped" + ("" if res.ok else " (audit chain BROKEN)"))
    return EXIT_OK if res.ok else EXIT_INTEGRITY


def _run_one(case: Any, source: BinaryIO, engine: str, image: str, timeout: int,
             origin: Path, digest: str) -> dict[str, Any]:
    details: dict[str, Any] = {"engine": engine, "image": image, "input_sha256": digest,
                               "timeout": timeout, "sandbox": "docker-local"}
    case.audit.append(case.examiner, "engine_start", str(origin), sha256=digest, details=dict(details))
    try:
        docker = engines.docker_command()
        ident = engines.image_id(docker, image)
        details["image_id"] = ident
        raw = engines.execute(docker, engine, ident, source, timeout)
        report_hash = hashlib.sha256(raw).hexdigest()
        folder = case.dir / "engine-results"
        if folder.is_symlink() or folder.resolve().parent != case.dir.resolve():
            raise ValueError("unsafe engine results directory")
        private_directory(folder)
        path = folder / (engine + "-" + report_hash + (".jsonl" if engine == "hayabusa" else ".json"))
        try:
            with open(path, "xb", opener=private_opener) as fh:
                fh.write(raw)
        except FileExistsError:
            if path.is_symlink() or not path.is_file() or path.stat().st_size != len(raw) or path.read_bytes() != raw:
                raise ValueError("existing report differs from engine output") from None
        details.update(report=str(path), report_sha256=report_hash)
        details.update(_import(case.db, engine, raw, path, True, generated=True))
    except (OSError, RuntimeError, ValueError) as exc:
        details["error"] = str(exc)[:500]
        case.audit.append(case.examiner, "engine_failure", str(origin), sha256=digest, details=details)
    else:
        case.audit.append(case.examiner, "engine_complete", str(path), sha256=report_hash, details=details)
    return details


def cmd_run_detections(a: argparse.Namespace) -> int:
    from analizator.commands import EXIT_ERROR, EXIT_INTEGRITY, EXIT_OK
    from analizator.commands_report import _open

    if a.engine_image and a.engine == "all":
        raise ValueError("--engine-image requires a single engine")
    if not 1 <= a.timeout <= 86400:
        raise ValueError("timeout must be 1..86400 seconds")
    case, db, res, _ = _open(a, "run-detections")
    try:
        if not case or not res.ok:
            print(json.dumps({"audit_ok": False}) if a.json else "Audit chain BROKEN. No engines started.")
            return EXIT_INTEGRITY
        origin = Path(a.input).absolute()
        selected = list(engines.IMAGES) if a.engine == "all" else [a.engine]
        with tempfile.TemporaryFile(dir=case.dir) as source:
            digest = engines.snapshot(origin, source)
            results = [_run_one(case, source, engine, a.engine_image or engines.IMAGES[engine],
                                a.timeout, origin, digest) for engine in selected]
    finally:
        db.close()
    if a.json:
        print(json.dumps({"audit_ok": True, "runs": results}))
    else:
        for report in results:
            if "error" in report:
                print(report["engine"], "failed", ascii(report["error"]))
            else:
                print(f"{report['engine']} {report['found']} findings, {report['stored']} new, "
                      f"{report['linked']} linked, {report['skipped_rows']} skipped")
    return EXIT_ERROR if any("error" in r for r in results) else EXIT_OK
