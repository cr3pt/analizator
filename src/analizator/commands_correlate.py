"""Case command for network logon correlation and offline relationship review."""
import argparse
import hashlib
import json
from html import escape
from itertools import chain, groupby

from analizator.detect.logons import Result, correlate
from analizator.private_output import private_opener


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
    if result.validations:
        parts.append("<h2>Weryfikacja poświadczeń NTLM (4776)</h2>"
                     "<p>Stacja → konto → komputer weryfikujący. Cel logowania jest nieznany.</p>")
        for (station, account, validator, code), count in sorted(result.validations.items()):
            outcome = "brak wyniku" if code == "?" else "sukces" if code == "0x00000000" else "błąd"
            parts.append(f"<p>{escape(station)} → {escape(account)} → {escape(validator)} "
                         f"<small>{outcome} · {escape(code)} × {count}</small></p>")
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
            "ntlm_validations": sum(result.validations.values()),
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


def _open_import_preview(case_path: str | None):
    import sqlite3
    from pathlib import Path

    from analizator.audit import verify
    from analizator.casedb import CaseDB

    if not case_path:
        raise ValueError("--case is required for import-detections")
    case = Path(case_path)
    res = verify(str(case / "audit.jsonl"))
    try:
        db = CaseDB(str(case / "case.db"), readonly=True)
    except sqlite3.Error as exc:
        raise ValueError(f"cannot preview the case database: {exc}") from exc
    return None, db, res


def cmd_import_detections(a: argparse.Namespace) -> int:
    import sqlite3
    from pathlib import Path

    from analizator.commands import EXIT_INTEGRITY, EXIT_OK
    from analizator.commands_report import _open
    from analizator.detect import external

    path = Path(a.input)
    if not path.is_file():
        raise ValueError("expected an exported JSON file")
    with path.open("rb") as fh:
        raw = fh.read(external.MAX_BYTES + 1)
    if a.preview:
        case, db, res = _open_import_preview(a.case)
    else:
        case, db, res, _ = _open(a, "import-detections")
    try:
        parsed = external.parse_export(a.engine, raw, db.iter_evtx(), str(path), allow_empty=a.preview)
        results, skipped = parsed.artifacts, parsed.skipped
        prior = db.artifacts(external.KIND)
        groups = {r["data"].get("group_key") for r in prior}
        new, duplicates_exact, duplicates_incremental = external.new_detections(a.engine, results, prior)
        shared = 0
        for art in new:
            group = art.data.get("group_key")
            if group:
                shared += int(group in groups)
                groups.add(group)
        summary: dict[str, object] = {
            **parsed.provenance, "found": len(results), "skipped_rows": skipped,
            "linked": sum("artifact_id" in art.data for art in results), "shared_rule_event": shared,
            "duplicates_exact": duplicates_exact, "duplicates_incremental": duplicates_incremental,
            "stored": len(new) if case else 0, "audit_ok": res.ok,
        }
        if a.preview:
            summary.update(preview=True, would_store=len(new) if res.ok else 0,
                           skipped_reasons=parsed.skipped_reasons)
        if case:
            for art in new:
                db.add_artifact(art)
            case.audit.append(case.examiner, "import_detections", str(path),
                              sha256=parsed.provenance["sha256"], details=summary)
    except sqlite3.Error as exc:
        if not a.preview:
            raise
        raise ValueError(f"cannot preview the case database: {exc}") from exc
    finally:
        db.close()
    dedup = f", {duplicates_incremental} already known from earlier exports" if duplicates_incremental else ""
    if a.json:
        print(json.dumps(summary))
    else:
        stored = f"{summary['would_store']} would be stored" if a.preview else f"{summary['stored']} new"
        reasons = ", ".join(f"{key}: {value}" for key, value in sorted(parsed.skipped_reasons.items()))
        suffix = f" ({reasons})" if a.preview and reasons else ""
        prefix = "Preview (no writes): " if a.preview else ""
        print(f"{prefix}{len(results)} findings, {stored}, {summary['linked']} linked, {skipped} skipped"
              + suffix + dedup + ("" if res.ok else " (audit chain BROKEN)"))
    return EXIT_OK if res.ok else EXIT_INTEGRITY
