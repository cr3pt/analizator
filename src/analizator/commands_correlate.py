"""Case command for network logon correlation and offline relationship review."""
import argparse
import hashlib
import json
from html import escape
from itertools import chain, groupby

from analizator.cli_output import format_import_counts
from analizator.detect.logon_basis import POLISH, UNAVAILABLE, basis_labels
from analizator.detect.logons import Result, correlate
from analizator.private_output import private_opener


def _basis_html(data: object) -> str:
    basis = basis_labels(data)
    if basis is None:
        return ""
    return ("<ul><li>Sprawdzone: " + escape("; ".join(POLISH[label] for label in basis[0])) +
            "</li><li>Nie sprawdzono: " + escape("; ".join(POLISH[label] for label in basis[1])) + "</li></ul>")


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
    if result.unavailable_checks:
        parts.append("<h2>Dane niedostępne przy sprawdzaniu warunków</h2><ul>")
        for code, count in sorted(result.unavailable_checks.items()):
            label = UNAVAILABLE.get(code, code)
            parts.append(f"<li>{escape(POLISH.get(label, label))}: {count}</li>")
        parts.append("</ul>")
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
            parts.append(_basis_html(d.get("basis")))
        parts.append("</details>")
    parts.append("<h2>Alerty i identyfikatory artefaktów źródłowych</h2>")
    for alert in result.alerts:
        parts.append("<p>" + escape(json.dumps(alert.data, ensure_ascii=False)) + "</p>")
        parts.append(_basis_html(alert.data.get("basis")))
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
            "unavailable_checks": dict(sorted(result.unavailable_checks.items())),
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
        if result.unavailable_checks:
            print("Unavailable checks: " + ", ".join(f"{key}={value}"
                                                    for key, value in sorted(result.unavailable_checks.items())))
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
        case, db, res, _ = _open(a, "import-detections", recover_head=True)
    try:
        parsed = external.parse_export(a.engine, raw, db.iter_evtx(), str(path), allow_empty=a.preview)
        plan = (db.append_external_results(parsed, actor=case.examiner, target=str(path)) if case
                else external.plan_import(a.engine, parsed.artifacts, db.artifacts(external.KIND)))
        summary = external.import_summary(parsed, plan, stored=len(plan.new) if case else 0, audit_ok=res.ok)
        if a.preview:
            summary.update(preview=True, would_store=len(plan.new) if res.ok else 0,
                           skipped_reasons=parsed.skipped_reasons)
        if case:
            case.recover_import_audit()
    except sqlite3.Error as exc:
        action = "preview" if a.preview else "import detections into"
        raise ValueError(f"cannot {action} the case database: {exc}") from exc
    finally:
        db.close()
    if a.json:
        print(json.dumps(summary))
    else:
        reasons = ", ".join(f"{key}: {value}" for key, value in sorted(parsed.skipped_reasons.items()))
        suffix = f" ({reasons})" if a.preview and reasons else ""
        prefix = "Preview (no writes): " if a.preview else ""
        print(prefix + format_import_counts(summary) + suffix + ("" if res.ok else " (audit chain BROKEN)"))
    return EXIT_OK if res.ok else EXIT_INTEGRITY


def cmd_rematch_detections(a: argparse.Namespace) -> int:
    import sqlite3

    from analizator.commands import EXIT_INTEGRITY, EXIT_OK
    from analizator.commands_report import _open

    case, db, res, _ = _open(a, "rematch-detections", recover_head=True, readonly_on_broken=True)
    try:
        if case is None:
            print(json.dumps({"audit_ok": False}) if a.json else "Audit chain BROKEN; no links created")
            return EXIT_INTEGRITY
        stats = db.append_external_links(case.examiner)
        case.recover_import_audit()
    except sqlite3.Error as exc:
        raise ValueError(f"cannot store EVTX links: {exc}") from exc
    finally:
        db.close()
    if a.json:
        print(json.dumps({"audit_ok": res.ok, **stats}))
    else:
        print(f"New EVTX links: {stats['stored']}; Already linked: {stats['already_linked']}; "
              f"No exact event: {stats['no_event']}; Ambiguous: {stats['ambiguous']}; "
              f"Insufficient origin data: {stats['insufficient_source']}; Correlation summaries: {stats['summaries']}")
    return EXIT_OK
