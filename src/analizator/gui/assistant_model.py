# FILE: src/analizator/gui/assistant_model.py
"""Qt-free logic of the Assistant window (T-045e): parse `llm ... --json`, render plain text.

Everything shown is untrusted model output: it is rendered as plain text only, under a fixed
banner, and references are listed separately so the examiner can open the cited records.
"""
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from analizator.gui.i18n import tr

REF = re.compile(r"^[ANFV]\d{1,19}$")


def parse_output(lines: list[str]) -> dict[str, Any]:
    """The JSON document printed by `llm <task> --json` (log lines before it are ignored)."""
    text = "\n".join(lines)
    start = text.find("{")
    if start < 0:
        raise ValueError("the assistant printed no answer")
    doc = json.loads(text[start:])
    if not isinstance(doc, dict) or not doc.get("generated_by_llm"):
        raise ValueError("unexpected assistant output")
    return doc


def banner(model: str) -> str:
    return tr("LLM_BANNER").replace("{model}", model)


def render(doc: dict[str, Any]) -> str:
    out = [str(doc.get("answer", ""))]
    if doc.get("parse_error"):
        out.append(f"\n({tr('The model did not return the expected JSON:')} {doc['parse_error']})")
    claims = doc.get("claims") or []
    if claims:
        out.append("\n" + tr("Claims:"))
        for c in claims:
            refs = ", ".join(c["refs"]) if c.get("verified") else tr("UNVERIFIED: no valid record")
            out.append(f" - {c['text']} [{refs}]")
    if attack := doc.get("attack") or []:
        out.append("\n" + tr("ATT&CK:"))
        out += [f" - {t['tid']} {t['name']}: {t['reason']} [{', '.join(t['refs'])}]" for t in attack]
    if gaps := doc.get("gaps") or []:
        out.append("\n" + tr("Gaps / next steps:"))
        out += [f" - {g}" for g in gaps]
    dropped = (doc.get("dropped_refs") or []) + (doc.get("dropped_tids") or [])
    if dropped:
        out.append("\n" + tr("Removed (not in the given records/catalogue):") + " " + ", ".join(dropped))
    return "\n".join(out)


def refs(doc: dict[str, Any]) -> list[str]:
    seen: list[str] = []
    for item in (doc.get("claims") or []) + (doc.get("attack") or []):
        for r in item.get("refs") or []:
            if REF.match(str(r)) and r not in seen:
                seen.append(r)
    return seen


def history(case_dir: str) -> list[dict[str, Any]]:
    """Stored answers, read-only; an older case without the table has none."""
    db = Path(case_dir) / "case.db"
    con = sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        rows = con.execute("SELECT id, created_ns, task, question, model, answer_json"
                           " FROM llm_answers ORDER BY id DESC").fetchall()
    except sqlite3.OperationalError:
        return []
    finally:
        con.close()
    out = []
    for r in rows:
        doc = json.loads(r[5])
        out.append({"id": r[0], "created_ns": r[1], "task": r[2], "question": r[3] or "",
                    "model": r[4], "doc": {**doc, "id": r[0], "model": r[4],
                                           "generated_by_llm": True}})
    return out
