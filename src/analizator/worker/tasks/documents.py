"""Static inspection only. Runs after bootstrap sandboxing in a disposable directory."""
import io
import os
import re
import runpy
import sys
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.worker.bootstrap import TMP_ENV
from analizator.worker.client import Channel

MAX_TEXT = 48000
MARKERS = re.compile(rb"/(?:JavaScript|JS|OpenAction|AA|Launch|EmbeddedFile|RichMedia|XFA)\b"
                     rb"|<script\b|javascript:|vbaproject\.bin|auto_open|document_open|workbook_open"
                     rb"|\\objdata\b|\\object\b|DDEAUTO\b|wscript\.shell|powershell(?:\.exe)?\b", re.I)


def indicators(data: bytes) -> tuple[str, bool]:
    """Show context and offsets. These strings are leads, never a malware verdict."""
    hits = []
    for match in MARKERS.finditer(data):
        start = match.start()
        hits.append(f"0x{start:x}  " + data[start:start + 140].decode("utf-8", "replace"))
        if len(hits) >= 80:
            hits.append("More matches omitted")
            break
    if data.startswith(b"PK"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            left = 4 << 20
            for member in archive.infolist():
                name = member.filename.casefold()
                if any(key in name for key in ("vbaproject", "/embeddings/", "/activex/", "/macrosheets/")):
                    hits.append(member.filename[:300])
                if name.endswith(".rels"):
                    if member.file_size > left:
                        hits.append("Relationship inspection incomplete (limit)")
                        break
                    raw = archive.read(member)
                    left -= len(raw)
                    if re.search(rb"""TargetMode\s*=\s*['"]External['"]""", raw, re.I):
                        hits.append("External relationship  " + member.filename[:300])
                if len(hits) >= 100:
                    hits.append("More members omitted")
                    break
    return ("\n".join(hits) or "No literal indicators. Not a clean verdict."), bool(hits)


class Output(io.StringIO):
    def write(self, s: str) -> int:
        if self.tell() < MAX_TEXT:
            super().write(s[:MAX_TEXT - self.tell()])
        return len(s)


def report(tool: str, root: Path) -> tuple[str, bool]:
    path = root / "sample.bin"
    if tool == "pdf-actions":
        return pdf_actions(path.read_bytes())
    if tool == "indicators":
        return indicators(path.read_bytes())
    args = {"olevba": [], "oleid": [], "mraptor": [], "rtfobj": [],
            "pdfid.py": [], "pdf-parser.py": ["-a"], "oledump.py": []}
    if tool not in args:
        raise ValueError("unrecognized inspection tool")
    output = Output()
    code: Any = 0
    old = sys.argv
    try:
        sys.argv = [tool, *args[tool], str(path)]
        with redirect_stdout(output), redirect_stderr(output):
            if tool.endswith(".py"):
                runpy.run_path(str(root / tool), run_name="__main__")
            else:
                runpy.run_module("oletools." + tool, run_name="__main__")
    except SystemExit as exc:
        code = exc.code or 0
    except Exception as exc:  # noqa: BLE001 - surface missing dependencies and unsupported files
        code = f"{type(exc).__name__} {exc}"
    finally:
        sys.argv = old
    text = output.getvalue()
    note = "\n[truncated]" if len(text) >= MAX_TEXT else ""
    return f"Exit {code}\n{text}{note}", tool == "mraptor" and code == 20


def main(inp: BinaryIO, out: BinaryIO, params: dict[str, Any]) -> int:
    ch = Channel(inp, out)
    ch.hello(__name__, __version__)
    try:
        root = Path(os.environ[TMP_ENV])
        if params["tool"] == "clamav":
            from analizator.detect.clamav_lib import Engine
            from analizator.plugins.standard.clamav_scan import ENGINE_LIMITS, validate

            cfg = validate(params["config"])
            engine = Engine(cfg["lib"], cfg["db"], str(root), ENGINE_LIMITS, cfg.get("certs"))
            try:
                signature = engine.scan((root / "sample.bin").read_bytes(), "sample.bin")
            finally:
                engine.close()
            text, review = signature or "", bool(signature)
        else:
            text, review = report(params["tool"], root)
        ch.artifact(Artifact("documents", "report", "/", None, {"text": text, "review": review}))
    except Exception as exc:  # noqa: BLE001 - return parser failures via IPC
        ch.error(str(exc)[:500])
        ch.done()
        return 1
    ch.done()
    return 0


def pdf_actions(data: bytes) -> tuple[str, bool]:
    """Visit reachable PDF objects, including compressed JavaScript streams. Never execute actions."""
    from pypdf import PdfReader
    from pypdf.generic import IndirectObject

    reader = PdfReader(io.BytesIO(data), strict=False)
    if reader.is_encrypted and not reader.decrypt(""):
        return "Encrypted PDF, inspection incomplete", False
    pending: list[Any] = [reader.trailer["/Root"]]
    seen: set[tuple[int, int]] = set()
    lines: list[str] = []
    budget = 20000
    while pending and budget > 0 and len(lines) < 64:
        node = pending.pop()
        budget -= 1
        if isinstance(node, IndirectObject):
            key = (node.idnum, node.generation)
            if key in seen:
                continue
            seen.add(key)
            node = node.get_object()
        if isinstance(node, dict):
            if "/EF" in node:
                name = node.get("/UF", node.get("/F"))
                lines.append("Embedded file  " + (name[:500] if isinstance(name, str) else "(unnamed)"))
            if "/JS" in node:
                script = node["/JS"]
                if hasattr(script, "get_data"):
                    script = script.get_data()
                if isinstance(script, bytes):
                    script = script[:4096].decode("utf-8", "replace")
                lines.append("JavaScript\n" + (script[:4096] if isinstance(script, str) else "(unreadable)"))
            if node.get("/S") in ("/Launch", "/SubmitForm", "/ImportData", "/GoToR"):
                lines.append("Action  " + str(node.get("/S")))
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
        if len(pending) > 40000:
            break
    review = bool(lines)
    if pending:
        lines.append("Inspection incomplete (object limit)")
    return ("\n".join(lines)[:MAX_TEXT] or "No reachable script or monitored action"), review
