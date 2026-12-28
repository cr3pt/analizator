"""Read-only document triage. No parser imports or evidence execution in the UI process."""
import hashlib
import os
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from analizator.commands_fs import printable
from analizator.worker.limits import Limits

OFFICE = frozenset("doc docx docm dot dotx dotm xls xlsx xlsm xlsb xlt xltx xltm xla xlam "
                   "ppt pptx pptm pot potx potm pps ppsx ppsm ppa ppam rtf pub vsd vsdx one".split())
TEXT = frozenset("txt md markdown mdown rst log csv tsv".split())
MAIL = frozenset("eml emlx msg mbox mbx pst ost dbx olm mht mhtml".split())
DATABASE = frozenset("db db3 sqlite sqlite3 sqlite2 sql mdb accdb accde mdf ldf sdb edb dbf leveldb".split())
HISTORY = frozenset(("history", "archived history", "places.sqlite", "history.db", "history.plist",
                     "webcachev01.dat", "webcachev24.dat", "index.dat", "global_history.dat", "history.sqlite"))
CATEGORIES = ("Microsoft Office", "PDF", "TXT (MD)", "Mail files", "Browser history", "Databases", "DoubleExt")
MAX_DOCUMENT = 32 << 20
SCRIPTS = ("pdfid.py", "pdf-parser.py", "oledump.py")
OLE = ("olevba", "oleid", "mraptor", "rtfobj")
LIMITS = Limits(memory_bytes=768 << 20, cpu_seconds=15, wall_seconds=25, max_artifacts=1)


def categories(path: str) -> tuple[str, ...]:
    name = path.rsplit("/", 1)[-1].casefold()
    pieces = name.rsplit(".", 2)
    ext = pieces[-1] if len(pieces) > 1 else ""
    double = (len(pieces) == 3 and bool(pieces[0].strip(".")) and
              all(p.isalnum() and not p.isdecimal() and len(p) <= 16 for p in pieces[1:]))
    flags = (ext in OFFICE or ext in ("mdb", "accdb"), ext == "pdf", ext in TEXT,
             ext in MAIL or name in ("inbox", "sent", "drafts", "trash", "outbox", "sent items"),
             name in HISTORY, ext in DATABASE or name in ("history", "archived history"), double)
    return tuple(c for c, hit in zip(CATEGORIES, flags, strict=True) if hit)


def detections(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if (r["module"], r["kind"]) == ("detect.hashlist", "ioc_hash_match")
            or ((r["module"], r["kind"]) == ("detect.clamav", "clamav_match")
                and r.get("severity") in ("high", "critical"))]


def tools_for(path: str, data: bytes) -> list[str]:
    ext = path.casefold().rsplit(".", 1)[-1]
    result = ["indicators"]
    if ext == "pdf" or b"%PDF-" in data[:1024]:
        result += ["pdf-actions", "pdfid.py", "pdf-parser.py", "pdfdetach"]
    if ext in OFFICE | {"msg", "mdb", "accdb"} or data.startswith((b"\xd0\xcf\x11\xe0", b"PK\x03\x04", b"{\\rtf")):
        result += ["oleid", "olevba", "mraptor", "oledump.py"]
        if ext == "rtf" or data.startswith(b"{\\rtf"):
            result.append("rtfobj")
    return result


def inspect_one(tool: str, data: bytes) -> tuple[str, bool]:
    """Each tool gets a fresh sandbox and a fixed input filename."""
    from analizator.worker.supervisor import run_worker

    if tool == "pdfdetach":
        from analizator.pdf_attachments import list_attachments

        return list_attachments(data), False
    inputs = {"sample.bin": data}
    if tool in SCRIPTS:
        folder = os.environ.get("ANALIZATOR_DOCUMENT_TOOLS", "")
        if not folder or not Path(folder).is_absolute():
            return "Unavailable (ANALIZATOR_DOCUMENT_TOOLS)", False
        script = Path(folder) / tool
        if not script.is_file() or script.stat().st_size > 4 << 20:
            return "Missing or oversized tool", False
        inputs[tool] = script.read_bytes()
    elif tool not in OLE and tool not in ("indicators", "pdf-actions"):
        raise ValueError("invalid tool")
    result = run_worker("analizator.worker.tasks.documents", LIMITS, lambda _: b"",
                        params={"tool": tool}, files=inputs)
    if result.status != "ok" or len(result.artifacts) != 1:
        return f"Incomplete ({result.status}) " + (" ".join(result.errors) or result.detail)[:500], False
    report = result.artifacts[0].data
    return str(report.get("text", ""))[:48000], report.get("review") is True


def antivirus(data: bytes) -> str:
    from analizator.commands_fs import _clamav
    from analizator.plugins.standard.clamav_scan import read_dirs
    from analizator.rules.clamav import CHECK_LIMITS
    from analizator.rules.installed import use_lease
    from analizator.worker.supervisor import run_worker

    with ExitStack() as stack:
        try:
            settings = _clamav("system", 32)
        except ValueError:
            stack.enter_context(use_lease("installed"))
            settings = _clamav("installed", 32)
        if not settings:
            raise RuntimeError("No ClamAV database")
        cfg = settings[0]
        result = run_worker("analizator.worker.tasks.documents", CHECK_LIMITS, lambda _: b"",
                            params={"tool": "clamav", "config": cfg}, files={"sample.bin": data},
                            read_dirs=read_dirs(cfg))
    if result.status != "ok" or len(result.artifacts) != 1:
        raise RuntimeError(f"{result.status} " + " ".join(result.errors)[:500])
    signature = result.artifacts[0].data.get("text")
    if not isinstance(signature, str) or len(signature) > 256:
        raise ValueError("Invalid ClamAV response")
    return printable(signature)


def analyze(fs: Any, path: str, size: int, cancelled: Callable[[], bool]) -> tuple[str, bool, str]:
    from analizator.plugins.standard.clamav_scan import severity

    if not 0 < size <= MAX_DOCUMENT:
        raise ValueError("Static analysis requires a nonempty file up to 32 MiB")
    buf = bytearray()
    while len(buf) < size:
        if cancelled():
            raise InterruptedError
        n = min(size - len(buf), 1 << 20)
        block = fs.read(path, len(buf), n)
        if len(block) != n:
            raise OSError("Incomplete read")
        buf.extend(block)
    data = bytes(buf)
    del buf
    sections = [printable(path), "SHA-256  " + hashlib.sha256(data).hexdigest()]
    review = False
    for tool in tools_for(path, data):
        if cancelled():
            raise InterruptedError
        try:
            text, flagged = inspect_one(tool, data)
            review |= flagged
        except Exception as exc:  # noqa: BLE001 - optional tool failure must not discard earlier results
            text = f"Incomplete ({exc})"
        sections.append(f"\n[{tool}]\n" + "\n".join(printable(line) for line in text[:48000].splitlines()))
    if cancelled():
        raise InterruptedError
    hit = ""
    try:
        signature = antivirus(data)
        if signature and severity(signature) == "high":
            hit = signature
        review |= bool(signature)
        sections.append("\n[ClamAV]\n" + (signature or "No signature match"))
    except Exception as exc:  # noqa: BLE001 - AV is optional
        sections.append("\n[ClamAV]\nUnavailable  " + printable(str(exc))[:500])
    return "\n".join(sections), review, hit
