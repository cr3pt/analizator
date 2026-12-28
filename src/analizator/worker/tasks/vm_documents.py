"""Static, bounded Office/RTF/PowerShell indicators. Never opens links or runs code."""
import io
import re
import stat
import struct
import zipfile

from analizator.preview import zipxml

OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
OOXML = (".docx", ".xlsx", ".pptx")
BINARY_OFFICE = (".doc", ".xls", ".ppt")
DOC_SUFFIXES = (*OOXML, *BINARY_OFFICE, ".rtf", ".ps1")
TEXT_LIMIT = 2 << 20
XML_LIMIT = 1 << 20
XML_BUDGET = 4 << 20
PS_RULES = [
    (r"\b(?:Invoke-Expression|iex)\b", "Dynamic PowerShell expression"),
    (r"(?:-EncodedCommand\b|\bFromBase64String\b)", "Encoded command or Base64 decoding"),
    (r"\b(?:Start-Process|Add-Type|New-Object\s+-ComObject)\b", "Process, native code or COM indicator"),
]


def _office_xml(blob: bytes, strict: bool):
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            parts = archive.infolist()
            if len(parts) > 2048:
                return "OOXML", ["Office package entry limit reached"], True
            names = [entry.filename.casefold() for entry in parts]
            if "[content_types].xml" not in names:
                return ("OOXML", ["Office package missing content types"], True) if strict else None
            kind = next((name for prefix, name in (("word/", "DOCX"), ("xl/", "XLSX"), ("ppt/", "PPTX"))
                         if any(n.startswith(prefix) for n in names)), None)
            if not kind:
                return ("OOXML", ["Unknown Office package type"], True) if strict else None
            findings = set()
            budget, partial = XML_BUDGET, len(set(names)) != len(names)
            for entry, name in zip(parts, names, strict=True):
                if entry.flag_bits & 1:
                    partial = True
                if name.endswith("/vbaproject.bin"):
                    findings.add("VBA macro project")
                if "/macrosheets/" in name:
                    findings.add("Excel 4.0 macro sheet")
                if "/activex/" in name:
                    findings.add("ActiveX control")
                if "/embeddings/" in name:
                    findings.add("Embedded object or file")
                if not (name.endswith(".rels") or name == "word/document.xml"
                        or name.startswith(("word/header", "word/footer")) and name.endswith(".xml")):
                    continue
                cap = min(XML_LIMIT, budget)
                budget -= min(cap, entry.file_size)
                mode = entry.external_attr >> 16
                if (not cap or entry.file_size > cap or stat.S_ISLNK(mode) or entry.flag_bits & 1):
                    partial = True
                    continue
                try:
                    with archive.open(entry) as stream:
                        data = stream.read(cap + 1)
                    if len(data) != entry.file_size:
                        partial = True
                        continue
                    # Check encoded XML declarations too. No XML is rendered or fetched.
                    if zipxml.DTD.search(data.replace(b"\0", b"")):
                        partial = True
                        findings.add("XML DTD refused")
                        continue
                    root = zipxml.parse_xml(data, name, [])
                    if root is None:
                        partial = True
                        continue
                    for element in root.iter():
                        tag = zipxml.local(element.tag)
                        if tag == "Relationship" and zipxml.attr(element, "TargetMode").casefold() == "external":
                            typ = zipxml.attr(element, "Type").rsplit("/", 1)[-1][:36]
                            findings.add(f"External Office relationship ({typ or 'unknown type'})")
                        if tag in ("instrText", "fldSimple") and re.search(
                                r"\b(?:DDEAUTO|DDE|INCLUDETEXT|INCLUDEPICTURE)\b",
                                element.text or zipxml.attr(element, "instr"), re.I):
                            findings.add("DDE or external Office field")
                except (OSError, EOFError, ValueError, RuntimeError, zipfile.BadZipFile):
                    partial = True
            return kind, sorted(findings), partial
    except (OSError, EOFError, ValueError, RuntimeError, zipfile.BadZipFile):
        return ("OOXML", ["Unreadable Office package"], True) if strict else None


def _office_binary(blob: bytes):
    import olefile

    from analizator.preview.ole import kind, structure_findings

    try:
        with olefile.OleFileIO(blob) as ole:
            file_kind = kind(ole)
            label = {"word": "DOC", "excel": "XLS", "powerpoint": "PPT"}.get(file_kind, "OLE")
            paths = ole.listdir()
            rows = structure_findings(ole, paths[:2048])
            return label, sorted({r["detail"] for r in rows}), (
                len(paths) > 2048 or file_kind not in ("word", "excel", "powerpoint"))
    except (OSError, ValueError, RuntimeError, IndexError, struct.error):
        return "OLE", ["Unreadable OLE document"], True


def inspect_document(blob: bytes, name: str):
    """Return (format, indicators, partial) or None for non-document content."""
    name = name.casefold()
    if blob.startswith(OLE):
        result = _office_binary(blob)
        return result if result[0] != "OLE" or name.endswith((*BINARY_OFFICE, *OOXML)) else None
    if blob.startswith(b"PK\x03\x04"):
        return _office_xml(blob, name.endswith(OOXML))
    if blob[:64].lstrip().lower().startswith(b"{\\rtf"):
        from analizator.preview.rtf import findings
        from analizator.preview.rtf_parse import parse

        data = blob[:TEXT_LIMIT]
        doc = parse(data)
        markers = findings(doc, data[:16])
        indicators = [f["detail"] for f in markers]
        if doc.objects:
            indicators.append("Embedded or linked RTF object")
        if any(o.get("update") for o in doc.objects):
            indicators.append("RTF object requests update on open")
        return "RTF", sorted(set(indicators)), bool(len(blob) > TEXT_LIMIT or doc.too_deep or doc.unbalanced)
    if name.endswith(".ps1"):
        from analizator.worker.tasks.vm_powershell import (
            LIMIT,
            network_indicators,
            policy_indicators,
        )

        data = blob[:LIMIT]
        codec = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        try:
            code = data.decode(codec)
        except UnicodeError:
            code = data.decode("cp1252", errors="replace")
        if "\0" in code:
            return "PS1", ["Not a supported PowerShell text encoding"], True
        network, limited = network_indicators(code)
        policy, policy_limited = policy_indicators(code)
        indicators = [label for rule, label in PS_RULES if re.search(rule, code, re.I)]
        return "PS1", policy + network + indicators, limited or policy_limited or len(blob) > LIMIT
    if name.endswith(DOC_SUFFIXES):
        return "Document", ["Name and file format do not match"], True
    return None
