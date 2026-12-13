# FILE: src/analizator/preview/ooxml.py
"""Office Open XML preview (T-044e): DOCX/DOCM, XLSX/XLSM, PPTX/PPTM as text and tables.

Nothing is evaluated: no macros, no formulas (cached values only), no fields, no external
relationships are followed. Active or remote content is reported as findings.
"""
import re
from collections.abc import Iterator
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.plugin import Options, Source, read_all
from analizator.preview.zipxml import Package, attr, local, rels

NAME = "office"
SUFFIXES = (".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm", ".pptx", ".pptm",
            ".potx", ".potm", ".ppsx", ".ppsm")
MAX_TEXT_CHARS = 1_500_000
REL_SEVERITY = {"attachedTemplate": ("high", "remote template (template injection, ATT&CK T1221)"),
                "oleObject": ("high", "external OLE object"), "frame": ("medium", "external frame"),
                "subDocument": ("medium", "external sub-document"), "externalLinkPath": ("medium", "external workbook"),
                "image": ("low", "remote image (would be fetched when opened)"), "hyperlink": ("info", "hyperlink")}
FIELD_RE = re.compile(r"\b(DDEAUTO|DDE|INCLUDETEXT|INCLUDEPICTURE|IMPORT|LINK)\b", re.IGNORECASE)


def probe(head: bytes, name: str) -> int:
    if not head.startswith(b"PK\x03\x04"):
        return 0
    if b"[Content_Types].xml" in head or name.lower().endswith(SUFFIXES):
        return 85
    return 0


def main_part(pkg: Package) -> tuple[str, str]:
    """(kind word|excel|powerpoint|unknown, part name) from the package relationships."""
    for _, typ, target, external in rels(pkg, ""):
        if typ == "officeDocument" and not external:
            part = target.lstrip("/")
            kind = ("word" if part.startswith("word/") else "excel" if part.startswith("xl/")
                    else "powerpoint" if part.startswith("ppt/") else "unknown")
            return kind, part
    return "unknown", ""


def core_props(pkg: Package) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    for part in ("docProps/core.xml", "docProps/app.xml"):
        root = pkg.xml(part)
        for el in [] if root is None else root:
            if el.text and el.text.strip() and len(el) == 0:
                out.append((local(el.tag), el.text.strip()))
    return out[:100]


def package_findings(pkg: Package) -> tuple[list[dict[str, str]], list[list[Any]]]:
    found: list[dict[str, str]] = []
    links: list[list[Any]] = []
    names = pkg.names()
    for n in names:
        low = n.lower()
        if low.endswith("vbaproject.bin"):
            found.append(blocks.finding("high", "vba_macros", "VBA macro project (never run)", n))
        elif "/macrosheets/" in low:
            found.append(blocks.finding("high", "xlm_macros", "Excel 4.0 (XLM) macro sheet", n))
        elif "/embeddings/" in low:
            found.append(blocks.finding("medium", "embedded_object", "embedded object or file", n))
        elif "/activex/" in low and low.endswith(".xml"):
            found.append(blocks.finding("medium", "activex", "ActiveX control", n))
        elif low.startswith("customui/"):
            found.append(blocks.finding("low", "custom_ui", "custom ribbon (may call macros)", n))
    for n in names:
        if not n.endswith(".rels"):
            continue
        part = n.replace("_rels/", "")[:-5]
        for _, typ, target, external in rels(pkg, part):
            if external:
                sev, what = REL_SEVERITY.get(typ, ("medium", "external relationship"))
                links.append([typ, target, part])
                if sev != "info":
                    found.append(blocks.finding(sev, f"external_{typ}", f"{what}: {target}", part))
    return found, links


def _para_text(p: Any) -> str:
    out = []
    for el in p.iter():
        tag = local(el.tag)
        if tag == "t" and el.text:
            out.append(el.text)
        elif tag == "tab":
            out.append("\t")
        elif tag in ("br", "cr"):
            out.append("\n")
    return "".join(out)


def word(pkg: Package, part: str) -> tuple[str, list[dict[str, str]]]:
    root = pkg.xml(part)
    found: list[dict[str, str]] = []
    if root is None:
        return "", found
    lines: list[str] = []
    size = 0
    for el in root.iter():
        tag = local(el.tag)
        if tag in ("instrText", "fldSimple"):
            instr = el.text if tag == "instrText" else attr(el, "instr")
            m = FIELD_RE.search(instr or "")
            if m:
                sev = "high" if m.group(1).upper().startswith("DDE") else "medium"
                found.append(blocks.finding(sev, "field_" + m.group(1).lower(),
                                            f"field code (not evaluated): {(instr or '').strip()[:300]}", part))
        elif tag == "p" and size < MAX_TEXT_CHARS:
            line = _para_text(el)
            lines.append(line)
            size += len(line) + 1
    return "\n".join(lines), found


def powerpoint(pkg: Package) -> list[tuple[str, str]]:
    def num(n: str) -> int:
        m = re.search(r"(\d+)\.xml$", n)
        return int(m.group(1)) if m else 0

    slides = sorted((n for n in pkg.names() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)), key=num)
    out = []
    for n in slides[:500]:
        root = pkg.xml(n)
        if root is not None:
            out.append((n, "\n".join(_para_text(p) for p in root.iter() if local(p.tag) == "p")))
    return out


def render(src: Source, opts: Options) -> Iterator[Block]:
    pkg = Package(read_all(src, opts))
    kind, part = main_part(pkg)
    found, links = package_findings(pkg)
    content: list[Block] = []
    if kind == "word":
        body, fields = word(pkg, part)
        found += fields
        content.append(blocks.text("Document text", body, "docx"))
    elif kind == "powerpoint":
        slides = powerpoint(pkg)
        content.append(blocks.text("Slides text", "\n\n".join(f"--- {n} ---\n{t}" for n, t in slides), "pptx"))
    elif kind == "excel":
        from analizator.preview.ooxml_xlsx import workbook

        content += workbook(pkg, part, opts.page, found)
    props = [("type", kind), ("main part", part), ("members", len(pkg.names())), *core_props(pkg),
             *(("warning", e) for e in pkg.errors[:50])]
    yield blocks.properties("Office document", props)
    yield blocks.findings("Findings", found)
    if links:
        yield blocks.table("External relationships (not opened)", ["Type", "Target", "Part"], links)
    yield from content
