# FILE: src/analizator/preview/zipxml.py
"""Bounded ZIP and XML reading for document previews (T-044e). Worker only.

ZIP: members are read from memory with hard caps that do not trust the sizes in the headers
(zip bombs), at most MAX_MEMBERS entries. XML: any DTD (DOCTYPE/ENTITY) is refused before
parsing, so no entity expansion or external entity can happen; expat never fetches anything.
"""
import io
import re
import zipfile
from xml.etree import ElementTree as ET

from analizator.preview.plugin import PreviewError

MAX_MEMBERS = 10_000
MAX_MEMBER = 32 << 20
MAX_TOTAL = 160 << 20
DTD = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)


class Package:
    def __init__(self, data: bytes) -> None:
        try:
            self.zf = zipfile.ZipFile(io.BytesIO(data))
            infos = self.zf.infolist()
        except (zipfile.BadZipFile, OSError, ValueError, EOFError) as exc:
            raise PreviewError(f"not a readable ZIP package: {exc}") from exc
        if len(infos) > MAX_MEMBERS:
            raise PreviewError(f"package has {len(infos)} members (limit {MAX_MEMBERS})")
        self.infos = {i.filename: i for i in infos if not i.is_dir()}
        self.budget = MAX_TOTAL
        self.errors: list[str] = []

    def names(self) -> list[str]:
        return list(self.infos)

    def read(self, name: str, limit: int = MAX_MEMBER) -> bytes | None:
        info = self.infos.get(name)
        if info is None:
            return None
        cap = min(limit, self.budget)
        try:
            with self.zf.open(info) as f:
                data = f.read(cap + 1)
        except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError,
                RuntimeError) as exc:  # RuntimeError: encrypted member
            self.errors.append(f"{name}: {exc}"[:300])
            return None
        if len(data) > cap:
            self.errors.append(f"{name}: larger than the preview limit, skipped")
            return None
        self.budget -= len(data)
        return data

    def xml(self, name: str) -> ET.Element | None:
        data = self.read(name)
        return None if data is None else parse_xml(data, name, self.errors)


def parse_xml(data: bytes, name: str, errors: list[str]) -> ET.Element | None:
    if DTD.search(data[:65536]) or DTD.search(data):
        errors.append(f"{name}: XML with a DTD refused")
        return None
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        errors.append(f"{name}: {exc}"[:300])
        return None


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def attr(el: ET.Element, name: str) -> str:
    for k, v in el.attrib.items():
        if local(k) == name:
            return v
    return ""


def rels(pkg: Package, part: str) -> list[tuple[str, str, str, bool]]:
    """Relationships of a part: (id, type tail, target, external)."""
    folder, _, base = part.rpartition("/")
    root = pkg.xml(f"{folder}/_rels/{base}.rels" if folder else f"_rels/{base}.rels")
    out = []
    for r in [] if root is None else root:
        out.append((attr(r, "Id"), attr(r, "Type").rsplit("/", 1)[-1], attr(r, "Target"),
                    attr(r, "TargetMode") == "External"))
    return out


def resolve(part: str, target: str) -> str:
    if target.startswith("/"):
        return target.lstrip("/")
    parts = part.rsplit("/", 1)[0].split("/") if "/" in part else []
    for seg in target.split("/"):
        if seg == "..":
            parts = parts[:-1]
        elif seg not in ("", "."):
            parts.append(seg)
    return "/".join(parts)
