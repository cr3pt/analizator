# FILE: src/analizator/gui/rules_model.py
"""Qt-free state of the "Rules and databases" window (T-042f): catalogue + local manifest only."""
from dataclasses import dataclass

from analizator.rules.catalog import BY_NAME, SOURCES
from analizator.rules.installed import KEYWORD
from analizator.rules.store import Store

KIND_LABELS = {"yara": "YARA", "sigma": "Sigma", "attack": "MITRE ATT&CK", "nsrl": "NSRL (hashes)", "clamav": "ClamAV"}


@dataclass(frozen=True, slots=True)
class Row:
    name: str
    kind: str
    description: str
    size: str
    license: str
    version: str  # "" = not installed
    installed_utc: str
    checked: bool  # default selection: installed or in the default set
    large: bool  # NSRL: gigabytes, hours of import


def rows(store: Store | None = None) -> list[Row]:
    store = store or Store()
    try:
        have = store.manifest()["sources"]
    except (OSError, ValueError):
        have = {}
    out = []
    for s in SOURCES:
        entry = have.get(s.name)
        e = entry if isinstance(entry, dict) else {}
        out.append(Row(s.name, KIND_LABELS.get(s.kind, s.kind), s.description, s.size_hint, s.license,
                       str(e.get("version") or ""), str(e.get("installed_utc", "")),
                       s.default or bool(e), s.kind == "nsrl"))
    return out


def large_selected(selected: list[str]) -> list[str]:
    return [r.name for r in rows() if r.large and r.name in selected]


def installed_kind(kind: str) -> bool:
    """Is any source of this catalogue kind (yara, sigma, attack, nsrl, clamav) installed?"""
    return kind in _installed_kinds()


def _installed_kinds() -> set[str]:
    return {BY_NAME[r.name].kind for r in rows() if r.version}


def installed_scan_defaults() -> dict[str, str]:
    """Disk scan fields to prefill from the local catalogue, without downloading or verifying files."""
    kinds = _installed_kinds()
    return {field: KEYWORD for field, kind in (("hashdb", "nsrl"), ("yara", "yara"), ("clamav", "clamav"))
            if kind in kinds}
