# FILE: src/analizator/gui/rules_model.py
"""Qt-free state of the "Rules and databases" window (T-042f): catalogue + local manifest only."""
from dataclasses import dataclass

from analizator.rules.catalog import SOURCES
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
        e = have.get(s.name) or {}
        out.append(Row(s.name, KIND_LABELS.get(s.kind, s.kind), s.description, s.size_hint, s.license,
                       str(e.get("version", "")), str(e.get("installed_utc", "")),
                       s.default or bool(e), s.kind == "nsrl"))
    return out


def large_selected(selected: list[str]) -> list[str]:
    return [r.name for r in rows() if r.large and r.name in selected]


def installed_kind(kind: str) -> bool:
    """Is any source of this catalogue kind (yara, sigma, attack, nsrl, clamav) installed?"""
    from analizator.rules.catalog import BY_NAME

    return any(BY_NAME[r.name].kind == kind and r.version for r in rows())
