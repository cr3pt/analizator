"""Common quick-filter semantics for saved and provisional findings."""
from dataclasses import dataclass
from typing import Any

from analizator.gui.incident import LEVELS, level

MARKS = {"important": "Important", "export": "For export", "note": "With a note"}


@dataclass(frozen=True)
class FindingScope:
    severity: str = ""
    kind: str = ""
    mark: str = ""

    def accepts(self, row: dict[str, Any]) -> bool:
        return ((not self.severity or level(row) == self.severity)
                and (not self.kind or row.get("kind") == self.kind)
                and (not self.mark or self.mark in row.get("_review_flags", ())))

    def metadata(self) -> dict[str, str]:
        return {key: value for key, value in (("severity", self.severity), ("kind", self.kind),
                                             ("review_mark", self.mark)) if value}


def alert_eligible(row: dict[str, Any]) -> bool:
    return level(row) in LEVELS[:3]
