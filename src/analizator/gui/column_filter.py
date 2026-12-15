# FILE: src/analizator/gui/column_filter.py
"""Qt-free per-column value filters for FilterTable, like Excel's AutoFilter (T-040i).

A filter keeps the set of allowed cell texts for one column. The value list offered for a column is
built from the rows that pass every OTHER filter, so the choices narrow as filters are combined.
"""
from collections import Counter
from collections.abc import Iterable, Sequence
from typing import Any

EMPTY = ""  # cell text of a missing or empty value


def cell(row: dict[str, Any], key: str) -> str:
    value = row.get(key)
    return EMPTY if value is None else str(value)


class ColumnFilters:
    def __init__(self) -> None:
        self.allowed: dict[str, frozenset[str]] = {}

    def __bool__(self) -> bool:
        return bool(self.allowed)

    def active(self, key: str) -> bool:
        return key in self.allowed

    def set(self, key: str, values: Iterable[str] | None) -> None:
        """Allow only values in key; None removes the filter of that column."""
        if values is None:
            self.allowed.pop(key, None)
        else:
            self.allowed[key] = frozenset(values)

    def clear(self) -> None:
        self.allowed.clear()

    def passes(self, row: dict[str, Any], skip: str | None = None) -> bool:
        return all(cell(row, k) in v for k, v in self.allowed.items() if k != skip)

    def apply(self, rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
        return [r for r in rows if self.passes(r)] if self.allowed else list(rows)

    def choices(self, rows: Sequence[dict[str, Any]], key: str) -> list[tuple[str, int]]:
        """(value, count) for key over rows passing the other filters, sorted case-insensitively."""
        counts = Counter(cell(r, key) for r in rows if self.passes(r, skip=key))
        return sorted(counts.items(), key=lambda vc: (vc[0].lower(), vc[0]))


def search(values: Iterable[str], text: str) -> list[str]:
    """Values containing text, case-insensitive; empty text returns all of them."""
    needle = text.strip().lower()
    return [v for v in values if needle in v.lower()] if needle else list(values)


def sort_rows(rows: Sequence[dict[str, Any]], key: str, descending: bool = False,
              by: str | None = None) -> list[dict[str, Any]]:
    """Rows ordered by column key (or the raw value under `by`, e.g. ts_ns for a time column);
    numbers compare as numbers, text case-insensitively; missing values always go last."""
    def value(row: dict[str, Any]) -> tuple[int, Any]:
        v = row.get(by or key)
        if v is None or v == "":
            return (2, "")
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return (0, v)
        return (1, str(v).lower())

    present = [r for r in rows if value(r)[0] != 2]
    kinds = {value(r)[0] for r in present}
    keyf = value if len(kinds) <= 1 else (lambda r: (1, str(r.get(by or key)).lower()))
    present.sort(key=keyf, reverse=descending)
    return present + [r for r in rows if value(r)[0] == 2]
