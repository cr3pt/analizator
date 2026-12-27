"""Portable, private JSON projection of a case table, never a case report."""
import json
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from analizator.gui.datefilter import DateRule
from analizator.private_output import check_destination, private_opener
from analizator.timeutil import to_iso

if TYPE_CHECKING:
    from analizator.gui.tables import FilterTable

SCHEMA_VERSION = 1
# Deliberately omit paths, raw details, tags and free-text extracts. A report, single-artifact
# export or evidence export is a separate choice. Only emit columns currently shown.
PORTABLE_COLUMNS = frozenset({
    "attack", "evtx_record_status", "id", "kind", "macb", "module", "origin", "severity", "source",
    "source_zone_status", "time", "timestamp_utc",
})


def _when(ns: int | None) -> str | None:
    return None if ns is None else to_iso(ns)


def _records(rows: Iterable[dict[str, Any]], columns: list[str]) -> Iterable[dict[str, Any]]:
    for row in rows:
        yield {key: row.get(key) for key in columns}


def save_table(
    path: str | Path, table: FilterTable, *,
    view: Literal["artifacts", "timeline"], display_tz: str | None, date: DateRule | None,
    disk_events: bool = False, disk_source_loaded: bool = False, hidden_known_paths: bool = False,
) -> None:
    """Capture applied table filters and UTC bounds; do not dump the row's hidden backing data."""
    check_destination(str(path))
    # Flush the text edit's debounce before capturing state and rows. The date bar still uses
    # its previous valid DateRule unless the examiner successfully applied current edits.
    table.apply()
    columns = [key for i, (key, _) in enumerate(table.model.columns)
               if key in PORTABLE_COLUMNS and not table.view.isColumnHidden(i)]
    rows = table.model.rows
    earliest = latest = None
    undated = 0
    for row in rows:
        stamp = row.get("ts_ns")
        if type(stamp) is int:
            earliest = stamp if earliest is None else min(earliest, stamp)
            latest = stamp if latest is None else max(latest, stamp)
        else:
            undated += 1
    order = table.model.order
    sources: dict[str, Any] = {"case_artifacts": True}
    if view == "timeline":
        sources["disk_events"] = ("not_selected" if not disk_events else
                                  "loaded" if disk_source_loaded else "unavailable")
    info = {
        "schema_version": SCHEMA_VERSION,
        "scope": "table_view",
        "view": view,
        "display_timezone": display_tz or "UTC",
        "sources": sources,
        "filters": {
            "text_contains_case_insensitive": table.filter.text().strip().lower() or None,
            "text_search_columns": [key for key, _ in table.model.columns],
            **({"quick_findings": table.finding_scope.metadata()} if table.finding_scope.metadata() else {}),
            "columns_allowed_values": {key: sorted(values) for key, values in sorted(table.model.filters.allowed.items())},
            "date": None if date is None else {
                "basis": "timeline_timestamp_and_macb" if view == "timeline" else "artifact_timestamp",
                "field": date.field if view == "timeline" else "any",
                "operator": date.op,
                "start_inclusive_utc": _when(date.start), "end_inclusive_utc": _when(date.stop),
                "undated_excluded": True,
            },
            **({"hide_known_filesystem_paths": hidden_known_paths, "undated_artifacts_excluded_by_view": True}
               if view == "timeline" else {}),
        },
        "sort": None if order is None else {"column": order[0], "descending": order[1]},
        "columns": columns,
        "row_count": len(rows),
        "observed_time_range": {
            "first_utc": _when(earliest), "last_utc": _when(latest), "undated_rows": undated,
        },
    }
    # New file only. Stream rows instead of materializing a second potentially large table.
    with open(path, "x", encoding="utf-8", opener=private_opener) as stream:
        stream.write(json.dumps(info, ensure_ascii=True)[:-1] + ',\n"rows": [')
        for index, row in enumerate(_records(rows, columns)):
            stream.write(("," if index else "") + "\n" + json.dumps(row, ensure_ascii=True))
        stream.write("\n]}\n")
