"""Case-wide logon paths. Keep original event rows for timeline navigation."""
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from analizator.detect.logon_basis import basis_labels
from analizator.detect.logons import identity, validation
from analizator.gui.i18n import tr

Row = dict[str, Any]
Route = tuple[str, str, str, str, int]


@dataclass
class Paths:
    routes: dict[Route, list[Row]] = field(default_factory=dict)
    skipped: int = 0
    duplicates: int = 0
    _seen: set[tuple[Route, int, int]] = field(default_factory=set)

    def add(self, row: Row) -> None:
        if row.get("module") != "windows.evtx" or row.get("kind") != "evtx_event":
            return
        try:
            d = json.loads(row["detail"])
        except (ValueError, KeyError, TypeError, RecursionError):
            self.skipped += 1
            return
        if not isinstance(d, dict) or str(d.get("channel")).strip().casefold() != "security":
            return
        eid = d.get("event_id")
        if eid not in (4624, 4625, 4768, 4769, 4771, 4776):
            return
        ts = row.get("ts_ns")
        if d.get("recovered") or type(ts) is not int:
            self.skipped += 1
            return
        if eid == 4776:
            item = validation(d)
            if item is None:
                self.skipped += 1
                return
            station, user, validator, status = item
            route = (f"NTLM · {station}", user, validator, status, eid)
        else:
            principal = identity(d, kerberos=True)
            if principal is None:
                self.skipped += 1
                return
            (ip, host, mode), user = principal
            route = (ip, user, host, mode, eid)
        record = d.get("record_id")
        if type(record) is int:
            token = (route, ts, record)
            if token in self._seen:
                self.duplicates += 1
                return
            self._seen.add(token)
        self.routes.setdefault(route, []).append(row)

    def matching(self, query: str, multiple: bool = False) -> Iterable[Route]:
        """Multiple hosts means successful logons, never ticket requests alone."""
        hosts: dict[tuple[str, str], set[str]] = {}
        if multiple:
            for ip, user, host, _, eid in self.routes:
                if eid == 4624:
                    hosts.setdefault((ip, user), set()).add(host)
        words = query.casefold().split()
        for route in self.routes:
            if multiple and len(hosts.get((route[0], route[1]), ())) < 2:
                continue
            haystack = " ".join(map(str, route)).casefold()
            if all(word in haystack for word in words):
                yield route


def evidence(paths: Paths, routes: Iterable[Route]) -> list[Row]:
    return sorted((row for route in routes for row in paths.routes[route]),
                  key=lambda r: (r["ts_ns"] is None, r["ts_ns"], r["id"]))


def derived_route(row: Row) -> Route | None:
    """Map stored correlations to separate views without counting them as raw logons."""
    if row.get("module") not in ("detect.logons", "detect.evtx_rules"):
        return None
    try:
        d = json.loads(row["detail"])
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    if not isinstance(d, dict):
        return None
    if row["kind"] == "evtx_rule_match":
        return str(d.get("engine")), str(d.get("title")), str(d.get("computer")), str(d.get("event_id")), -3
    if row["kind"] == "logon_session":
        return str(d.get("source_ip")), str(d.get("user")), str(d.get("computer")), str(d.get("logon_type")), -1
    if row["kind"] == "logon_alert" and d.get("rule") == "possible_lateral_movement":
        return (str(d.get("source_computer")), str(d.get("source_user")), str(d.get("computer")),
                str(d.get("target_user")), -2)
    if row["kind"] == "logon_alert":
        return (str(d.get("source_ip") or ""), str(d.get("trigger_user") or ""),
                str(d.get("computer") or "—"), str(d.get("rule") or ""), -4)
    return None


def correlation_basis(row: Row) -> str:
    try:
        data = json.loads(row["detail"])
    except (ValueError, KeyError, TypeError, RecursionError):
        data = None
    basis = basis_labels(data.get("basis")) if isinstance(data, dict) else None
    if basis is None:
        return tr("No recorded explanation for this result.")
    checked, limits = basis
    return (tr("Checks that matched") + "\n" + "\n".join(f"• {tr(label)}" for label in checked) +
            "\n\n" + tr("Not verified by this correlation") + "\n" +
            "\n".join(f"• {tr(label)}" for label in limits))


def source_refs(selected: Row) -> list[int]:
    try:
        data = json.loads(selected["detail"])
    except (ValueError, KeyError, TypeError, RecursionError):
        return []
    ids = data.get("artifact_ids") if isinstance(data, dict) else None
    if isinstance(data, dict) and selected.get("kind") == "evtx_rule_match":
        if not isinstance(ids, list) or not ids:
            ids = [data.get("artifact_id")]
            if type(data.get("first_artifact_id")) is int:
                ids.insert(0, data["first_artifact_id"])
    if not isinstance(ids, list) or not all(type(i) is int and i > 0 for i in ids):
        return []
    return list(dict.fromkeys(ids))


def source_rows(ids: list[int], rows: Iterable[Row]) -> list[Row]:
    wanted = set(ids)
    by_id = {r["id"]: r for r in rows if (r.get("module"), r.get("kind")) == ("windows.evtx", "evtx_event")
             and r["id"] in wanted}
    return [by_id[i] for i in ids if i in by_id]
