# FILE: src/analizator/gui/casedata.py
"""Qt-free read-only view of a case directory for the GUI (T-040a).

Queries always run with mode=ro. SQLite alone may recover a pending rollback
before the query is retried. Strings from evidence pass through printable().
"""
import hashlib
import json
import sqlite3
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from analizator.audit import VerifyResult, verify
from analizator.case_reader import case_rows
from analizator.commands_fs import _check_tz, printable
from analizator.live_review import FOR_EXPORT, IMPORTANT
from analizator.timeline import artifact_clock, clock_basis, clock_columns, evtx_record_status
from analizator.timeutil import to_iso

from .i18n import tr

SEVERITY_ORDER = {"high": 0, "medium": 1, "info": 2}


@dataclass(frozen=True, slots=True)
class Evidence:
    id: int
    path: str
    format: str
    size: int
    sha256: str

    @property
    def label(self) -> str:
        return f"#{self.id} {Path(self.path).name} ({self.format})"


class CaseView:
    def __init__(self, directory: str) -> None:
        self.dir = Path(directory)
        self.db_path = self.dir / "case.db"
        if not self.db_path.is_file():
            raise ValueError(f"no case database in {directory}")

    @property
    def name(self) -> str:
        return self.dir.name

    def _query(self, sql: str, args: Iterable[Any] = ()) -> list[sqlite3.Row]:
        return list(self._rows(sql, args))

    def _rows(self, sql: str, args: Iterable[Any] = ()) -> Iterator[sqlite3.Row]:
        try:
            yield from case_rows(self.dir, sql, args)
        except sqlite3.Error as exc:
            raise ValueError(f"cannot read case database: {exc}") from exc

    def evidence(self) -> list[Evidence]:
        rows = self._query("SELECT id, path, format, size, sha256 FROM evidence ORDER BY id")
        return [Evidence(r["id"], r["path"], r["format"], r["size"], r["sha256"] or "") for r in rows]

    def artifacts(self, tz: str | None = None) -> list[dict[str, Any]]:
        """Rows for the artifact table, most severe first; "id" is the target for notes and tags."""
        _check_tz(tz)
        tags = self.tags_by_target()
        noted = {r[0] for r in self._query("SELECT DISTINCT target FROM notes WHERE target_type='artifact'")}
        out = []
        for r in self._rows("SELECT * FROM artifacts"):
            data = _loads(r["data"], {})
            attack = _loads(r["attack"], [])
            sev = str(data.get("severity", "-")) if isinstance(data, dict) else "-"
            info = data if isinstance(data, dict) else {}
            module, kind = str(r["module"]), str(r["kind"])
            stamp, raw = artifact_clock(module, r["timestamp_ns"], info)
            basis = clock_basis(module, kind, stamp, info)
            evtx = (module, kind) == ("windows.evtx", "evtx_event")
            channel = info.get("channel")
            target = str(r["id"])
            tagged = tags.get(("artifact", target), ())
            flags = tuple(name for name, enabled in (("important", IMPORTANT in tagged),
                                                      ("export", FOR_EXPORT in tagged), ("note", target in noted))
                          if enabled)
            out.append({
                **_clock_columns(stamp, raw), **_basis_columns(*basis),
                "evtx_record_status": _record_status_label(evtx_record_status(module, kind, info)),
                "_scan_origin": info.get("scan_origin") if evtx else None,
                "_source_origin": info.get("scan_origin"),
                "_deep_signature": info.get("discovery") in ("deep_signature", "sqlite_schema"),
                "_source_path": str(r["source_path"]),
                **({"_file_type": (info.get("extension"), info.get("detected"), info.get("looks_like"))}
                   if (module, kind) in (("detect.signature", "extension_mismatch"),
                                         ("detect.signature", "disguised_executable_name")) else {}),
                "_archive_signature": info.get("detected")
                if (module, kind) == ("detect.signature", "extension_mismatch")
                and info.get("category") == "archive"
                and info.get("detected") in ("zip", "tar", "gzip", "7z", "rar", "arj") else None,
                "_vm_candidate": {"origin": info.get("scan_origin"), "path": str(r["source_path"]),
                                  "sha256": info.get("sha256")}
                if (module, kind) == ("detect.clamav", "clamav_match")
                and not str(info.get("signature", "")).startswith("Heuristics.Limits.Exceeded") else None,
                "_evtx_scan_source": info.get("scan_source") if evtx else None,
                "_evtx_inode": info.get("source_inode") if evtx else None,
                "_evtx_channel": channel if evtx and isinstance(channel, str) else "",
                "_evtx_source_path": str(r["source_path"]) if evtx else "",
                "id": int(r["id"]), "severity": printable(sev), "module": printable(module),
                "kind": printable(str(r["kind"])), "path": printable(str(r["source_path"])),
                "ts_ns": stamp, "time": "" if stamp is None else to_iso(stamp, tz),
                "attack": ", ".join(printable(str(x)) for x in attack) if isinstance(attack, list) else "",
                "tags": ", ".join(tagged), "_review_flags": flags,
                "summary": artifact_summary(module, kind, info),
                "detail": printable(json.dumps(data, ensure_ascii=False, sort_keys=True)),
            })
        out.sort(key=lambda row: (SEVERITY_ORDER.get(row["severity"], 3), row["time"], row["id"]))
        return out

    def _artifact_record(self, ident: int) -> tuple[sqlite3.Row, dict[str, Any]] | None:
        rows = self._query("SELECT id, module, kind, source_path, timestamp_ns, data FROM artifacts WHERE id = ?",
                           (ident,))
        if not rows:
            return None
        row = rows[0]
        try:
            info = _loads(row["data"], {})
        except RecursionError:
            info = {}
        return row, info if isinstance(info, dict) else {}

    def artifact_origin(self, ident: int) -> dict[str, Any] | None:
        """Resolve provenance from the saved row, not UI context or a matching path."""
        if type(ident) is not int or not 0 < ident < 2**63:
            return None
        saved = self._artifact_record(ident)
        if saved is None:
            return None
        row, info = saved
        module, kind = row["module"], row["kind"]
        unknown = tr("Not recorded")
        location: dict[str, Any] = {tr("Case artifact ID"): ident}
        provenance: dict[str, Any] = {tr("Recorded by"): module or unknown}
        stamp, _raw = artifact_clock(module, row["timestamp_ns"], info)
        provenance[tr("Timestamp basis")] = _basis_columns(*clock_basis(module, kind, stamp, info))["timestamp_basis"]
        if module == "detect.external":
            lookup = (("engine", "Engine"), ("parser_version", "Import parser version"), ("sha256", "Export SHA-256"),
                      ("row", "Export row"), ("match", "Export match"), ("evidence_index", "Export member"))
            for key, label in lookup:
                value = info.get(key)
                if key != "evidence_index" or value is not None:
                    provenance[tr(label)] = _origin_value(value)
        if module in ("detect.external", "detect.evtx_rules"):
            provenance[tr("Rule ID")] = _origin_value(info.get("rule_id"))
        src_row, src_info = row, info
        raw_evtx = (module, kind) == _RAW_EVTX
        if not raw_evtx and (module, kind) in _SINGLE_LINKS:
            target = info.get("artifact_id")
            many = module == "detect.evtx_rules" and any(
                k in info for k in ("artifact_ids", "first_artifact_id", "omitted_artifact_ids"))
            linked = self._artifact_record(target) if not many and type(target) is int and 0 < target < 2**63 else None
            if linked is not None and (linked[0]["module"], linked[0]["kind"]) == _RAW_EVTX:
                src_row, src_info = linked
                raw_evtx = True
                provenance[tr("Source EVTX artifact ID")] = target
            else:
                provenance[tr("Source EVTX artifact ID")] = tr("See event members") if many else unknown
                if module == "detect.external" and "artifact_id" in info:
                    provenance[tr("Timestamp basis")] = tr("Basis not recorded")
        location[tr("Evidence registration ID")] = unknown
        if raw_evtx:
            link_row = {"module": src_row["module"], "kind": src_row["kind"], "_scan_origin": src_info.get("scan_origin")}
            origin = evtx_scan_origin(link_row)
            target = registered_evtx_evidence(link_row, self.evidence())
            if target is not None:
                location[tr("Evidence registration ID")] = target.id
            for key, label in (("partition", "Partition"), ("volume", "Volume"),
                               ("snapshot", "Snapshot"), ("shadow", "Shadow copy")):
                if key in ("partition", "volume") or origin.get(key) is not None:
                    location[tr(label)] = _origin_value(origin.get(key))
            location.update({
                tr("Log path in evidence"): _origin_value(src_row["source_path"]),
                tr("Channel"): _origin_value(src_info.get("channel")),
                tr("Record ID"): _origin_value(src_info.get("record_id")),
                tr("Offset in EVTX file (bytes)"): _origin_value(src_info.get("record_offset")),
                tr("Inode"): _origin_value(src_info.get("source_inode")),
                tr("EVTX record status"): _record_status_label(evtx_record_status(*_RAW_EVTX, src_info)) or unknown,
            })
            provenance[tr("Record fields source")] = tr(
                "Imported detection export" if module == "detect.external" else
                "Rule output linked to EVTX" if module == "detect.evtx_rules" else "Stored EVTX record")
        else:
            location[tr("Recorded source locator")] = _origin_value(row["source_path"])
            provenance[tr("Record fields source")] = (
                tr("Imported detection export") if module == "detect.external" else tr("Saved artifact fields"))
        return {tr("Locator"): location, tr("Field provenance"): provenance}

    def tags_by_target(self) -> dict[tuple[str, str], list[str]]:
        rows = self._query("SELECT t.name, l.target_type, l.target FROM tags t "
                           "JOIN tag_links l ON l.tag_id = t.id ORDER BY t.name")
        out: dict[tuple[str, str], list[str]] = {}
        for r in rows:
            out.setdefault((r["target_type"], r["target"]), []).append(printable(r["name"]))
        return out

    def annotations(self, tz: str | None = None) -> list[dict[str, str]]:
        """Notes, tags and bookmarks as one list of rows (type, target, text, author, time)."""
        rows = [{"type": "note", "target": f"{r['target_type']}:{r['target']}", "text": r["body"],
                 "author": r["author"], "time": to_iso(r["created_ns"], tz)}
                for r in self._query("SELECT * FROM notes ORDER BY id")]
        rows += [{"type": "tag", "target": f"{t}:{v}", "text": name, "author": "", "time": ""}
                 for (t, v), names in self.tags_by_target().items() for name in names]
        rows += [{"type": "bookmark", "target": f"file:{r['evidence_id']}:{r['path']}", "text": r["comment"],
                  "author": "", "time": to_iso(r["created_ns"], tz)}
                 for r in self._query("SELECT * FROM bookmarks ORDER BY id")]
        return [{k: printable(str(v)) for k, v in row.items()} for row in rows]

    def verify(self) -> VerifyResult:
        return verify(str(self.dir / "audit.jsonl"))

    def exports_dir(self) -> Path:
        return self.dir / "exports"


_RAW_EVTX = ("windows.evtx", "evtx_event")
_SINGLE_LINKS = frozenset({("detect.external", "external_detection"),
                           ("detect.evtx_rules", "evtx_rule_match")})


def _origin_value(value: object) -> str | int:
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and value.strip():
        return value
    return tr("Not recorded")


def _loads(text: str, default: Any) -> Any:
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return default


def artifact_summary(module: str, kind: str, data: dict[str, Any]) -> str:
    """A short signpost for the result list, never a replacement for the stored detail."""
    if (module, kind) == ("windows.evtx", "evtx_event") and type(data.get("event_id")) is int:
        from analizator.plugins.standard.windows_evtx import sysmon_context

        # Derive from the original provider/channel, also for already saved EVTX rows.
        if (context := sysmon_context(data)) is not None:
            action = str(context["event"]).replace("_", " ")
            values = [tr("Sysmon event {}").format(data["event_id"]), action,
                      context.get("image_name"), context.get("target_name"), data.get("computer"),
                      _record_status_label(evtx_record_status(module, kind, data))]
        else:
            values = [tr("Windows event {}").format(data["event_id"]), data.get("channel"), data.get("computer"),
                      _record_status_label(evtx_record_status(module, kind, data))]
    elif module == "detect.ransomware":
        signals = data.get("matched_signals")
        labels = {"encrypted": "Encryption claim", "decryption": "DECRYPTION", "decryption_id": "DECRYPTION ID",
                  "recovery": "Recovery instructions", "payment": "Payment reference", "contact": "Contact details",
                  "victim_id": "Victim ID", "threat": "Threat or warning"}
        values = ([tr(labels[key]) for key in signals if isinstance(key, str) and key in labels]
                  if isinstance(signals, list) else [])
    elif (module, kind) == ("windows.activity", "scheduled_task"):
        actions = data.get("actions")
        commands = [item.get("command") for item in actions[:2] if isinstance(item, dict)] if isinstance(actions, list) else []
        values = [data.get("uri"), *commands]
    elif (module, kind) == ("windows.activity", "internet_shortcut"):
        values = [data.get("target_scheme"), data.get("target_host")]
    elif module in ("server.iis", "server.apache", "server.nginx", "server.exchange",
                    "server.postgresql", "server.redis", "server.ssh"):
        values = [data.get(key) for key in ("event", "method", "request_path", "uri_stem",
                                           "server_level", "level", "code", "sqlstate", "event_id",
                                           "direction", "proxy_protocol", "client_ip")]
        for key in ("status", "http_status"):
            if type(code := data.get(key)) is int and 100 <= code <= 599:
                values.append(f"HTTP {code}")
    else:
        values = [data.get(key) for key in ("title", "original_path", "rule", "signature", "url", "label", "command", "event", "message")]
    fields = [printable(value[:128]).strip() for value in values if isinstance(value, str) and value.strip()]
    return " · ".join(dict.fromkeys(fields))[:200]


def _clock_columns(stamp: int | None, raw: object) -> dict[str, str]:
    columns = {key: printable(value or "") for key, value in clock_columns(stamp, raw).items()}
    status = columns["source_zone_status"]
    columns["source_zone_status"] = tr({
        "explicit_offset": "Explicit offset", "unknown": "Unknown source zone", "not_recorded": "Not recorded",
    }[status])
    return columns


_PRECISIONS = frozenset(10**n for n in range(10))
_BASIS_LABELS = {
    "missing": "No established event time",
    "stored": "Basis not recorded",
    "filesystem_metadata": "File system metadata (MACB)",
    "source_clock": "Source timestamp with offset",
    "evtx_unspecified": "EVTX FILETIME, field not recorded",
    "evtx_time_created": "EVTX TimeCreated (FILETIME)",
    "evtx_record_header": "EVTX record header (FILETIME)",
    "linked_evtx": "Time of linked EVTX record",
}


def _basis_columns(basis: object, precision: object, source_precision: object) -> dict[str, str]:
    def precision_label(value: object) -> str:
        # Only the units used by the reader are valid display metadata.
        if type(value) is not int or value not in _PRECISIONS:
            return tr("Not recorded")
        for size, unit in ((10**9, "s"), (10**6, "ms"), (10**3, "µs"), (1, "ns")):
            if value >= size:
                return f"{value // size} {unit}"
        return tr("Not recorded")

    selected = basis if isinstance(basis, str) and basis in _BASIS_LABELS else "stored"
    return {"timestamp_basis": tr(_BASIS_LABELS[selected]),
            "timestamp_precision_ns": precision_label(precision),
            "source_precision_ns": precision_label(source_precision)}


def evtx_scan_origin(row: dict[str, Any]) -> dict[str, Any]:
    """The recorded scan target; never infer it from the currently open image or a basename."""
    if (row.get("module"), row.get("kind")) != ("windows.evtx", "evtx_event"):
        return {}
    origin = row.get("_scan_origin")
    return origin if isinstance(origin, dict) else {}


def registered_evtx_evidence(row: dict[str, Any], evidence: Iterable[Evidence]) -> Evidence | None:
    origin = evtx_scan_origin(row)
    ident = origin.get("evidence_id")
    if type(ident) is not int or ident <= 0:
        return None
    return next((e for e in evidence if e.id == ident and origin.get("path_key") ==
                 hashlib.sha256(e.path.encode("utf-8", "surrogatepass")).hexdigest()), None)


def _record_status_label(status: str | None) -> str:
    if status is None:
        return ""
    return tr({
        "outside_declared_chunks": "EVTX record outside declared chunks",
        "active": "Active EVTX record", "recovered": "Recovered EVTX record", "unknown": "Unknown EVTX record status",
    }[status])


def load_timeline(path: str, tz: str | None = None) -> list[dict[str, Any]]:
    """Rows of a `timeline --format json` file, times rendered in tz from ts_ns."""
    _check_tz(tz)
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, list):
        raise ValueError("timeline file is not a JSON list")
    out = []
    for ev in raw:
        ts = ev.get("ts_ns") if isinstance(ev, dict) else None
        if not isinstance(ts, int) or isinstance(ts, bool):
            continue
        fallback = "filesystem_metadata" if ev.get("source") == "fs" and ev.get("kind") == "macb" else "stored"
        basis = _basis_columns(ev.get("timestamp_basis", fallback), ev.get("timestamp_precision_ns"),
                               ev.get("source_precision_ns"))
        source, kind = ev.get("source"), ev.get("kind")
        data = {}
        if (source, kind) == ("windows.evtx", "evtx_event"):
            # Derive from the original marker even for exports before the dedicated column.
            try:
                detail = _loads(ev.get("detail"), {})
            except RecursionError:
                detail = {}
            if isinstance(detail, dict):
                data = detail
        status = _record_status_label(evtx_record_status(source, kind, data))
        out.append({**_clock_columns(ts, ev.get("source_time")), **basis, "evtx_record_status": status,
                    "ts_ns": ts, "time": to_iso(ts, tz),
                    "macb": printable(str(ev.get("macb", ""))),
                    "source": printable(str(ev.get("source", ""))), "kind": printable(str(ev.get("kind", ""))),
                    "path": printable(str(ev.get("path", ""))), "detail": printable(str(ev.get("detail", "")))})
    return out


def matches(row: dict[str, Any], text: str, columns: Iterable[str]) -> bool:
    """Case-insensitive substring filter over the given columns; empty text matches everything."""
    needle = text.strip().lower()
    return not needle or any(needle in str(row.get(c, "")).lower() for c in columns)
