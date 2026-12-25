"""Case-local, explainable candidate groups. Never infer identity from timestamps or basenames."""
import hashlib
import json
import re
import sqlite3
from collections.abc import Iterator
from contextlib import suppress
from pathlib import Path
from typing import Any

from analizator.case_index import Results
from analizator.commands_fs import printable
from analizator.detect.external import Locator, event_locator
from analizator.detect.rule_aliases import RuleAliases, rule_id
from analizator.gui.i18n import language, tr
from analizator.gui.incident import LEVELS, Row, level
from analizator.memory.correlate import image_key

Key = tuple[str, str, str]  # reason, scope, value
Match = tuple[Row, str, str]  # original row, field, source type
_SHA = re.compile(r"[0-9a-fA-F]{64}")
_GUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")


def _text(value: Any) -> str:
    return value if isinstance(value, str) and value.isprintable() and value.strip() else ""


def _path(value: Any) -> str:
    path = _text(value)
    if _DRIVE.match(path):
        return path.replace("/", "\\").casefold()
    return path if path.startswith("/") and path != "/" else ""


def _keys(art: Row, data: Row) -> Iterator[tuple[Key, str]]:
    kind, module = art["kind"], art["module"]
    fields = data.get("fields") if module == "windows.evtx" else None
    fields = fields if isinstance(fields, dict) else {}
    row = data.get("row") if kind == "vol_row" else None
    row = row if isinstance(row, dict) else {}
    if (module, kind) in (("detect.external", "external_detection"), ("detect.sigma", "sigma_match"),
                          ("detect.evtx_rules", "evtx_rule_match")):
        rule = _text(data.get("rule_id")).lower().strip("{}")
        target = data.get("artifact_id")
        if type(target) is int and target > 0 and _GUID.fullmatch(rule) and rule.replace("-", "").strip("0"):
            yield ("Same rule and event", f"#{target}", rule), "rule_id + artifact_id"
        if module in ("detect.external", "detect.evtx_rules"):
            # The export path and digest identify the report, not a file from the evidence.
            return
    if module == "windows.activity":
        field = "application" if kind.startswith("srum_") else "path"
        yield ("File path", "", _path(data.get(field))), field
    digest = _text(data.get("sha256"))
    if _SHA.fullmatch(digest) and digest != "0" * 64:
        yield ("SHA-256", "", digest.lower()), "sha256"
    if kind in ("memory_image", "binary_id") and (binary := image_key(data)):
        if _text(binary[1]):
            yield ("Binary ID", *binary), {"elf": "build_id", "macho": "uuid", "pe": "key"}[binary[0]]
    if kind == "memory_backed_image" and data.get("type") in ("elf", "macho", "pe"):
        yield ("Binary ID", data["type"], _text(data.get("id"))), "id"

    if kind == "memory_url":
        yield ("URL", "", _text(data.get("value"))), "value"
    if kind == "browser_visit":
        yield ("URL", "", _text(data.get("url"))), "url"
    if kind == "browser_download":
        urls = data.get("urls")
        if isinstance(urls, list):
            for url in urls:
                yield ("URL", "", _text(url)), "urls"
        yield ("File path", "", _path(data.get("target_path"))), "target_path"
    if kind in ("shell_command", "memory_shell_history", "cron_job"):
        yield ("Command", "", _text(data.get("command"))), "command"
    if module == "linux.journal":
        yield ("Command", "", _text(data.get("cmdline"))), "cmdline"
        yield ("File path", "", _path(data.get("exe"))), "exe"
    if module.startswith("detect.") or module in ("search", "hashlist") or kind == "binary_id":
        yield ("File path", "", _path(art["path"])), "source_path"
    if kind == "memory_backed_image" and isinstance(data.get("paths"), list):
        for path in data["paths"]:
            yield ("File path", "", _path(path)), "paths"
    if fields:
        for name in ("Image", "NewProcessName", "TargetFilename"):
            yield ("File path", "", _path(fields.get(name))), "fields." + name
        yield ("Command", "", _text(fields.get("CommandLine"))), "fields.CommandLine"
        host = _text(data.get("computer")).casefold()
        for name in ("ProcessGuid", "ParentProcessGuid"):
            guid = _text(fields.get(name)).lower().strip("{}")
            if host and _GUID.fullmatch(guid) and guid.replace("-", "").strip("0"):
                yield ("Process GUID", host, guid), "fields." + name
    if row:
        pid = row.get("PID")
        if type(pid) in (str, int) and re.fullmatch(r"[1-9][0-9]{0,9}", str(pid)) and art["path"]:
            yield ("PID in dump", art["path"], str(pid)), "row.PID"
        for name in ("Path", "ImagePathName"):
            yield ("File path", "", _path(row.get(name))), "row." + name


def _detail(art: Row) -> Row | None:
    try:
        data = json.loads(art["detail"])
    except (ValueError, TypeError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _mapped_key(art: Row, data: Row, aliases: RuleAliases,
                events: dict[int, tuple[int, Locator]]) -> tuple[Key, str] | None:
    if (art["module"], art["kind"]) != ("detect.external", "external_detection"):
        return None
    engine = _text(data.get("engine"))
    ident = rule_id(data.get("rule_id"))
    alias = aliases.get((engine, ident))
    target = data.get("artifact_id")
    locator = data.get("locator")
    if (not alias or type(target) is not int or not isinstance(locator, list) or len(locator) != 4
            or type(locator[2]) is not int or type(locator[3]) is not int
            or type(art["ts_ns"]) is not int or events.get(target) != (art["ts_ns"], tuple(locator))):
        return None
    return ("Mapped rules and same event", f"#{target}", alias), ident


def correlate(artifacts: list[Row], aliases: RuleAliases | None = None) -> list[Row]:
    """One inverted index, not a Cartesian product. Repeated scans alone do not form a link."""
    index: dict[Key, list[Match]] = {}
    events: dict[int, tuple[int, Locator]] = {}
    candidates: list[tuple[Row, Row, str]] = []
    mapped_ids: dict[Key, set[str]] = {}
    for art in artifacts:
        if (data := _detail(art)) is None:
            continue
        source = art["module"] + "/" + art["kind"]
        if art["module"] in ("detect.external", "detect.evtx_rules"):
            source += "/" + _text(data.get("engine"))
        if art["kind"] == "vol_row":
            source += "/" + _text(data.get("plugin"))
        if art["module"] == "windows.evtx":
            source += "/" + str(data.get("event_id", ""))
        used = set()
        for key, field in _keys(art, data):
            if key[2] and key not in used:
                used.add(key)
                index.setdefault(key, []).append((art, field, source))

        if aliases:
            if (art["module"], art["kind"]) == ("windows.evtx", "evtx_event"):
                if not data.get("recovered") and type(art["ts_ns"]) is int and (loc := event_locator(data)):
                    events[art["id"]] = art["ts_ns"], loc
            elif (art["module"], art["kind"]) == ("detect.external", "external_detection"):
                candidates.append((art, data, source))

    if aliases:
        for art, data, source in candidates:
            if mapped := _mapped_key(art, data, aliases, events):
                key, ident = mapped
                index.setdefault(key, []).append((art, "rule alias + artifact_id", source))
                mapped_ids.setdefault(key, set()).add(ident)

    groups: list[Row] = []
    for (reason, scope, value), matches in index.items():
        if len(matches) < 2 or (reason == "Mapped rules and same event"
                                and len(mapped_ids[(reason, scope, value)]) < 2):
            continue
        sources = {source for _, _, source in matches}
        if len(sources) < 2 and not (reason == "SHA-256" and len({a["path"] for a, _, _ in matches}) > 1):
            continue
        matches.sort(key=lambda m: (m[0]["ts_ns"] is None, m[0]["ts_ns"] or 0, m[0]["id"]))
        top = min(LEVELS.index(level(a)) for a, _, _ in matches)
        groups.append({"reason": tr(reason), "value": printable(value), "scope": printable(scope),
                       "count": len(matches), "severity": LEVELS[top], "sources": len(sources),
                       "matches": matches, "first": matches[0][0]["time"]})
    groups.sort(key=lambda g: (LEVELS.index(g["severity"]), -g["count"], g["reason"], g["value"], g["scope"],
                               tuple(art["id"] for art, _, _ in g["matches"])))
    return groups


def cached_correlate(artifacts: list[Row], directory: Path | None,
                     aliases: RuleAliases | None = None) -> list[Row]:
    """Reuse default group membership; never write a user-supplied rule map into the case cache."""
    if directory is None or aliases:
        return correlate(artifacts, aliases)
    h = hashlib.sha256(("v5/" + language()).encode())
    for row in artifacts:
        h.update(json.dumps([row.get(k) for k in ("id", "module", "kind", "detail", "path", "ts_ns",
                                                   "severity")]).encode())
    store = Results(directory)
    with suppress(sqlite3.Error, OSError, TypeError, IndexError, ValueError, KeyError):
        saved = store.get("case", "relations")
        if saved and saved[0] == h.hexdigest():
            by_id = {a["id"]: a for a in artifacts}
            for group in saved[1]:
                group["matches"] = [(by_id[i], field, source) for i, field, source in group["matches"]]
                group["first"] = group["matches"][0][0]["time"]
            return saved[1]
    result = correlate(artifacts)
    reduced = [dict(g, matches=[(a["id"], f, s) for a, f, s in g["matches"]]) for g in result]
    with suppress(sqlite3.Error, OSError, ValueError):
        store.put("case", "relations", "", [h.hexdigest(), reduced])
    return result
