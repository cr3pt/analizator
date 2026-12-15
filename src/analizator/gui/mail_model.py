# FILE: src/analizator/gui/mail_model.py
"""Qt-free part of the Mail tab (T-055c): store rows, message rows, preview split into list and message.

Stores come from `mail.store` artifacts of the case (detector `mail`) and from mail files the
examiner previews in the Files tab. A store is a file (PST/OST, mbox: the preview plugin lists its
messages) or a folder of single messages (.eml/.emlx/.msg: one file per message).
"""
import json
from dataclasses import dataclass, field, replace
from typing import Any

from analizator.commands_fs import printable
from analizator.gui.casedata import CaseView
from analizator.gui.model import Row, human_size
from analizator.preview.validate import Preview
from analizator.timeutil import to_iso

STORE_COLUMNS = [("format", "Format"), ("client", "Client"), ("path", "Path"), ("messages", "Messages"),
                 ("size", "Size"), ("time", "Modified"), ("state", "State")]
MESSAGE_COLUMNS = [("n", "#"), ("folder", "Folder"), ("date", "Date"), ("from", "From"), ("subject", "Subject"),
                   ("attachments", "Attachments"), ("file", "File"), ("size", "Size")]
FOLDER_SUFFIX = {"eml": ".eml", "emlx": ".emlx", "msg": ".msg"}
PLUGIN = {"pst": "pst", "ost": "pst", "pab": "pst", "olm": "olm", "mbox": "mail", "eml": "mail", "emlx": "mail", "msg": "ole"}
LIST_TITLE = "Messages"
_HEADERS = {"#": "n", "folder": "folder", "date": "date", "from": "from", "subject": "subject",
            "attachments": "attachments", "size": "size"}


@dataclass(frozen=True, slots=True)
class Store:
    path: str
    fmt: str
    folder: bool  # a folder of single-message files

    @property
    def plugin(self) -> str:
        return PLUGIN.get(self.fmt, "auto")


@dataclass(slots=True)
class MailPage:
    info: list[tuple[str, Any]] = field(default_factory=list)  # store-level properties
    rows: list[dict[str, Any]] = field(default_factory=list)  # message list (None = keep the old one)
    has_list: bool = False
    truncated: bool = False
    message: Preview = field(default_factory=Preview)


def store_row(store: Store, data: dict[str, Any], mtime_ns: int | None, tz: str | None) -> dict[str, Any]:
    count = data.get("files") if store.folder else ""
    deleted = data.get("deleted")
    return {"format": store.fmt.upper(), "client": printable(str(data.get("client", ""))),
            "path": printable(store.path), "messages": count if isinstance(count, int) else "",
            "size": human_size(int(data.get("size") or 0)), "time": "" if mtime_ns is None else to_iso(mtime_ns, tz),
            "state": "deleted" if deleted is True else f"{deleted} deleted" if isinstance(deleted, int) and deleted
            else "", "store": store}


def case_stores(case: CaseView, tz: str | None = None) -> list[dict[str, Any]]:
    rows = case._query("SELECT source_path, timestamp_ns, data FROM artifacts WHERE module = 'mail.store' "
                       "ORDER BY source_path, id")
    out, seen = [], set()
    for r in rows:
        try:
            data = json.loads(r["data"])
        except ValueError:
            continue
        if not isinstance(data, dict) or str(data.get("format")) not in PLUGIN:
            continue
        store = Store(str(r["source_path"]), str(data["format"]), data.get("container") == "folder")
        if store not in seen:  # a store found by several scans is listed once
            seen.add(store)
            out.append(store_row(store, data, r["timestamp_ns"], tz))
    return out


def folder_rows(children: list[Row], fmt: str) -> list[dict[str, Any]]:
    suffix = FOLDER_SUFFIX.get(fmt, "")
    files = [c for c in children if not c.is_dir and c.name.lower().endswith(suffix)]
    return [{"n": i + 1, "file": c.name, "date": c.mtime, "size": human_size(c.size), "path": c.path,
             "folder": "deleted" if "deleted" in c.flags else ""} for i, c in enumerate(files)]


def _list_rows(block: dict[str, Any]) -> list[dict[str, Any]]:
    keys = [_HEADERS.get(str(c).lower(), "") for c in block["columns"]]
    out = []
    for row in block["rows"]:
        d: dict[str, Any] = {k: ("" if v is None else v) for k, v in zip(keys, row, strict=False) if k}
        if type(size := d.get("size")) is int:
            d["size"] = human_size(size)
        out.append(d)
    return out


def split(preview: Preview) -> MailPage:
    """Blocks before the nav block describe the store (its message list among them); the rest is one message."""
    page = MailPage()
    nav = next((i for i, b in enumerate(preview.blocks) if b["type"] == "nav"), None)
    head = preview.blocks[:nav] if nav is not None else []
    for b in head:
        if b["type"] == "table" and b.get("title") == LIST_TITLE:
            page.rows, page.has_list, page.truncated = _list_rows(b), True, bool(b.get("truncated"))
        elif b["type"] == "properties":
            page.info += [(str(k), v) for k, v in b["items"]]
    errors = [b for b in head if b["type"] == "error"]
    rest = preview.blocks[nav:] if nav is not None else preview.blocks
    page.message = replace(preview, blocks=errors + list(rest))
    return page


def summary(info: list[tuple[str, Any]]) -> str:
    wanted = ("type", "format", "messages", "folders", "encryption", "orphan items (recoverable)")
    return " | ".join(f"{k}: {v}" for k, v in info if k in wanted and v not in ("", None))
