# FILE: src/analizator/plugins/standard/macos_btm.py
"""Login/background items (BTM) and Recent Items shared file lists (T-015c).

BTM: /private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v*.btm (macOS 13+) and
~/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm (older).
Recent Items: ~/Library/Application Support/com.apple.sharedfilelist/**/*.sfl2|sfl3.
Both are NSKeyedArchiver plists; items are found generically (bookmark blobs and item-like
dictionaries), because their class layout differs between macOS versions.
"""
import plistlib
import re
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from analizator.artifacts.bookmark import BookmarkError
from analizator.artifacts.bookmark import parse as parse_bookmark
from analizator.artifacts.nskeyed import ArchiveError, decode
from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.persistence_launchd import suspicious_location

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "macos.btm"
MAX_FILE = 16 << 20
MAX_ITEMS = 2000
_BTM = re.compile(r"^((/private)?/var/db/com\.apple\.backgroundtaskmanagement/BackgroundItems-v\d+\.btm"
                  r"|/Users/[^/]+/Library/Application Support/com\.apple\.backgroundtaskmanagementagent/"
                  r"backgrounditems\.btm)$")
_SFL = re.compile(r"^/Users/([^/]+)/Library/Application Support/com\.apple\.sharedfilelist/(.+\.sfl[23])$")
# BTM type bits (as reported by Apple's sfltool dumpbtm); unknown bits are kept in type_flags.
TYPE_BITS = {0x1: "user_item", 0x2: "app", 0x4: "login_item", 0x8: "agent", 0x10: "daemon",
             0x20: "developer", 0x10000: "legacy", 0x80000: "curated"}
DISPOSITION_BITS = {0x1: "enabled", 0x2: "allowed", 0x4: "hidden", 0x8: "notified"}
_ITEM_KEYS = ("name", "identifier", "developerName", "teamIdentifier", "bundleIdentifier",
              "executablePath", "url", "uuid")


class ListError(ValueError):
    pass


def _walk(node: Any, budget: list[int]) -> Iterator[Any]:
    stack = [node]
    while stack:
        budget[0] -= 1
        if budget[0] < 0:
            raise ListError("too many nodes")
        n = stack.pop()
        yield n
        if isinstance(n, dict):
            stack.extend(reversed(list(n.values())))
        elif isinstance(n, list):
            stack.extend(reversed(n))


def load(raw: bytes) -> Any:
    try:
        return decode(plistlib.loads(raw))
    except ArchiveError as exc:
        raise ListError(str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - hostile plist; any parser failure is a finding
        raise ListError(f"plist parse error: {str(exc)[:200]}") from exc


def _bits(value: Any, table: dict[int, str]) -> list[str]:
    return [n for b, n in table.items() if isinstance(value, int) and value & b]


def _target(d: dict[str, Any]) -> dict[str, Any]:
    for key in ("bookmark", "Bookmark"):
        blob = d.get(key)
        if isinstance(blob, bytes) and blob[:4] in (b"book", b"alis"):
            try:
                return parse_bookmark(blob)
            except BookmarkError as exc:
                return {"bookmark_error": str(exc)[:200]}
    return {}


def btm_items(root: Any) -> list[dict[str, Any]]:
    out = []
    for n in _walk(root, [200_000]):
        if not isinstance(n, dict) or not ({"executablePath", "url", "bookmark"} & set(n)) \
                or not ({"type", "disposition", "identifier"} & set(n)):
            continue
        item: dict[str, Any] = {k: str(n[k])[:500] for k in _ITEM_KEYS if isinstance(n.get(k), str | int)}
        item.update(type_flags=n.get("type") if isinstance(n.get("type"), int) else None,
                    type=_bits(n.get("type"), TYPE_BITS), disposition=_bits(n.get("disposition"), DISPOSITION_BITS))
        item.update(_target(n))
        out.append(item)
        if len(out) >= MAX_ITEMS:
            break
    return out


def _btm_artifacts(path: str, ts: int | None, root: Any) -> Iterator[Artifact]:
    for item in btm_items(root):
        target = str(item.get("executablePath") or item.get("path") or item.get("url") or "")
        target = target.removeprefix("file://")
        flagged = bool(target) and suspicious_location(target)
        item["severity"] = "high" if flagged and "enabled" in item["disposition"] else \
            "medium" if flagged else "info"
        yield Artifact(MODULE, "background_item", path, ts, item,
                       ("T1547.015",) if item["severity"] != "info" else ())


def _sfl_artifacts(path: str, user: str, name: str, ts: int | None, root: Any) -> Iterator[Artifact]:
    rank = 0
    for n in _walk(root, [200_000]):
        if not isinstance(n, dict):
            continue
        target = _target(n)
        if not target:
            continue
        data = {"severity": "info", "user": user, "list": name, "order": rank, **target}
        if isinstance(n.get("Name"), str):
            data["display_name"] = n["Name"][:300]
        yield Artifact(MODULE, "recent_item", path, ts, data)
        rank += 1
        if rank >= MAX_ITEMS:
            break


def scan_btm(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str] | None = None) -> Iterator[Artifact]:
    for e in entries:
        sfl = _SFL.match(e.path)
        if not (sfl or _BTM.match(e.path)) or e.kind != "file" or not e.allocated or e.size == 0:
            continue
        ts = e.mtime_ns or e.btime_ns
        try:
            if e.size > MAX_FILE:
                raise OSError(f"list larger than {MAX_FILE} bytes, skipped")
            root = load(fs.read(e.path, 0, e.size))
            arts = list(_sfl_artifacts(e.path, sfl.group(1), sfl.group(2), ts, root) if sfl
                        else _btm_artifacts(e.path, ts, root))
        except OSError as exc:
            if errors is not None:
                errors.append(f"{e.path}: {exc}")
            continue
        except ListError as exc:
            yield Artifact(MODULE, "list_unparseable", e.path, ts, {"severity": "medium", "error": str(exc)[:200]})
            continue
        yield from arts
