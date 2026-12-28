# FILE: tests/test_artifacts_btm.py
import datetime as dt
import plistlib
import random
import struct

import pytest
from keyed_build import Obj, archive, bookmark

from analizator.artifacts import bookmark as bm
from analizator.artifacts.nskeyed import ArchiveError, decode
from analizator.contracts.types import FileEntry
from analizator.plugins.standard.macos_btm import ListError, load, scan_btm
from analizator.plugins.standard.macos_system import scan_system
from analizator.timeutil import from_cocoa

BTM = "/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v8.btm"
SFL = ("/Users/anna/Library/Application Support/com.apple.sharedfilelist/"
       "com.apple.LSSharedFileList.ApplicationRecentDocuments/com.apple.textedit.sfl3")


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset : offset + size]


def run(scan, files):
    entries = [FileEntry(p, i, "file", len(b), mtime_ns=11) for i, (p, b) in enumerate(files.items())]
    errors: list[str] = []
    return list(scan(FakeFs(files), entries, errors)), errors


def btm_store(*items):
    return archive(Obj("Storage", store=Obj("ItemStore", itemsByUserIdentifier={"UUID-1": list(items)})))


def item(name, exe, disposition=0x3, type_=0x10008, team=None):
    return Obj("Item", name=name, identifier=f"16.{name}", executablePath=exe, type=type_,
               disposition=disposition, teamIdentifier=team, developerName="Dev",
               bookmark=bookmark([c for c in exe.split("/") if c]))


def test_bookmark_parse():
    b = bookmark(["Users", "anna", "Documents", "x.txt"], name="x.txt")
    assert bm.parse(b) == {"path": "/Users/anna/Documents/x.txt", "volume_path": "/",
                           "volume_name": "Macintosh HD", "created_ns": from_cocoa(700_000_000.0), "name": "x.txt"}


@pytest.mark.parametrize("blob,msg", [
    (b"book" + bytes(10), "not a bookmark"),
    (b"book" + struct.pack("<III", 99, 0, 48) + bytes(40), "bad bookmark header"),
    (b"book" + struct.pack("<III", 60, 0, 48) + bytes(32) + struct.pack("<I", 400) + bytes(8), "out of bounds"),
])
def test_bookmark_errors(blob, msg):
    with pytest.raises(bm.BookmarkError, match=msg):
        bm.parse(blob)


def test_nskeyed_decode_and_bounds():
    raw = archive({"a": [1, "x", None], "b": Obj("Thing", n=5, s="y")})
    assert decode(plistlib.loads(raw)) == {"a": [1, "x", None], "b": {"n": 5, "s": "y", "$class": "Thing"}}
    cyc = {"$top": {"root": plistlib.UID(1)}, "$objects": ["$null", [plistlib.UID(1)]]}
    with pytest.raises(ArchiveError, match="too large"):
        decode(cyc)
    with pytest.raises(ArchiveError, match="out of range"):
        decode({"$top": {"root": plistlib.UID(9)}, "$objects": ["$null"]})
    with pytest.raises(ListError):
        load(plistlib.dumps({"plain": 1}))


def test_btm_items_severity_and_flags():
    raw = btm_store(item("good", "/Applications/Good.app/Contents/MacOS/good", team="ABCDE12345"),
                    item("evil", "/Users/Shared/.x/evil"), item("off", "/tmp/off", disposition=0x2))
    arts, errors = run(scan_btm, {BTM: raw})
    by = {a.data["name"]: a for a in arts}
    assert {n: a.data["severity"] for n, a in by.items()} == {"good": "info", "evil": "high", "off": "medium"}
    assert by["evil"].attack == ("T1547.015",) and by["evil"].data["type"] == ["agent", "legacy"]
    assert by["evil"].data["disposition"] == ["enabled", "allowed"] and by["evil"].data["path"] == "/Users/Shared/.x/evil"
    assert by["good"].data["teamIdentifier"] == "ABCDE12345" and errors == []


def test_recent_items_order_and_unparseable():
    raw = archive({"items": [{"Name": "a.txt", "Bookmark": bookmark(["Users", "anna", "a.txt"])},
                             {"Name": "b.pdf", "Bookmark": bookmark(["Volumes", "USB", "b.pdf"], "/Volumes/USB", "USB")}]})
    arts, _ = run(scan_btm, {SFL: raw, BTM: b"bplist00garbage"})
    recent = [a for a in arts if a.kind == "recent_item"]
    assert [(a.data["order"], a.data["path"], a.data["display_name"]) for a in recent] == [
        (0, "/Users/anna/a.txt", "a.txt"), (1, "/Volumes/USB/b.pdf", "b.pdf")]
    assert recent[0].data["user"] == "anna" and recent[1].data["volume_name"] == "USB"
    assert [a.kind for a in arts if a.source_path == BTM] == ["list_unparseable"]


def test_system_install_history_loginwindow_alf():
    hist = plistlib.dumps([{"date": dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.UTC), "displayName": "Evil", "displayVersion": "1",
                            "processName": "installer", "packageIdentifiers": ["com.evil.pkg"]}], aware_datetime=True)
    files = {"/Library/Receipts/InstallHistory.plist": hist,
             "/Library/Preferences/com.apple.loginwindow.plist":
                 plistlib.dumps({"LoginHook": "/Users/Shared/hook.sh", "autoLoginUser": "anna"}),
             "/Library/Preferences/com.apple.alf.plist": plistlib.dumps({"globalstate": 0}),
             "/Users/anna/Library/Preferences/com.apple.loginwindow.plist": b"<plist>broken"}
    arts, _ = run(scan_system, files)
    kinds = {a.kind: a for a in arts}
    ev = kinds["install_event"]
    assert ev.timestamp_ns == 1767323045 * 10**9 and ev.data["packages"] == ["com.evil.pkg"]
    assert kinds["login_hook"].attack == ("T1037.002",) and kinds["login_hook"].data["severity"] == "high"
    assert kinds["loginwindow_settings"].data == {"severity": "medium", "autoLoginUser": "anna"}
    assert kinds["firewall_state"].data["state"] == "off" and "plist_unparseable" in kinds


def test_mutation_fuzz():
    rng = random.Random(3)
    bases = {BTM: btm_store(item("e", "/tmp/e")),
             SFL: archive({"items": [{"Bookmark": bookmark(["a", "b"])}]})}
    for _ in range(1500):
        for path, base in bases.items():
            data = bytearray(base)
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            run(scan_btm, {path: bytes(data)})
    blob = bookmark(["x", "y"])
    for _ in range(3000):
        data = bytearray(blob)
        data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            bm.parse(bytes(data))
        except bm.BookmarkError:
            pass
