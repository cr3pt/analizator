# FILE: tests/test_artifacts_trash_tm.py
import bz2
import plistlib
import struct
from datetime import UTC, datetime

from test_artifacts_dsstore import build, leaf

from analizator.artifacts.macos_timemachine import redact_url
from analizator.contracts.types import FileEntry
from analizator.plugins.standard.macos_dsstore import put_back
from analizator.plugins.standard.macos_system import scan_system
from analizator.plugins.standard.macos_trash import original_path, scan_trash, trash_owner
from analizator.plugins.standard.unix_auth import scan_authlog


def ustr_rec(name: str, code: bytes, value: str) -> bytes:
    raw, val = name.encode("utf-16-be"), value.encode("utf-16-be")
    return struct.pack(">I", len(name)) + raw + code + b"ustr" + struct.pack(">I", len(value)) + val


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]


TRASH_DS = build({1: leaf(
    ustr_rec("evil.dmg", b"ptbL", "Users/anna/Downloads/"), ustr_rec("evil.dmg", b"ptbN", "evil.dmg"),
    ustr_rec("gone 2.txt", b"ptbL", "Users/anna/Desktop/"), ustr_rec("gone 2.txt", b"ptbN", "gone.txt"),
    struct.pack(">I", 1) + "x".encode("utf-16-be") + b"Iloc" + b"long" + bytes(4),
)}, 1)


def test_put_back_and_helpers():
    assert put_back(TRASH_DS) == {"evil.dmg": ("Users/anna/Downloads/", "evil.dmg"),
                                  "gone 2.txt": ("Users/anna/Desktop/", "gone.txt")}
    assert original_path("Users/anna/Desktop/", "a") == "/Users/anna/Desktop/a"
    assert original_path(None, None) is None and original_path("", "a") == "/a"
    assert trash_owner("/Users/anna/.Trash") == ("anna", None)
    assert trash_owner("/.Trashes/501") == (None, 501)
    assert trash_owner("/private/var/root/.Trash") == ("root", 0)
    assert trash_owner("/Users/anna/.Trash/sub") is None and trash_owner("/Users/.Trash") is None


def test_scan_trash_items_put_back_and_deleted():
    files = {"/Users/anna/.Trash/.DS_Store": TRASH_DS, "/Users/anna/.Trash/evil.dmg": b"x" * 10,
             "/Users/anna/.Trash/evil.dmg/inner": b"", "/.Trashes/501/note.txt": b"n",
             "/.Trashes/501/.DS_Store": b"garbage", "/Users/anna/Documents/a.txt": b""}
    entries = [FileEntry(p, i, "file", len(d), True, 1, None, 7 * 10**18, None) for i, (p, d) in
               enumerate(files.items())]
    entries.append(FileEntry("/Users/anna/.Trash/wiped.zip", 99, "file", 5, False))
    errors: list[str] = []
    arts = list(scan_trash(FakeFs(files), entries, errors))
    by = {a.source_path: a for a in arts}
    assert set(by) == {"/.Trashes/501/note.txt", "/Users/anna/.Trash/evil.dmg", "/Users/anna/.Trash/gone 2.txt",
                       "/Users/anna/.Trash/wiped.zip"}
    ev = by["/Users/anna/.Trash/evil.dmg"]
    assert ev.data["original_path"] == "/Users/anna/Downloads/evil.dmg" and ev.data["present"]
    assert ev.timestamp_ns == 7 * 10**18 and ev.data["user"] == "anna" and ev.data["size"] == 10
    gone = by["/Users/anna/.Trash/gone 2.txt"]
    assert not gone.data["present"] and gone.data["original_path"] == "/Users/anna/Desktop/gone.txt"
    assert by["/Users/anna/.Trash/wiped.zip"].data["allocated"] is False
    assert by["/.Trashes/501/note.txt"].data["uid"] == 501 and len(errors) == 1


def dt(*a):
    return datetime(*a, tzinfo=UTC)


def test_time_machine_plist():
    pl = {"AutoBackup": True, "SkipPaths": ["~/Downloads", 5], "ExcludeByPath": ["/Users/anna/VMs"],
          "LastConfigurationTraceDate": dt(2024, 1, 1),
          "Destinations": [{"DestinationID": "D1", "LastKnownVolumeName": "Backup",
                            "NetworkURL": "smb://anna:s3cret@nas.local/tm",
                            "SnapshotDates": [dt(2024, 3, 2), dt(2024, 3, 1), "bad"], "BytesUsed": 10},
                           "junk"]}
    path = "/Library/Preferences/com.apple.TimeMachine.plist"
    data = plistlib.dumps(pl)
    arts = list(scan_system(FakeFs({path: data}), [FileEntry(path, 1, "file", len(data), True, 5)]))
    kinds = [a.kind for a in arts]
    assert kinds == ["timemachine_settings", "timemachine_destination", "timemachine_backup", "timemachine_backup"]
    s, d = arts[0].data, arts[1].data
    assert s["auto_backup"] is True and s["skip_paths"] == ["~/Downloads"] and s["exclude_by_path"] == ["/Users/anna/VMs"]
    assert d["network_url"] == "smb://anna:***@nas.local/tm" and "s3cret" not in repr(arts)
    assert d["backups"] == 2 and arts[1].timestamp_ns == int(dt(2024, 3, 2).timestamp()) * 10**9
    assert arts[2].timestamp_ns < arts[3].timestamp_ns


def test_redact_url():
    assert redact_url("afp://nas/tm") == "afp://nas/tm" and redact_url(None) is None
    assert redact_url("smb://u:p@h:445/x") == "smb://u:***@h:445/x"


def test_macos_system_log_sudo_bz2():
    line = (b"Mar  3 10:00:00 MacBook sudo[321]:     anna : TTY=ttys000 ; PWD=/Users/anna ; USER=root ; "
            b"COMMAND=/usr/bin/csrutil disable\n")
    files = {"/private/var/log/system.log.0.bz2": bz2.compress(line), "/private/var/log/system.log": line,
             "/private/var/log/system.log.1.bz2": b"not bzip2"}
    mtime = int(dt(2018, 4, 1).timestamp()) * 10**9
    entries = [FileEntry(p, i, "file", len(d), True, mtime) for i, (p, d) in enumerate(files.items())]
    errors: list[str] = []
    arts = list(scan_authlog(FakeFs(files), entries, errors))
    assert [a.module for a in arts] == ["macos.auth", "macos.auth"] and len(errors) == 1
    assert arts[0].data["command"] == "/usr/bin/csrutil disable" and arts[0].data["user"] == "anna"
