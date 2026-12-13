"""T-011v: validation of the pytsk3 adapter against REAL images (run: pytest -m integration -v).

Needs pytsk3 plus e2fsprogs (mke2fs, debugfs). Tests skip when a prerequisite is missing, so
the default suite stays green everywhere. Images are built from synthetic files; no evidence.
"""
import gzip
import hashlib
import importlib.util
import json
import os
import plistlib
import shutil
import sqlite3
import struct
import subprocess

import pytest

pytestmark = pytest.mark.integration

M_SEC = 1_700_000_000
BIG = bytes(range(256)) * 800
FILES = {
    "hello.txt": b"hello world\n",
    "docs/big.bin": BIG,
    "docs/zolw-\u017c\u00f3\u0142w.txt": b"unicode name",
    "docs/deleted.txt": b"bye",
}
_DIRS = ("/opt/homebrew/opt/e2fsprogs/sbin", "/usr/local/opt/e2fsprogs/sbin", "/usr/sbin", "/sbin")


def _tool(name):
    return shutil.which(name) or next(
        (os.path.join(d, name) for d in _DIRS if os.access(os.path.join(d, name), os.X_OK)), None)


needs_tsk = pytest.mark.skipif(importlib.util.find_spec("pytsk3") is None, reason="pytsk3 not installed")
needs_e2fs = pytest.mark.skipif(not (_tool("mke2fs") and _tool("debugfs")), reason="e2fsprogs not found")


def _debugfs(img, cmd, write=False):
    args = [_tool("debugfs")] + (["-w"] if write else []) + ["-R", cmd, img]
    return subprocess.run(args, capture_output=True, text=True, check=True).stdout


@pytest.fixture(scope="module")
def ext4_image(tmp_path_factory):
    if not (_tool("mke2fs") and _tool("debugfs")):
        pytest.skip("e2fsprogs not found")
    root = tmp_path_factory.mktemp("ext4")
    src = root / "src"
    for rel, data in FILES.items():
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        os.utime(p, ns=(M_SEC * 10**9, M_SEC * 10**9))
    os.symlink("hello.txt", src / "link")
    img = str(root / "ext4.img")
    subprocess.run([_tool("mke2fs"), "-q", "-t", "ext4", "-I", "256", "-F", "-d", str(src), img, "8M"],
                   check=True, capture_output=True)
    _debugfs(img, "rm /docs/deleted.txt", write=True)
    return img


@pytest.fixture(scope="module")
def disk_image(ext4_image, tmp_path_factory):
    """MBR disk with the ext4 image as partition 1 at 1 MiB (exercises partition offsets)."""
    data = open(ext4_image, "rb").read()
    mbr = bytearray(512)
    mbr[446 + 4] = 0x83
    struct.pack_into("<II", mbr, 446 + 8, 2048, len(data) // 512)
    mbr[510:512] = b"\x55\xaa"
    path = str(tmp_path_factory.mktemp("disk") / "disk.img")
    with open(path, "wb") as fh:
        fh.write(mbr + bytes(2048 * 512 - 512) + data)
    return path


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def open_fs(img, offset=0):
    from analizator.contracts.types import Partition
    from analizator.fs import TskVolume
    from analizator.imageio import RawImage

    raw = RawImage(img)
    size = raw.info().size - offset
    return raw, TskVolume(raw, Partition(1, offset, size, "test", "")).open_filesystem()


@needs_e2fs
def test_fixture_ground_truth_via_debugfs(ext4_image):
    assert f"Size: {len(BIG)}" in _debugfs(ext4_image, "stat /docs/big.bin")
    assert "Tue Nov 14 22:13:20 2023" in _debugfs(ext4_image, "stat /hello.txt")
    assert "deleted.txt" in _debugfs(ext4_image, "ls -d /docs")
    assert _debugfs(ext4_image, "ls /docs").count("deleted.txt") == 0


@needs_tsk
@needs_e2fs
def test_walk_matches_ground_truth(ext4_image):
    raw, fs = open_fs(ext4_image)
    try:
        entries = {e.path: e for e in fs.walk()}
        assert fs.fs_type.startswith("ext"), fs.fs_type
        for p in ("/hello.txt", "/docs", "/docs/big.bin", "/link", "/docs/zolw-\u017c\u00f3\u0142w.txt"):
            assert p in entries, sorted(entries)
        assert entries["/docs"].kind == "dir" and entries["/link"].kind == "symlink"
        assert entries["/hello.txt"].size == 12 and entries["/docs/big.bin"].size == len(BIG)
        assert not fs.errors
    finally:
        raw.close()


@needs_tsk
@needs_e2fs
def test_timestamps(ext4_image):
    raw, fs = open_fs(ext4_image)
    try:
        e = {x.path: x for x in fs.walk()}["/hello.txt"]
        assert e.mtime_ns // 10**9 == M_SEC and e.atime_ns // 10**9 == M_SEC
        assert e.btime_ns is not None and e.ctime_ns is not None
    finally:
        raw.close()


@needs_tsk
@needs_e2fs
def test_read_and_stat(ext4_image):
    raw, fs = open_fs(ext4_image)
    try:
        assert fs.read("/hello.txt", 0, 100) == FILES["hello.txt"]
        assert fs.read("/docs/big.bin", 70_000, 5000) == BIG[70_000:75_000]
        assert fs.read("/docs/big.bin", len(BIG) - 10, 100) == BIG[-10:]
        assert fs.read("/docs/big.bin", len(BIG) + 5, 10) == b""
        assert fs.stat("/docs/big.bin").size == len(BIG)
        with pytest.raises(FileNotFoundError):
            fs.stat("/nope")
        assert isinstance(fs.xattrs("/hello.txt"), dict)
    finally:
        raw.close()


@needs_tsk
@needs_e2fs
def test_deleted_entry_is_reported_unallocated(ext4_image):
    raw, fs = open_fs(ext4_image)
    try:
        entries = {e.path: e for e in fs.walk()}
        assert "/docs/deleted.txt" in entries
        assert entries["/docs/deleted.txt"].allocated is False
    finally:
        raw.close()


@needs_tsk
@needs_e2fs
def test_partition_offset_and_image_unmodified(disk_image):
    from analizator.imageio import RawImage
    from analizator.partitions import scan

    before = sha(disk_image)
    with RawImage(disk_image) as raw:
        part = scan(raw).partitions[0]
    assert part.offset == 2048 * 512
    raw, fs = open_fs(disk_image, part.offset)
    try:
        assert fs.read("/docs/big.bin", 0, len(BIG)) == BIG
        list(fs.walk())
    finally:
        raw.close()
    assert sha(disk_image) == before


@needs_tsk
@needs_e2fs
def test_cli_end_to_end_with_real_pytsk3(disk_image, tmp_path, capsys):
    from analizator.cli import main

    assert main(["ls", disk_image, "--partition", "1", "-r", "--json"]) == 0
    listed = {json.loads(x)["path"] for x in capsys.readouterr().out.splitlines()}
    assert {"/hello.txt", "/docs/big.bin", "/docs/deleted.txt"} <= listed
    case = str(tmp_path / "case.noindex")
    assert main(["hash", disk_image, "--case", case]) == 0
    assert main(["scan", disk_image, "--partition", "1", "--case", case]) == 0
    capsys.readouterr()
    assert main(["timeline", disk_image, "--partition", "1", "--case", case]) == 0
    out = capsys.readouterr().out
    assert ",fs,macb,/docs/big.bin," in out and out.startswith("timestamp,macb")
    assert main(["audit-verify", os.path.join(case, "audit.jsonl")]) == 0


@needs_tsk
@needs_e2fs
def test_scan_with_hash_list_runs_parsers_in_worker(disk_image, tmp_path, capsys):
    from analizator import commands_fs
    from analizator.casedb import CaseDB
    from analizator.cli import main
    from analizator.detect.hashlist import HashDB

    assert commands_fs.USE_WORKER is True
    hdb = str(tmp_path / "h.db")
    db = HashDB(hdb)
    db.import_lines("ioc", "bad", [hashlib.sha256(BIG).hexdigest() + " big"])
    db.close()
    case = str(tmp_path / "c.noindex")
    before = sha(disk_image)
    assert main(["scan", disk_image, "--partition", "1", "--case", case, "--hashdb", hdb, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["fs_type"] == "ext4" and out["artifacts"].get("hashes") == 1
    rows = CaseDB(os.path.join(case, "case.db")).artifacts("ioc_hash_match")
    assert [r["source_path"] for r in rows] == ["/docs/big.bin"]
    events = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))]
    start = next(e for e in events if e["action"] == "scan_start")
    assert start["details"]["parser_process"] == "worker" and start["details"]["sandbox"]
    assert sha(disk_image) == before


@needs_tsk
def test_worker_reports_unreadable_filesystem(tmp_path):
    from analizator.contracts.types import Partition
    from analizator.fsbackend import EvidenceError, WorkerFs
    from analizator.imageio import RawImage

    img = tmp_path / "zeros.dd"
    img.write_bytes(bytes(1 << 20))
    with RawImage(str(img)) as raw:
        fs = WorkerFs(raw, Partition(0, 0, 1 << 20, "none", ""))
        with pytest.raises(EvidenceError, match="^cannot open filesystem: offset 0") as exc:
            fs.walk("/", True, lambda e: None)
        assert "crashed" not in str(exc.value)


@needs_tsk
@needs_e2fs
def test_macos_databases_parsed_in_sandboxed_worker(tmp_path_factory, capsys):
    """QuarantineEventsV2 and TCC.db on a real ext4 image, parsed by sqlite3 inside the worker."""
    import sqlite3

    from analizator.casedb import CaseDB
    from analizator.cli import main

    root = tmp_path_factory.mktemp("macdbs")
    src = root / "src"
    qdb = src / "Users/anna/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
    tdb = src / "Library/Application Support/com.apple.TCC/TCC.db"
    for p, sql in (
        (qdb, "CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT, "
              "LSQuarantineTimeStamp REAL, LSQuarantineAgentName TEXT, LSQuarantineDataURLString TEXT);"
              "INSERT INTO LSQuarantineEvent VALUES ('E1', 700000000, 'Safari', 'https://x.example/a.dmg');"),
        (tdb, "CREATE TABLE access (service TEXT, client TEXT, auth_value INT, last_modified INT);"
              "INSERT INTO access VALUES ('kTCCServiceAccessibility', 'com.evil.agent', 2, 1700000000);"),
    ):
        p.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(p)
        con.executescript(sql)
        con.commit()
        con.close()
    img = str(root / "mac.img")
    subprocess.run([_tool("mke2fs"), "-q", "-t", "ext4", "-F", "-d", str(src), img, "8M"],
                   check=True, capture_output=True)
    case = str(root / "case.noindex")
    assert main(["scan", img, "--case", case, "--no-signatures", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["artifacts"] == {"quarantine": 1, "tcc": 1} and out["by_severity"] == {"info": 1, "medium": 1}
    db = CaseDB(os.path.join(case, "case.db"))
    (ev,) = db.artifacts("quarantine_event")
    (perm,) = db.artifacts("tcc_permission")
    assert ev["data"]["data_url"] == "https://x.example/a.dmg"
    assert perm["data"]["client"] == "com.evil.agent" and perm["data"]["severity"] == "medium"


@needs_tsk
@needs_e2fs
def test_gui_session_reads_through_worker(disk_image):
    from analizator.gui.model import Session

    s = Session(disk_image)
    try:
        assert s.open_partition(1) == "ext4"
        names = [r.name for r in s.children("/")]
        assert "docs" in names and "hello.txt" in names
        assert {r.name for r in s.children("/docs")} >= {"big.bin", "zolw-żółw.txt"}
        assert s.preview("/docs/big.bin", 256, 16) == BIG[256:272]
        assert s.preview("/docs/big.bin", 0, 10 << 20) == BIG  # capped at 1 MiB, file is smaller
        meta = s.metadata("/hello.txt")
        assert meta["size"] == "12" and meta["kind"] == "file"
    finally:
        s.close()


@needs_tsk
@needs_e2fs
@pytest.mark.skipif(importlib.util.find_spec("yara_x") is None, reason="yara-x not installed")
def test_yara_scan_in_sandboxed_worker(disk_image, tmp_path, capsys):
    from analizator.casedb import CaseDB
    from analizator.cli import main

    rules = tmp_path / "r.yar"
    rules.write_text('rule hello_rule { strings: $h = "hello world" condition: $h }')
    case = str(tmp_path / "y.noindex")
    assert main(["scan", disk_image, "--partition", "1", "--case", case, "--no-signatures",
                 "--no-launchd", "--no-quarantine", "--no-tcc", "--no-dsstore", "--no-macho",
                 "--yara", str(rules), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["artifacts"] == {"yara": 1}
    (hit,) = CaseDB(os.path.join(case, "case.db")).artifacts("yara_match")
    assert hit["source_path"] == "/hello.txt" and hit["data"]["rule"] == "hello_rule"
    events = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert events[0]["details"]["yara"]["files"] == 1


@needs_tsk
@needs_e2fs
def test_macos_persistence_artifacts_in_sandboxed_worker(tmp_path_factory, capsys):
    """Mach-O headers and signatures parsed inside the worker from a real ext4 image."""
    from keyed_build import Obj, archive, bookmark
    from macho_build import X86_64, fat, signature, thin
    from test_artifacts_biome import payload, v2
    from test_artifacts_unifiedlog_scan import MAIN, _tracev3
    from tracev3_build import uuidtext

    from analizator.artifacts.macos_logresolve import uuidtext_path
    from analizator.casedb import CaseDB
    from analizator.cli import main

    root = tmp_path_factory.mktemp("macho")
    src = root / "src"
    files = {"Users/Shared/.hidden/agent": thin(None),
             "Users/anna/Downloads/corp.mobileconfig": plistlib.dumps(
                 {"PayloadType": "Configuration", "PayloadContent": [
                     {"PayloadType": "com.apple.security.root", "PayloadIdentifier": "x.ca"}]}),
             "private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v8.btm": archive(
                 Obj("Item", name="evil", identifier="16.evil", executablePath="/Users/Shared/.hidden/agent",
                     type=0x8, disposition=0x3, bookmark=bookmark(["Users", "Shared", ".hidden", "agent"]))),
             "Library/Preferences/com.apple.loginwindow.plist": plistlib.dumps({"LoginHook": "/tmp/h.sh"}),
             "Users/anna/Library/Biome/streams/restricted/App.InFocus/local/1": v2([(1, 7e8, payload("com.evil"))]),
             ".fseventsd/0000000000000001": gzip.compress(
                 b"2SLD" + bytes(4) + struct.pack("<I", 12 + 26) + b"tmp/x\x00" + struct.pack("<QIQ", 5, 0x800002, 9)),
             "Applications/A.app/Contents/MacOS/A": fat(thin(signature()), thin(signature(), cputype=X86_64)),
             "private/var/db/diagnostics/Persist/0000000000000001.tracev3": _tracev3(),
             "var/log/auth.log": b"Jan  2 08:00:01 web sshd[9]: Accepted password for root from 192.0.2.7 port 22 ssh2\n",
             "Users/anna/.zsh_history": b": 1700000000:0;ls\n",
             "private/var/db/uuidtext/" + uuidtext_path(MAIN): uuidtext([(0x10, b"login by %s %P\x00")], "/usr/sbin/sshd")}
    for rel, data in files.items():
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_bytes(data)
    hdb = src / "Users/anna/Library/Application Support/Google/Chrome/Default/History"
    hdb.parent.mkdir(parents=True)
    con = sqlite3.connect(hdb)
    con.executescript("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER);"
                      "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INT);"
                      "INSERT INTO urls VALUES (1, 'https://evil.test/', 'e', 1);"
                      "INSERT INTO visits VALUES (1, 1, 13340000000000000, 1);")
    con.commit()
    con.close()
    kdb = src / "private/var/db/CoreDuet/Knowledge/knowledgeC.db"
    kdb.parent.mkdir(parents=True)
    con = sqlite3.connect(kdb)
    con.executescript("CREATE TABLE ZOBJECT (ZSTREAMNAME TEXT, ZVALUESTRING TEXT, ZSTARTDATE REAL, ZENDDATE REAL);"
                      "INSERT INTO ZOBJECT VALUES ('/app/inFocus', 'com.evil', 700000000, 700000060);")
    con.commit()
    con.close()
    from journal_build import build as build_journal
    from test_artifacts_journal import ENTRIES

    (src / "var/log/journal/0123abcd").mkdir(parents=True)
    (src / "var/log/journal/0123abcd/system.journal").write_bytes(build_journal(ENTRIES, True, "zstd"))
    (src / "Users/anna/.Trash").mkdir(parents=True)
    (src / "Users/anna/.Trash/evil.dmg").write_bytes(b"koly")
    img = str(root / "macho.img")
    subprocess.run([_tool("mke2fs"), "-q", "-t", "ext4", "-F", "-d", str(src), img, "8M"],
                   check=True, capture_output=True)
    case = str(root / "case.noindex")
    assert main(["scan", img, "--case", case, "--no-signatures", "--no-launchd", "--no-quarantine",
                 "--no-tcc", "--no-dsstore", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["artifacts"] == {"macho": 2, "profiles": 1, "btm": 1, "system": 1, "fsevents": 1,
                                "knowledgec": 1, "biome": 1, "unifiedlog": 1,
                                "browsers": 1, "authlog": 1, "journal": 3, "shellhistory": 1, "trash": 1}
    assert out["by_severity"] == {"high": 3, "info": 10, "medium": 3}
    arts = {a["source_path"]: a for a in CaseDB(os.path.join(case, "case.db")).artifacts("macho_binary")}
    assert arts["/Users/Shared/.hidden/agent"]["data"]["reasons"] == ["unsigned"]
    app = arts["/Applications/A.app/Contents/MacOS/A"]["data"]
    assert [s["arch"] for s in app["slices"]] == ["arm64", "x86_64"] and app["slices"][0]["team_id"] == "ABCDE12345"
    assert app["bundle_ticket"] is False
    (prof,) = CaseDB(os.path.join(case, "case.db")).artifacts("config_profile")
    assert prof["attack"] == ["T1553.004"] and prof["data"]["payloads"][1]["identifier"] == "x.ca"
    (log,) = CaseDB(os.path.join(case, "case.db")).artifacts("log_event")
    assert log["data"]["message"] == "login by sshd cafe" and log["data"]["process"] == "/usr/sbin/sshd"
    (btm,) = CaseDB(os.path.join(case, "case.db")).artifacts("background_item")
    assert btm["data"]["path"] == "/Users/Shared/.hidden/agent" and btm["attack"] == ["T1547.015"]
    (fse,) = CaseDB(os.path.join(case, "case.db")).artifacts("fsevent")
    assert fse["data"]["path"] == "/tmp/x" and fse["data"]["flag_names"] == ["Removed", "IsFile"]


@needs_tsk
@needs_e2fs
def test_unsafe_no_sandbox_is_recorded_in_audit(disk_image, tmp_path, capsys):
    from analizator.cli import main

    case = str(tmp_path / "u.noindex")
    assert main(["scan", disk_image, "--partition", "1", "--case", case, "--unsafe-no-sandbox"]) == 0
    assert "WITHOUT OS isolation" in capsys.readouterr().err
    events = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert events[0]["details"]["sandbox"] == "DISABLED (--unsafe-no-sandbox)"


@needs_tsk
@needs_e2fs
@pytest.mark.skipif(importlib.util.find_spec("yara_x") is None, reason="yara-x not installed")
def test_scan_with_installed_yara(disk_image, tmp_path, monkeypatch, capsys):
    """T-042: `--yara installed` uses the rules compiled by `rules update` (in the worker)."""
    from test_rules import install_yara

    from analizator.cli import main

    install_yara(monkeypatch, tmp_path)
    case = str(tmp_path / "i.noindex")
    assert main(["scan", disk_image, "--partition", "1", "--case", case, "--no-signatures",
                 "--no-launchd", "--no-quarantine", "--no-tcc", "--no-dsstore", "--no-macho",
                 "--yara", "installed", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["artifacts"] == {"yara": 1}
    events = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert events[0]["details"]["yara"]["path"] == "installed:yara-forge-core"
