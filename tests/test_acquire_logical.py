# FILE: tests/test_acquire_logical.py
import hashlib
import json
import os
import sys
import tarfile

import pytest

from analizator.acquire_logical import collect
from analizator.cli import main
from analizator.host_xattr import set_xattr

# macOS has no user. namespace (and was not collected at all before host_xattr).
QNAME = "com.apple.quarantine" if sys.platform == "darwin" else "user.com.apple.quarantine"


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "vol"
    (root / "Users/anna/Documents").mkdir(parents=True)
    (root / "Users/anna/Documents/a.txt").write_bytes(b"alpha")
    (root / "big.bin").write_bytes(os.urandom(3 << 20))
    (root / "link").symlink_to("/etc/passwd")
    os.mkfifo(root / "pipe")
    os.utime(root / "Users/anna/Documents/a.txt", ns=(1_600_000_000 * 10**9, 1_700_000_000 * 10**9))
    try:
        set_xattr(str(root / "Users/anna/Documents/a.txt"), QNAME, b"0083;5f;Safari;")
        xattr = True
    except OSError:
        xattr = False
    return root, xattr


def test_collect_tar_manifest_and_read_only(tree, tmp_path):
    root, xattr = tree
    out = str(tmp_path / "out" / "ev.tar")
    os.mkdir(tmp_path / "out")
    before = os.stat(root / "big.bin")
    res = collect(str(root), out)
    assert res.files == 2 and res.bytes == 5 + (3 << 20) and res.skipped == ["pipe"] and res.errors == []
    man = {r["path"]: r for r in map(json.loads, open(res.manifest))}
    assert man["big.bin"]["atime_ns"] == before.st_atime_ns  # taken before reading
    if hasattr(os, "O_NOATIME"):  # Linux, owner/root
        assert res.atime_unprotected == 0 and os.stat(root / "big.bin").st_atime_ns == before.st_atime_ns
    else:  # macOS: no O_NOATIME, so a writable source is reported instead of silently touched
        assert res.atime_unprotected == 2
    a = man["Users/anna/Documents/a.txt"]
    assert a["sha256"] == hashlib.sha256(b"alpha").hexdigest() and a["mtime_ns"] == 1_700_000_000 * 10**9
    assert man["link"]["link_target"] == "/etc/passwd" and "sha256" not in man["link"]
    assert man["pipe"]["skipped"].startswith("special file")
    with tarfile.open(out) as tar:
        assert tar.extractfile("Users/anna/Documents/a.txt").read() == b"alpha"
        assert tar.extractfile("big.bin").read() == (root / "big.bin").read_bytes()
        assert tar.getmember("link").issym() and "pipe" not in tar.getnames()
        if xattr:
            m = tar.getmember("Users/anna/Documents/a.txt")
            assert m.pax_headers[f"SCHILY.xattr.{QNAME}"] == "0083;5f;Safari;"
            assert a["xattrs"][QNAME] == 15
            assert set(a["xattrs"]) - {QNAME} <= {"com.apple.provenance"}  # added by macOS itself
    assert oct(os.stat(out).st_mode)[-3:] == ("444" if os.name == "nt" else "400")
    assert res.tar_sha256 == hashlib.sha256(open(out, "rb").read()).hexdigest()


def test_collect_refuses_output_inside_source_and_existing(tree, tmp_path):
    root, _ = tree
    with pytest.raises(ValueError, match="inside the source"):
        collect(str(root), str(root / "x.tar"))
    out = tmp_path / "e.tar"
    out.write_bytes(b"")
    with pytest.raises(FileExistsError):
        collect(str(root), str(out))
    with pytest.raises(ValueError, match="must be a directory"):
        collect(str(root / "big.bin"), str(tmp_path / "f.tar"))


def test_collect_aborts_cleanly_on_fatal_error(tree, tmp_path):
    root, _ = tree

    def boom(rel):
        if rel == "big.bin":
            raise KeyboardInterrupt

    out = str(tmp_path / "i.tar")
    with pytest.raises(KeyboardInterrupt):
        collect(str(root), out, boom)
    assert os.path.exists(out + ".incomplete") and os.path.exists(out + ".manifest.jsonl.incomplete")
    assert not os.path.exists(out)


def test_cli_collect_with_case(tree, noindex_dir, capsys):
    root, _ = tree
    out, case = str(noindex_dir / "c.tar"), str(noindex_dir / "case.noindex")
    assert main(["collect", str(root), "--out", out, "--case", case, "--json"]) == 0
    info = json.loads(capsys.readouterr().out)
    events = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert [e["action"] for e in events] == ["collect_start", "collect_done"]
    assert events[1]["sha256"] == info["tar_sha256"] and events[1]["details"]["files"] == 2


def test_darwin_xattr_path_uses_libc_without_following_links(monkeypatch):
    """os.listxattr is Linux-only: on macOS the libc calls run with XATTR_NOFOLLOW (stubbed here)."""
    import analizator.host_xattr as hx

    calls = []
    data = {b"com.apple.quarantine": b"0083;5f;Safari;", b"com.apple.ResourceFork": b"x" * 100}

    class Lib:
        def listxattr(self, path, buf, size, opts):
            calls.append(("list", opts))
            names = b"\0".join(data) + b"\0"
            if buf is None:
                return len(names)
            buf.raw = names.ljust(size, b"\0")[:size]
            return len(names)

        def getxattr(self, path, name, buf, size, pos, opts):
            calls.append(("get", opts))
            if buf is None:
                return len(data[name])
            ctypes.memmove(buf, data[name], len(data[name]))
            return len(data[name])

    import ctypes

    monkeypatch.delattr(hx.os, "listxattr", raising=False)
    monkeypatch.setattr(hx, "_libc", Lib)
    assert hx.read_xattrs("/x", 50, platform="darwin") == {"com.apple.quarantine": b"0083;5f;Safari;"}
    assert calls and all(opts == hx.XATTR_NOFOLLOW for _, opts in calls)
    assert hx.read_xattrs("/x", 50, platform="win32") == {}


def test_collect_reports_unprotected_atime(tree, tmp_path, monkeypatch):
    import analizator.acquire_logical as al

    root, _ = tree
    monkeypatch.setattr(al, "_NOATIME", 0)  # as on macOS
    res = collect(str(root), str(tmp_path / "ev.tar"))
    assert res.atime_unprotected == 2
    monkeypatch.setattr(al, "_read_only_mount", lambda fd: True)
    assert collect(str(root), str(tmp_path / "ev2.tar")).atime_unprotected == 0


def test_cli_collect_warns_about_unprotected_atime(tree, noindex_dir, monkeypatch, capsys):
    import analizator.acquire_logical as al

    root, _ = tree
    monkeypatch.setattr(al, "_NOATIME", 0)
    monkeypatch.setattr(al, "_read_only_mount", lambda fd: False)
    case = str(noindex_dir / "case.noindex")
    assert main(["collect", str(root), "--out", str(noindex_dir / "w.tar"), "--case", case]) == 0
    assert "2 files read on a writable mount without O_NOATIME" in capsys.readouterr().err
    done = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))][-1]
    assert done["details"]["atime_unprotected"] == 2
