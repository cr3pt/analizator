# FILE: tests/test_rules_resume.py
"""`rules update` downloads survive broken/stalled connections: retry (mirrors in turn) and resume
from the .part file with Range + If-Range, also in a later run; a changed remote file restarts."""
import hashlib
import io
import json
import urllib.error

import pytest

from analizator.rules import fetch as fetch_mod
from analizator.rules import update as upd
from analizator.rules.catalog import BY_NAME
from analizator.rules.store import Store

DATA = bytes(range(256)) * 40  # 10240 bytes
TAG = '"v1"'


class Body(io.BytesIO):
    """Response body that breaks (connection reset) after `cut` bytes."""

    def __init__(self, data: bytes, status: int, headers: dict[str, str], cut: int | None) -> None:
        super().__init__(data)
        self.status, self.headers, self.cut, self.sent = status, headers, cut, 0

    def read(self, n=-1):
        if self.cut is not None and self.sent >= self.cut:
            raise ConnectionResetError("reset by peer")
        chunk = super().read(min(n, 1000) if n and n > 0 else 1000)
        self.sent += len(chunk)
        return chunk

    def geturl(self):
        return "https://e.org/f.zip"


class Server:
    def __init__(self, monkeypatch, data=DATA, tag=TAG, cuts=(), fail_hosts=()):
        self.data, self.tag, self.cuts, self.fail_hosts, self.log = data, tag, list(cuts), fail_hosts, []
        monkeypatch.setattr(fetch_mod, "_opener", lambda hops=None: self)
        monkeypatch.setattr(fetch_mod.time, "sleep", lambda s: None)

    def open(self, req, timeout):
        h = {k.lower(): v for k, v in req.header_items()}
        self.log.append((req.full_url, h.get("range"), h.get("if-range")))
        if any(f in req.full_url for f in self.fail_hosts):
            raise TimeoutError("timed out")
        cut = self.cuts.pop(0) if self.cuts else None
        rng = h.get("range")
        if rng and h.get("if-range") == self.tag:
            start = int(rng.split("=")[1].rstrip("-"))
            return Body(self.data[start:], 206, {"Content-Range": f"bytes {start}-{len(self.data) - 1}/{len(self.data)}",
                                                 "Content-Length": str(len(self.data) - start), "ETag": self.tag}, cut)
        return Body(self.data, 200, {"Content-Length": str(len(self.data)), "ETag": self.tag}, cut)


def _ok(d, dest):
    assert dest.read_bytes() == DATA and d.size == len(DATA)
    assert d.sha256 == hashlib.sha256(DATA).hexdigest() and d.sha1 == hashlib.sha1(DATA).hexdigest()
    assert not dest.with_name(dest.name + ".part").exists()


def test_broken_transfer_resumes_via_mirror(tmp_path, monkeypatch):
    srv = Server(monkeypatch, cuts=[3000, 2000])
    msgs = []
    d = fetch_mod.fetch("https://a.org/f.zip", tmp_path / "f.zip", 1 << 20, mirrors=["https://b.org/f.zip"],
                        say=msgs.append)
    _ok(d, tmp_path / "f.zip")
    assert [x[0] for x in srv.log] == ["https://a.org/f.zip", "https://b.org/f.zip", "https://b.org/f.zip"]
    assert srv.log[1][1:] == ("bytes=3000-", TAG) and srv.log[2][1] == "bytes=5000-"
    assert "retry" in msgs[0] and "kept" in msgs[0]


def test_partial_from_previous_run_and_changed_file(tmp_path, monkeypatch):
    dest = tmp_path / "f.zip"
    part = tmp_path / "f.zip.part"
    part.write_bytes(DATA[:4000])
    (tmp_path / "f.zip.part.json").write_text(json.dumps({"validator": TAG}))
    srv = Server(monkeypatch)
    _ok(fetch_mod.fetch("https://a.org/f.zip", dest, 1 << 20), dest)
    assert srv.log == [("https://a.org/f.zip", "bytes=4000-", TAG)]
    dest.unlink()
    part.write_bytes(b"x" * 4000)  # bytes of an older version of the file
    (tmp_path / "f.zip.part.json").write_text(json.dumps({"validator": '"v0"'}))
    _ok(fetch_mod.fetch("https://a.org/f.zip", dest, 1 << 20), dest)  # If-Range mismatch -> 200, from zero


def test_finished_download_reused_after_killed_build(tmp_path, monkeypatch):
    srv = Server(monkeypatch)
    dest = tmp_path / "f.zip"
    fetch_mod.fetch("https://a.org/f.zip", dest, 1 << 20)  # the build after it was killed: dest stays
    fetch_mod.keep_finished(dest)
    _ok(fetch_mod.fetch("https://a.org/f.zip", dest, 1 << 20), dest)
    assert len(srv.log) == 1  # no second request


def test_killed_run_leftovers_cleaned(tmp_path, monkeypatch):
    store = Store()
    store.ensure()
    (store.root / ".staging-sigma-core-99999").mkdir()
    with store.staging("sigma-core") as d:
        assert d.is_dir() and not (store.root / ".staging-sigma-core-99999").exists()


def test_gives_up_without_progress_keeps_part(tmp_path, monkeypatch):
    srv = Server(monkeypatch, cuts=[3000, 0, 0, 0, 0])
    with pytest.raises(ConnectionResetError):
        fetch_mod.fetch("https://a.org/f.zip", tmp_path / "f.zip", 1 << 20, retries=3)
    assert (tmp_path / "f.zip.part").stat().st_size == 3000 and len(srv.log) == 4
    with pytest.raises(urllib.error.HTTPError):  # 404 is not retried
        class Gone(Server):
            def open(self, req, timeout):
                raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, io.BytesIO())
        Gone(monkeypatch)
        fetch_mod.fetch("https://a.org/g.zip", tmp_path / "g.zip", 1 << 20)


def test_update_keeps_part_for_next_run(tmp_path, monkeypatch):
    src = BY_NAME["sigma-core"]
    store = Store()
    old = store.root / f".download-{src.name}"
    old.mkdir(parents=True)
    (old / "stale-release.zip.part").write_bytes(b"old")
    calls = []

    def fake(url, dest, *a, **kw):
        calls.append(dest)
        dest.with_name(dest.name + ".part").write_bytes(b"12345")
        raise ConnectionResetError("gone")
    monkeypatch.setattr(upd, "fetch", fake)
    assert upd.update([src], store, say=lambda m: None) == ["sigma-core"]
    assert sorted(p.name for p in old.iterdir()) == ["sigma_core.zip.part"]
    msgs = []
    upd.update([src], store, say=msgs.append)
    assert any("resuming an interrupted download at 0 MiB" in m for m in msgs)


def test_nsrl_has_s3_mirrors():
    s = BY_NAME["nsrl-modern-minimal"]
    assert len(s.mirrors) == 2 and all(m.startswith("https://s3.") and m.endswith("_modern_minimal.zip")
                                       for m in s.mirrors)
    assert upd._checksum_mirrors(s)[0].endswith("_modern_minimal.zip.sha")
    assert BY_NAME["sigma-core"].mirrors == ()


def test_nsrl_reports_every_stage(tmp_path, monkeypatch):
    """After the last download chunk NSRL extracts and imports for a long time: it must say so."""
    from analizator.detect import hashlist
    from analizator.rules import build
    from tests.test_rules import _rds

    monkeypatch.setattr(hashlist, "PROGRESS_ROWS", 1)
    monkeypatch.setattr(build, "_every", lambda step, report: report)
    z = _rds(tmp_path)
    sha1 = hashlib.sha1(z.read_bytes()).hexdigest()
    staged = tmp_path / "staged"
    staged.mkdir()
    msgs: list[str] = []
    stats = build.build_nsrl(BY_NAME["nsrl-ios-minimal"], z, staged, sha1, sha1, msgs.append)
    assert stats["hashes"] == 3
    text = "\n".join(msgs)
    assert "SHA-1 matches NIST" in text and "extracted" in text and "importing" in text and "imported" in text
    ticks: list[str] = []
    tick = upd._progress(ticks.append, "n")
    for n in (300 << 20, 512 << 20, 600 << 20):
        tick(n, 600 << 20)
    assert ticks[-1].endswith("600 MiB / 600 MiB")


def test_nsrl_refuses_without_disk_space(tmp_path, monkeypatch):
    from analizator.rules import build
    from tests.test_rules import _rds

    z = _rds(tmp_path)
    monkeypatch.setattr(build.shutil, "disk_usage", lambda p: type("U", (), {"free": 10})())
    with pytest.raises(ValueError, match="GiB free"):
        build.build_nsrl(BY_NAME["nsrl-ios-minimal"], z, tmp_path, "x", "x")
