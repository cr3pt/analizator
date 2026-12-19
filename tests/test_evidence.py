"""Synthetic media only. Never open real disks or kernel memory."""

import argparse
import hashlib
import json
import os
import sys
from contextlib import nullcontext
from dataclasses import replace

import pytest

from analizator import evidence as e
from analizator import evidence_devices as devices
from analizator.cli import main
from analizator.evidence_devices import Device

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux acquisition")
A = Device("sda1", "sda", "A", "test", False, 1, True, 512, 1024, 512, True)
B = Device("sdb1", "sdb", "B", "test", False, 2, True, 512, 2048, 512, False)
USB = Device("sdc1", "sdc", "C", "test", True, 3, True, 512, 8192, 512, False)
A2 = replace(A, name="sda2", start=1536)
B2 = replace(B, name="sdb2", start=2560)


@pytest.mark.parametrize(
    "src,dst",
    [
        ([A], []),
        ([A], [A]),
        ([A], [replace(B, size=A.size)]),
        ([A], [replace(B, size=512)]),
        ([A], [replace(B, disk=A.disk)]),
        ([A], [replace(B, serial=A.serial)]),
        ([A], [replace(B, partition=False)]),
        ([A], [replace(B, sector=1024)]),
        ([A], [replace(B, readonly=True)]),
        ([A], [USB]),
        ([A, A2], [B, B]),
        ([A, A], [B, B2]),
        ([A, A2], [B, replace(B2, size=A.size)]),
        ([replace(A, readonly=False)], [B]),
        ([replace(A, partition=False)], [B]),
        ([replace(A, partition=False)], [replace(B, partition=False, size=512)]),
    ],
)
def test_refuse(src, dst):
    with pytest.raises(ValueError):
        e.validate("clone", src, dst, USB)


def test_modes():
    e.validate(
        "clone", [replace(A, partition=False)], [replace(B, partition=False, size=A.size)], USB
    )
    e.validate("clone", [A, A2], [B, B2], USB)
    e.validate("image", [A, A2], [], USB)
    e.validate("ram", [], [], USB)
    with pytest.raises(ValueError):
        e.validate("ram", [], [], B)
    with pytest.raises(ValueError):
        e.validate("image", [A], [B], USB)


def media(tmp_path, monkeypatch):
    def claim(stack, device, *, write):
        assert write != device.readonly
        return stack.enter_context((tmp_path / device.name).open("r+b" if write else "rb")).fileno()

    monkeypatch.setattr(e, "claim", claim)
    for d in (A, A2, B, B2):
        (tmp_path / d.name).write_bytes(os.urandom(d.size) if d.readonly else bytes(d.size))


def test_clone(tmp_path, monkeypatch):
    media(tmp_path, monkeypatch)
    e.run_batch(tmp_path, {"mode": "clone"}, [A, A2], [B, B2])
    for s, t in [(A, B), (A2, B2)]:
        assert (tmp_path / t.name).read_bytes() == (tmp_path / s.name).read_bytes() + bytes(
            t.size - s.size
        )


def test_all_targets_before_write(tmp_path, monkeypatch):
    media(tmp_path, monkeypatch)
    (tmp_path / B2.name).write_bytes(b"x" * B2.size)
    with pytest.raises(ValueError, match="zeroed"):
        e.run_batch(tmp_path, {"mode": "clone"}, [A, A2], [B, B2])
    assert not any((tmp_path / B.name).read_bytes())
    assert json.loads((tmp_path / "events.jsonl").read_text().splitlines()[-1])["event"] == "failed"


def test_plan_and_verify(tmp_path, monkeypatch, capsys):
    media(tmp_path, monkeypatch)
    monkeypatch.setattr(e, "storage", lambda *a, **kw: nullcontext((tmp_path, USB)))
    monkeypatch.setattr(e, "describe", lambda path: A if path == "a" else A2)
    args = [
        "evidence",
        "image",
        "--directory",
        str(tmp_path),
        "--source",
        "a",
        "--source",
        "a2",
        "--case-number",
        "K",
        "--examiner",
        "E",
        "--evidence-number",
        "D",
        "--authority",
        "P",
        "--location",
        "L",
        "--procedure",
        "S",
    ]
    assert main(args) == 0
    token = capsys.readouterr().out.split()[-1]
    assert main([*args, "--execute", "wrong"]) == 1
    assert not list(tmp_path.glob("*/events.jsonl"))
    assert main([*args, "--execute", token]) == 0
    head = capsys.readouterr().err.split()[-1]
    (events,) = tmp_path.glob("*/events.jsonl")
    check = ["evidence-verify", str(events.parent), "--expect", head]
    assert main(check) == 0
    path = events.parent / "sda1.dd"
    assert path.read_bytes() == (tmp_path / A.name).read_bytes()
    path.chmod(0o600)
    path.write_bytes(bytes(A.size))
    assert main(check) == 3
    events.chmod(0o600)
    events.write_bytes(events.read_bytes().replace(b"start", b"other", 1))
    assert main(check) == 3


@pytest.mark.parametrize("failure", ["short", "mismatch"])
def test_failed_image(tmp_path, monkeypatch, failure):
    media(tmp_path, monkeypatch)
    if failure == "short":
        monkeypatch.setattr(os, "pwrite", lambda *args: 0)
    else:
        monkeypatch.setattr(e, "digest", lambda *args: "wrong")
    with pytest.raises(e.IntegrityError):
        e.run_batch(tmp_path, {"mode": "image"}, [A], [])
    assert (tmp_path / "sda1.dd.incomplete").exists()
    assert not (tmp_path / "sda1.dd").exists()


def test_refuse_internal_memory(tmp_path, monkeypatch):
    monkeypatch.setattr(devices, "inspect_device", lambda *a, **kw: B)
    with pytest.raises(ValueError, match="USB"), devices.storage(str(tmp_path), external=True):
        pytest.fail("accepted internal drive")
    with pytest.raises(ValueError):
        devices.describe(str(tmp_path))


def test_incomplete_ram(tmp_path, monkeypatch):
    def capture(output):
        with open(output, "xb") as f:
            f.write(bytes(4096))
        return e.acquire_memory.MemoryResult(output, unreadable_pages=1)

    monkeypatch.setattr(e.acquire_memory, "capture", capture)
    with pytest.raises(e.IntegrityError):
        e.run_batch(tmp_path, {"mode": "ram"}, [], [])
    assert (tmp_path / "ram.lime.incomplete").exists()
    events = (tmp_path / "events.jsonl").read_bytes().splitlines()
    with pytest.raises(e.IntegrityError):
        e.check_bundle(
            argparse.Namespace(directory=tmp_path, expect=hashlib.sha256(events[-1]).hexdigest())
        )


def test_windows_adapter(tmp_path, monkeypatch):
    w = e.evidence_windows
    tool = tmp_path / "WinPmem.exe"
    tool.write_bytes(b"synthetic test binary")
    sha = hashlib.sha256(tool.read_bytes()).hexdigest()
    with pytest.raises(ValueError):
        w.tool_hash(tool, "0" * 64)
    monkeypatch.setattr(w, "usb", lambda root: {"id": "test"})
    folder = tmp_path / "bundle"
    folder.mkdir()
    plan = dict(
        mode="ram", winpmem=str(tool), tool_sha256=sha, usable_ram=4096, storage={"id": "test"}
    )

    def run(args, **kw):
        assert args[0] == str(tool)
        (folder / "ram.raw.incomplete").write_bytes(b"R" * 4096)
        kw["stdout"].write(b"test log")
        return w.subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(w.subprocess, "run", run)
    e.run_batch(folder, plan, [], [])
    events = (folder / "events.jsonl").read_bytes().splitlines()
    assert json.loads(events[-2])["coverage"] == "unknown"
    check = argparse.Namespace(directory=folder, expect=hashlib.sha256(events[-1]).hexdigest())
    assert e.check_bundle(check) == 0
    report = folder / "winpmem.log"
    report.chmod(0o600)
    report.write_bytes(b"tampered")
    assert e.verify_command(check) == 3


def test_order_before_capture(tmp_path, monkeypatch, capsys):
    def refuse(*a, **kw):
        raise ValueError("no USB")

    monkeypatch.setattr(e, "storage", refuse)
    args = [
        "evidence",
        "ram",
        "--directory",
        str(tmp_path),
        "--case-number",
        "K",
        "--examiner",
        "E",
        "--evidence-number",
        "D",
        "--authority",
        "P",
        "--location",
        "L",
        "--procedure",
        "S",
    ]
    assert main(args) == 1
    assert "Najpierw wykonaj i zweryfikuj obrazy wszystkich dysków" in capsys.readouterr().err


def test_changed_disk_sequence(tmp_path, monkeypatch):
    import fcntl
    import stat
    import struct
    from contextlib import ExitStack
    from types import SimpleNamespace

    f = tmp_path / "source"
    f.write_bytes(bytes(A.size))
    real_open = os.open

    def fake_open(path, flags):
        assert path == "/dev/sda1" and flags & os.O_EXCL
        assert flags & os.O_ACCMODE == os.O_RDONLY
        return real_open(f, os.O_RDONLY)

    def fake_ioctl(fd, op, buf):
        return struct.pack("Q", A.sequence + 1) if op == 0x80081280 else struct.pack("i", 1)

    with ExitStack() as stack, monkeypatch.context() as m:
        m.setattr(os, "open", fake_open)
        m.setattr(os, "fstat", lambda fd: SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=1))
        m.setattr(devices, "inspect_device", lambda *args, **kwargs: A)
        m.setattr(fcntl, "ioctl", fake_ioctl)
        with pytest.raises(ValueError, match="identity"):
            devices.claim(stack, A, write=False)
