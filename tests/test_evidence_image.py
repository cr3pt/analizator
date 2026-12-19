"""Portable RAW acquisition with synthetic physical disks and mocked native metadata."""

import hashlib
import io
import json
from types import SimpleNamespace

import pytest

from analizator import evidence
from analizator import evidence_image as im


def test_windows_physical(monkeypatch):
    monkeypatch.setenv("SystemRoot", "windows")
    row = dict(
        number=2,
        offline=True,
        readonly=True,
        serial="DISK",
        size=512,
        start=1024,
        capacity=2048,
        sector=512,
    )

    def run(args, **kwargs):
        assert "$n=2; $i=1;" in args[-1]
        return SimpleNamespace(returncode=0, stdout=json.dumps(row).encode())

    monkeypatch.setattr(im.subprocess, "run", run)
    source = r"\\.\PhysicalDrive2:1"
    assert im.windows_source(source)["name"] == "disk2p1"
    for invalid in ("C:", source + ";exit", source + ":1", "disk2"):
        with pytest.raises(ValueError):
            im.windows_source(invalid)
    row["offline"] = False
    with pytest.raises(ValueError):
        im.windows_source(source)


def test_mac_external_apfs(tmp_path, monkeypatch):
    root = tmp_path / "case.noindex"
    root.mkdir()
    whole = dict(
        DeviceIdentifier="disk2",
        ParentWholeDisk="disk2",
        VirtualOrPhysical="Physical",
        Internal=False,
        WritableMedia=True,
        DeviceTreePath="test",
        DeviceBlockSize=512,
        Size=2048,
        MountPoint="",
    )
    data = {
        ("info", "-plist", str(tmp_path.resolve())): dict(
            MountPoint=str(tmp_path.resolve()),
            VolumeUUID="abc",
            FilesystemType="apfs",
            ParentWholeDisk="disk3",
        ),
        ("apfs", "list", "-plist"): dict(
            Containers=[
                dict(
                    ContainerReference="disk3",
                    PhysicalStores=[dict(DeviceIdentifier="disk2s1")],
                    Volumes=[],
                )
            ]
        ),
        ("info", "-plist", "disk2s1"): dict(ParentWholeDisk="disk2"),
        ("info", "-plist", "disk2"): whole,
    }
    monkeypatch.setattr(im.mac, "_query", lambda *a: data[a])
    assert im.mac_storage(root)["number"] == "disk2"
    with pytest.raises(ValueError, match="write-protected"):
        im.mac_source("/dev/rdisk2")
    whole["WritableMedia"] = False
    data["list", "-plist", "disk2"] = dict(AllDisks=["disk2"])
    monkeypatch.setattr(im.mac, "realpath", lambda x: x)
    assert im.mac_source("/dev/disk2")["path"] == "/dev/rdisk2"


@pytest.mark.parametrize("platform", ["darwin", "win32"])
def test_partition_offset(monkeypatch, platform):
    monkeypatch.setattr(im, "sys", SimpleNamespace(platform=platform))
    data = b"A" * 512 + b"B" * 512
    out = io.BytesIO()
    im.stream(io.BytesIO(data), dict(start=512, size=512), out)
    assert out.getvalue() == (b"B" if platform == "win32" else b"A") * 512
    with pytest.raises(OSError, match="short"):
        im.stream(io.BytesIO(data), dict(start=0, size=2048))


def test_windows_guard(tmp_path, monkeypatch):
    monkeypatch.setattr(im, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(im.evidence_windows, "usb", lambda root: dict(number=3, serial="B"))
    row = dict(
        number=2,
        name="disk2p1",
        serial="A",
        partition=1,
        start=512,
        size=1024,
        capacity=1536,
        sector=512,
    )
    monkeypatch.setattr(im, "windows_source", lambda s: row)
    assert im.identify(tmp_path, ["a"])["sources"] == [row]
    with pytest.raises(ValueError, match="distinct"):
        im.identify(tmp_path, ["a", "a"])
    for args in (dict(number=3), dict(serial="B"), dict(size=2048), dict(start=1)):
        monkeypatch.setattr(im, "windows_source", lambda s, args=args: dict(row, **args))
        with pytest.raises(ValueError):
            im.identify(tmp_path, ["a"])


def test_raw_batch(tmp_path, monkeypatch):
    folder = tmp_path / "case"
    folder.mkdir()
    sources = []
    for i in [1, 2]:
        path = tmp_path / f"p{i}"
        path.write_bytes(bytes([i]) * 512)
        sources.append(dict(name=path.name, source=str(path), path=str(path), start=0, size=512))
    layout = dict(sources=sources)
    monkeypatch.setattr(im, "identify", lambda *args: layout)
    monkeypatch.setattr(im, "check_handle", lambda *args: None)
    evidence.run_batch(folder, dict(mode="image", physical_image=layout), [], [])
    for i in [1, 2]:
        assert (folder / f"p{i}.dd").read_bytes() == bytes([i]) * 512
    last = (folder / "events.jsonl").read_bytes().splitlines()[-1]
    assert (
        evidence.check_bundle(
            SimpleNamespace(directory=folder, expect=hashlib.sha256(last).hexdigest())
        )
        == 0
    )
    monkeypatch.setattr(im, "identify", lambda *args: {})
    with pytest.raises(ValueError, match="changed"):
        im.acquire(folder, layout, None)
