"""macOS diskutil preflight using synthetic plist data on every platform."""
import io

import pytest

from analizator import acquire, acquire_macos
from analizator.hashing import Digests


@pytest.fixture
def layout(monkeypatch):
    monkeypatch.setattr(acquire_macos, "realpath", lambda name: name)

    def info(name):
        return {"DeviceIdentifier": name, "MountPoint": "", "Size": 8192, "DeviceBlockSize": 4096,
                "ParentWholeDisk": "disk7"}

    replies = {
        ("info", "-plist", name): info(name) for name in ("disk7", "disk7s1", "disk8s1")
    }
    replies["list", "-plist", "disk7"] = {"AllDisks": ["disk7", "disk7s1"]}
    replies["apfs", "list", "-plist"] = {"Containers": [
        {"ContainerReference": "disk8", "PhysicalStores": [{"DeviceIdentifier": "disk7s1"}],
         "Volumes": [{"DeviceIdentifier": "disk8s1"}]},
        {"ContainerReference": "disk9", "PhysicalStores": [{"DeviceIdentifier": "disk70s1"}],
         "Volumes": [{"DeviceIdentifier": "disk9s1"}]},
    ]}
    monkeypatch.setattr(acquire_macos, "_query", lambda *args: replies[args])
    return replies


@pytest.mark.parametrize("node", ["disk7", "disk7s1", "disk8s1"])
def test_refuse_mounted_device_partition_or_apfs_volume(layout, node):
    layout["info", "-plist", node]["MountPoint"] = "/Volumes/Test"
    with pytest.raises(ValueError, match="is mounted"):
        acquire_macos.check_device("/dev/rdisk7", 8192, 4096)


def test_refuse_unknown_mount_state_and_inconsistent_size(layout):
    acquire_macos.check_device("/dev/rdisk7", 8192, 4096)
    with pytest.raises(ValueError, match="geometry"):
        acquire_macos.check_device("/dev/disk7", 4096, 4096)
    del layout["info", "-plist", "disk8s1"]["MountPoint"]
    with pytest.raises(ValueError, match="mount state"):
        acquire_macos.check_device("/dev/rdisk7s1", 8192, 4096)


def test_non_multiple_chunk_uses_whole_sectors():
    calls = []

    def read(offset, length):
        calls.append((offset, length))
        return bytes(length)

    result = acquire.AcquireResult("device", "copy", 12288, 4096, Digests(0, "", "", ""))
    acquire.copy(read, 12288, 4096, io.BytesIO(), result, chunk=9000)
    assert calls == [(0, 8192), (8192, 4096)]
