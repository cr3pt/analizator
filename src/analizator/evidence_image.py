"""Read-only physical RAW acquisition on Windows and macOS."""

import hashlib
import json
import mmap
import os
import re
import shutil
import stat
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

from analizator import acquire_macos as mac
from analizator import evidence_windows
from analizator.acquire import source_geometry


def windows_source(source: str) -> dict:
    match = re.fullmatch(r"(?i)\\\\\.\\PhysicalDrive(0|[1-9]\d{0,8})(?::([1-9]\d{0,8}))?", source)
    if not match:
        raise ValueError(r"expected \\.\PhysicalDrive2 or \\.\PhysicalDrive2:1")
    number, part = int(match[1]), int(match[2] or 0)
    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = (
        f"$n={number}; $i={part};"
        + """
    $ErrorActionPreference='Stop'
    [Console]::OutputEncoding=[Text.Encoding]::UTF8
    $d=Get-Disk -Number $n
    if ($d.IsSystem -or $d.IsBoot -or !$d.IsReadOnly -or !$d.IsOffline -or
        $d.BusType.ToString() -notin @('USB','SATA','ATA','SAS','NVMe','SD','MMC')) { exit 1 }
    $start=0; $length=$d.Size
    if ($i) {
        $p=Get-Partition -DiskNumber $n -PartitionNumber $i
        $start=$p.Offset; $length=$p.Size
    }
    @{number=$d.Number; serial=$d.SerialNumber; id=$d.UniqueId; model=$d.FriendlyName;
      start=$start; size=$length; capacity=$d.Size; sector=$d.LogicalSectorSize;
      offline=$d.IsOffline; readonly=$d.IsReadOnly} | ConvertTo-Json -Compress
    """
    )
    result = subprocess.run(
        [str(shell), "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        timeout=30,
        check=False,
    )
    if result.returncode:
        raise ValueError("use an offline, read-only physical non-system disk with visible geometry")
    row = json.loads(result.stdout.decode("utf-8-sig"))
    if (
        row.get("number") != number
        or row.get("offline") is not True
        or row.get("readonly") is not True
        or not (row.get("serial") or row.get("id"))
    ):
        raise ValueError("unverified Windows disk")
    return dict(
        row,
        source=source,
        path=rf"\\.\PhysicalDrive{number}",
        partition=part,
        name=f"disk{number}" + (f"p{part}" if part else ""),
    )


def mac_storage(root: Path) -> dict:
    if not root.name.endswith(".noindex") or not root.is_dir() or root.is_symlink():
        raise ValueError("use an existing .noindex directory directly on the external volume")
    mount = root.resolve(strict=True).parent
    volume = mac._query("info", "-plist", str(mount))
    if (
        volume.get("MountPoint") != str(mount)
        or mount.stat().st_dev != root.stat().st_dev
        or not volume.get("VolumeUUID")
        or volume.get("FilesystemType") not in ("apfs", "hfs")
    ):
        raise ValueError("cannot identify APFS or HFS+ destination")
    disk = mac._identifier(volume.get("ParentWholeDisk"))
    if volume["FilesystemType"] == "apfs":
        containers = mac._records(mac._query("apfs", "list", "-plist").get("Containers"))
        matches = [c for c in containers if c.get("ContainerReference") == disk]
        if len(matches) != 1 or len(mac._records(matches[0].get("PhysicalStores"))) != 1:
            raise ValueError("require a single physical APFS store")
        store = mac._identifier(matches[0]["PhysicalStores"][0].get("DeviceIdentifier"))
        disk = mac._identifier(mac._query("info", "-plist", store).get("ParentWholeDisk"))
    info = mac._query("info", "-plist", disk)
    if (
        info.get("DeviceIdentifier") != disk
        or info.get("Internal") is not False
        or info.get("VirtualOrPhysical") != "Physical"
        or info.get("WritableMedia", info.get("Writable")) is not True
    ):
        raise ValueError("require writable external physical destination")
    return dict(number=disk, volume=volume["VolumeUUID"], model=info.get("MediaName"))


def mac_source(source: str) -> dict:
    m = re.fullmatch(r"/dev/r?(disk\d+)(s\d+)?", source)
    if not m:
        raise ValueError("expected /dev/rdiskN or /dev/rdiskNsM")
    disk = m[1]
    name = disk + (m[2] or "")
    path = "/dev/r" + name
    info = mac._query("info", "-plist", name)
    whole = mac._query("info", "-plist", disk)
    if (
        whole.get("VirtualOrPhysical") != "Physical"
        or whole.get("DeviceIdentifier") != disk
        or info.get("ParentWholeDisk") != disk
        or whole.get("WritableMedia", whole.get("Writable")) is not False
        or not whole.get("DeviceTreePath")
    ):
        raise ValueError("require an identified write-protected physical Mac disk")
    size, sector = info.get("Size"), info.get("DeviceBlockSize")
    if not isinstance(size, int) or not isinstance(sector, int):
        raise ValueError("missing Mac geometry")
    mac.check_device(path, size, sector)
    return dict(
        source=source,
        path=path,
        name=name,
        number=disk,
        partition=bool(m[2]),
        model=whole.get("MediaName"),
        connection=whole["DeviceTreePath"],
        uuid=info.get("DiskUUID"),
        start=info.get("PartitionMapPartitionOffset", 0),
        size=size,
        sector=sector,
        capacity=whole.get("Size"),
        readonly=True,
    )


def identify(root: Path, sources: list[str]) -> dict:
    if not sources:
        raise ValueError("select a disk or partitions")
    windows = sys.platform == "win32"
    store = evidence_windows.usb(root) if windows else mac_storage(root)
    rows = [windows_source(s) if windows else mac_source(s) for s in sources]
    if len({r["name"] for r in rows}) != len(rows) or (
        len(rows) > 1 and not all(r["partition"] for r in rows)
    ):
        raise ValueError("select one disk or distinct partitions")
    for r in rows:
        if r["number"] == store["number"] or any(
            r.get(k) and r[k] == store.get(k) for k in ("serial", "id")
        ):
            raise ValueError("destination shares the source disk")
        sector, size, start, capacity = (r[k] for k in ("sector", "size", "start", "capacity"))
        if (
            not all(type(n) is int for n in (sector, size, start, capacity))
            or sector not in (512, 1024, 2048, 4096)
            or size <= 0
            or size % sector
            or start < 0
            or start % sector
            or start + size > capacity
            or (not r["partition"] and (size != capacity or start))
            or (windows and r["partition"] and not start)
        ):
            raise ValueError("invalid or unaligned physical extent")
    return dict(storage=store, sources=rows)


def prepare(root: Path, sources: list[str]) -> dict:
    layout = identify(root, sources)
    if shutil.disk_usage(root).free < sum(r["size"] for r in layout["sources"]) + (1 << 20):
        raise ValueError("insufficient space for RAW images")
    return layout


def check_handle(fd: int, row: dict) -> None:
    if sys.platform == "win32":
        import ctypes
        import msvcrt
        import struct
        from ctypes import wintypes as w

        ioctl = ctypes.WinDLL("kernel32", use_last_error=True).DeviceIoControl
        ioctl.argtypes = [
            w.HANDLE,
            w.DWORD,
            w.LPVOID,
            w.DWORD,
            w.LPVOID,
            w.DWORD,
            ctypes.POINTER(w.DWORD),
            w.LPVOID,
        ]
        ioctl.restype = w.BOOL

        def query(code: int, n: int) -> bytes:
            buf = ctypes.create_string_buffer(n)
            used = w.DWORD()
            if (
                not ioctl(msvcrt.get_osfhandle(fd), code, None, 0, buf, n, ctypes.byref(used), None)
                or used.value != n
            ):
                raise OSError("cannot confirm Windows disk handle")
            return buf.raw

        kind, number, _ = struct.unpack("<III", query(0x2D1080, 12))
        (capacity,) = struct.unpack("<Q", query(0x7405C, 8))
        if kind != 7 or number != row["number"] or capacity != row["capacity"]:
            raise ValueError("Windows disk handle changed")
    else:
        st = os.fstat(fd)
        if (
            not stat.S_ISCHR(st.st_mode)
            or st.st_rdev != os.lstat(row["path"]).st_rdev
            or source_geometry(fd) != (row["size"], row["sector"], True)
        ):
            raise ValueError("Mac device changed")


def stream(src, row: dict, dst=None) -> str:
    # Mac partition nodes start at zero. Windows uses a range of the whole disk.
    start = row["start"] if sys.platform == "win32" else 0
    if src.seek(start) != start:
        raise OSError("physical seek failed")
    h = hashlib.sha256()
    remaining = row["size"]
    with mmap.mmap(-1, 4 << 20) as buffer:
        while remaining:
            n = min(len(buffer), remaining)
            with memoryview(buffer)[:n] as chunk:
                if src.readinto(chunk) != n:
                    raise OSError(f"short physical read at {src.tell()}")
                if dst is not None and dst.write(chunk) != n:
                    raise OSError("short RAW write")
                h.update(chunk)
            remaining -= n
    return h.hexdigest()


def acquire(folder: Path, layout: dict, log) -> None:
    rows = layout["sources"]

    def recheck():
        if identify(folder.parent, [r["source"] for r in rows]) != layout:
            raise ValueError("source or destination changed after confirmation")

    recheck()
    with ExitStack() as stack:
        handles = []
        for row in rows:
            src = stack.enter_context(open(row["path"], "rb", buffering=0))
            check_handle(src.fileno(), row)
            handles.append(src)
        recheck()
        for row, src in zip(rows, handles, strict=True):
            path = folder / (row["name"] + ".dd")
            partial = path.with_suffix(".dd.incomplete")
            log.record("copy_start", source=row["source"], destination=path.name, size=row["size"])
            with partial.open("xb", buffering=0) as out:
                digest = stream(src, row, out)
                os.fsync(out.fileno())
            with partial.open("rb") as check:
                if (
                    os.fstat(check.fileno()).st_size != row["size"]
                    or hashlib.file_digest(check, "sha256").hexdigest() != digest
                ):
                    raise OSError("RAW readback mismatch")
            if stream(src, row) != digest:
                raise OSError("source changed during imaging")
            check_handle(src.fileno(), row)
            recheck()
            if sys.platform == "win32":
                # Windows rename refuses existing destinations, unlike POSIX.
                partial.rename(path)
                path.chmod(0o400)
            else:
                partial.chmod(0o400)
                os.link(partial, path)
                partial.unlink()
            log.record(
                "verified",
                source=row["source"],
                destination=path.name,
                size=row["size"],
                sha256=digest,
            )
