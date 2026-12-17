# FILE: scripts/macos_image/build.py
"""Build a ~1 GiB SYNTHETIC macOS test disk (GPT: EFI + APFS container, or HFS+) as RAW and E01.

Linux only. The volume is written by the real Linux driver inside a throwaway qemu VM (no network,
two virtio disks), so the image is what a driver produced, not hand-assembled metadata.
Needs: qemu-system-x86, busybox-static, gcc, apfsprogs (mkapfs/apfsck) or hfsprogs, gdisk,
dosfstools, ewf-tools, a Linux kernel image and the apfs.ko built for it (linux-apfs-rw).
See scripts/macos_image/README.md.
"""
import argparse
import hashlib
import io
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import artifacts_files as af
import artifacts_system as asys
import artifacts_user as au
import benign_files as bf
from model import GID, HOME, UID, Plan, q, ts

HERE = Path(__file__).resolve().parent
SECTOR, EFI_START, EFI_SECTORS = 512, 40, 409600          # 200 MiB EFI partition as on a Mac
APFS_GUID = "7C3457EF-0000-11AA-AA11-00306543ECAC"
HFS_GUID = "48465300-0000-11AA-AA11-00306543ECAC"
SNAPSHOT = ("com.apple.TimeMachine.2026-11-22-120000.local", ts("2026-11-22 12:00:00"))
EMPTY_DIRS = ("Applications/Utilities", "Library/Caches", "System/Library/Extensions", "Volumes", "cores",
              "private/var/root", "private/var/folders", "private/tmp", "Users/Shared", f"{HOME}/Movies",
              f"{HOME}/Music", f"{HOME}/Public", f"{HOME}/Library/Caches", f"{HOME}/Library/Logs")


def scenario(fs: str) -> Plan:
    p = Plan()
    for fn in (asys.layout, asys.installs, asys.daemons, asys.fsevents, au.safari, au.chrome, au.downloads,
               au.persistence, af.messages, af.notes, af.knowledgec_tcc, af.finder, af.mismatch_and_deleted,
               bf.apps, bf.documents, bf.media, bf.mail, bf.finder_extra):
        fn(p)
    if fs == "apfs":
        p.step(SNAPSHOT[1], f"guest_xattr snap /mnt {SNAPSHOT[0]}")
        p.note(f"Snapshot APFS „{SNAPSHOT[0]}” (2026-11-22 12:00 UTC): zawiera pliki usunięte później o 16:45")
    return p


def payload_tar(p: Plan, out: Path) -> dict[int, tuple[int, int]]:
    """One tar per event time, concatenated at 512-byte boundaries: time -> (first sector, sectors)."""
    groups: dict[int, list] = {}
    for it in p.items:
        groups.setdefault(it.t, []).append(it)
    segs: dict[int, tuple[int, int]] = {}
    with out.open("wb") as f:
        for t in sorted(groups):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
                for it in groups[t]:
                    ti = tarfile.TarInfo(it.path)
                    ti.mtime, ti.mode, ti.uid, ti.gid = it.t, it.mode, it.uid, it.gid
                    if it.data is None:
                        ti.type, ti.linkname = tarfile.SYMTYPE, it.link
                        tar.addfile(ti)
                    else:
                        ti.size = len(it.data)
                        tar.addfile(ti, io.BytesIO(it.data))
            data = buf.getvalue()
            segs[t] = (f.tell() // 512, len(data) // 512)
            f.write(data)
        f.write(bytes(-f.tell() % 4096))             # virtio disk: whole sectors
    return segs


def actions(p: Plan, segs: dict[int, tuple[int, int]]) -> str:
    """Shell for the VM: set the clock to each event time, then extract / set xattrs / run steps."""
    xattrs: dict[str, list[str]] = {}
    for path, name, value in p.xattrs:
        xattrs.setdefault(path, []).append(f"guest_xattr set {q(path)} {name} {value.hex()}")
    events: dict[int, list[str]] = {t: [f"dd if=/dev/vdb bs=512 skip={s} count={n} 2>/dev/null | tar -x -C /mnt"]
                                    for t, (s, n) in segs.items()}
    for it in p.items:
        events[it.t] += xattrs.pop(it.path, [])
    if xattrs:
        raise SystemExit(f"xattrs without a file: {sorted(xattrs)}")
    for t, cmd in p.steps:
        events.setdefault(t, []).append(cmd)
    lines = [f"mkdir -p {' '.join(q(d) for d in EMPTY_DIRS)}"]
    for t in sorted(events):
        lines += [f"date -s @{t} >/dev/null", *events[t], "sync"]
    lines += [f"chown -R {UID}:{GID} {q(HOME)}", "chmod 1777 /mnt/private/tmp /mnt/Users/Shared", "sync"]
    return "\n".join(lines) + "\n"


def initrd(work: Path, fs: str, module: Path | None, kver: str) -> Path:
    rd = work / "rd"
    for d in ("bin", "lib/mod", "proc", "sys", "dev"):
        (rd / d).mkdir(parents=True, exist_ok=True)
    shutil.copy(shutil.which("busybox") or "/bin/busybox", rd / "bin/busybox")
    subprocess.run(["gcc", "-static", "-O2", "-o", str(rd / "bin/guest_xattr"), str(HERE / "guest_xattr.c")], check=True)
    shutil.copy(HERE / "guest_init.sh", rd / "init")
    (rd / "init").chmod(0o755)
    kmods = Path("/lib/modules") / kver / "kernel"
    deps = ["lib/libcrc32c"] if fs == "apfs" else ["fs/nls/nls_utf8", "fs/hfsplus/hfsplus"]
    for i, dep in enumerate(deps):
        raw = subprocess.run(["zstd", "-qdc", str(kmods / f"{dep}.ko.zst")], check=True, capture_output=True).stdout
        (rd / f"lib/mod/{i:02d}-{Path(dep).name}.ko").write_bytes(raw)
    if fs == "apfs":
        if module is None:
            raise ValueError("APFS module is required")
        shutil.copy(module, rd / "lib/mod/50-apfs.ko")
    (rd / "fs.env").write_text("FSTYPE=apfs; MOPTS=readwrite\n" if fs == "apfs" else "FSTYPE=hfsplus; MOPTS=rw,nls=utf8\n")
    out = work / "initrd.cpio"
    files = subprocess.run(["find", "."], cwd=rd, check=True, capture_output=True).stdout
    with out.open("wb") as f:
        subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], cwd=rd, input=files, stdout=f, check=True)
    return out


def run_vm(kernel: Path, rd: Path, vol: Path, tar: Path, log: Path) -> None:
    cmd = ["qemu-system-x86_64", "-m", "1024", "-nographic", "-no-reboot", "-nic", "none", "-kernel", str(kernel),
           "-initrd", str(rd), "-append", "console=ttyS0 panic=-1 quiet",
           "-drive", f"file={vol},format=raw,if=virtio", "-drive", f"file={tar},format=raw,if=virtio,readonly=on"]
    with log.open("wb") as f:
        subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, timeout=1800, check=False)
    text = log.read_bytes().decode("utf-8", "replace")
    if "GUEST-OK actions" not in text or "GUEST-OK umount" not in text or "GUEST-FAIL" in text:
        raise SystemExit(f"VM step failed, see {log}")


def make_volume(work: Path, fs: str, size: int) -> Path:
    vol = work / "volume.img"
    with vol.open("wb") as f:
        f.truncate(size)
    if fs == "apfs":
        subprocess.run(["mkapfs", "-L", "Macintosh HD", str(vol)], check=True)
    else:
        subprocess.run(["mkfs.hfsplus", "-J", "-v", "Macintosh HD", str(vol)], check=True, capture_output=True)
    return vol


def assemble(work: Path, raw: Path, vol: Path, fs: str, total: int) -> None:
    efi = work / "efi.img"
    with efi.open("wb") as f:
        f.truncate(EFI_SECTORS * SECTOR)
    subprocess.run(["mkfs.fat", "-F", "32", "-n", "EFI", str(efi)], check=True, capture_output=True)
    with raw.open("wb") as f:
        f.truncate(total)
    start2 = EFI_START + EFI_SECTORS
    subprocess.run(["sgdisk", "-a", "8", "-n", f"1:{EFI_START}:+{EFI_SECTORS}", "-t", "1:EF00", "-c", "1:EFI System Partition",
                    "-n", f"2:{start2}:+{vol.stat().st_size // SECTOR}", "-t",
                    f"2:{APFS_GUID if fs == 'apfs' else HFS_GUID}", "-c", "2:Macintosh HD", str(raw)],
                   check=True, capture_output=True)
    with raw.open("r+b") as out:
        for src, sector in ((efi, EFI_START), (vol, start2)):
            out.seek(sector * SECTOR)
            with src.open("rb") as f:
                shutil.copyfileobj(f, out, 16 << 20)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(16 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out", type=Path, help="output directory")
    ap.add_argument("--name", default="macos_synthetic")
    ap.add_argument("--size-mib", type=int, default=1024)
    ap.add_argument("--fs", choices=("apfs", "hfsplus"), default="apfs")
    ap.add_argument("--kernel", type=Path, required=True, help="bzImage, e.g. /boot/vmlinuz-6.8.0-155-generic")
    ap.add_argument("--apfs-module", type=Path, help="apfs.ko (linux-apfs-rw) built for --kernel")
    ap.add_argument("--no-e01", action="store_true")
    a = ap.parse_args(argv)
    if a.fs == "apfs" and not a.apfs_module:
        ap.error("--apfs-module is required with --fs apfs")
    kver = a.kernel.name.removeprefix("vmlinuz-")
    a.out.mkdir(parents=True, exist_ok=True)
    total = a.size_mib << 20
    vol_size = (total - (EFI_START + EFI_SECTORS + 40) * SECTOR) // 4096 * 4096
    plan = scenario(a.fs)
    with tempfile.TemporaryDirectory(prefix="macos-image-") as tmp:
        work = Path(tmp)
        segs = payload_tar(plan, work / "payload.tar")
        (work / "rd").mkdir()
        (work / "rd/actions.sh").write_text(actions(plan, segs))
        rd = initrd(work, a.fs, a.apfs_module, kver)
        vol = make_volume(work, a.fs, vol_size)
        run_vm(a.kernel, rd, vol, work / "payload.tar", a.out / f"{a.name}.vm.log")
        if a.fs == "apfs":
            subprocess.run(["apfsck", str(vol)], check=True)
        raw = a.out / f"{a.name}.raw"
        assemble(work, raw, vol, a.fs, total)
    sums = {raw.name: sha256(raw)}
    if not a.no_e01:
        e01 = a.out / a.name
        subprocess.run(["ewfacquire", "-u", "-q", "-c", "best", "-f", "encase6", "-t", str(e01), "-C", "SYNTH-001",
                        "-D", "Synthetic macOS test image (analizator)", "-E", "MAC-01", "-e", "analizator",
                        "-N", "synthetic data, no real persons", str(raw)], check=True)
        sums[f"{a.name}.E01"] = sha256(a.out / f"{a.name}.E01")
    (a.out / "SHA256SUMS").write_text("".join(f"{v}  {k}\n" for k, v in sums.items()))
    (a.out / f"{a.name}.truth.txt").write_text("\n".join(f"- {line}" for line in plan.truth) + "\n")
    print("\n".join(f"{v}  {k}" for k, v in sums.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
