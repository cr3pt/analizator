# FILE: tests/test_real_images.py
"""Real file systems made by their native OS (dfvfs test data, tests/data/README.md), parsed through
the sandboxed worker: APFS and HFS+ from macOS 12, NTFS, FAT12, ext2 in an EnCase E01, a dynamic VHD
(qemu), VMDK (monolithicSparse and streamOptimized), qcow2 (v3, v3+zstd, v2) and an HFS+ .sparseimage (GPT inside)."""
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from analizator.cli import main
from analizator.contracts.types import Partition
from analizator.fs.ext_xattr import ExtXattrs
from analizator.fsbackend import WorkerFs
from analizator.imageio import open_image, sniff
from analizator.isolated import IsolatedImage, open_evidence, partition_table
from analizator.partitions import scan

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(importlib.util.find_spec("pytsk3") is None, reason="pytsk3 not installed")]
DATA = Path(__file__).parent / "data"
PASSWORDS_SHA256 = "02a2a6af2f1ecf4720d7d49d640f0d0a269a7ec733e41973bdd34f09dad0e252"
IMAGES = {"apfs.raw.gz": "apfs", "hfsplus.raw.gz": "hfs", "ntfs.raw.gz": "ntfs", "fat12.raw.gz": "fat12",
          "ext2.E01": "ext2", "image.vhd.gz": "ext2", "hfsplus.sparseimage.gz": "hfs",
          "ext2.vmdk.gz": "ext2", "ext2_stream.vmdk.gz": "ext2",
          "ext2.qcow2.gz": "ext2", "ext2_zstd.qcow2.gz": "ext2", "ext2_v2.qcow2.gz": "ext2",
          "ext2.vhdx.gz": "ext2", "ext4.raw.gz": "ext4"}
# sha256 of `qemu-img convert -O raw` (header checksums of the sample fixed first: qemu rejects them).
VHD_SHA256 = "c6db12a7db548e193c29420c1b4533e4708b20c5033db5cc29ef075d48316d25"
VMDK_SHA256 = "a6c2f0e39afe6c6ab432ca5465349fcefe8dc944398e97b2d957d3f89dbb5d80"  # qemu-img convert -O raw


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    root = tmp_path_factory.mktemp("real")
    out = {}
    for name in IMAGES:
        src = DATA / name
        if name.endswith(".gz"):
            dst = root / name[:-3]
            dst.write_bytes(gzip.decompress(src.read_bytes()))
        else:
            dst = src
        out[name] = str(dst)
    return out


def worker_fs(img):
    parts = partition_table(img).partitions
    return WorkerFs(img, parts[0] if parts else Partition(0, 0, img.info().size, "none", ""))


def test_vhd_reads_like_qemu(images):
    assert sniff(images["image.vhd.gz"]) == "vhd"
    with open_image(images["image.vhd.gz"]) as img:
        assert img.info().size == 104448
        assert hashlib.sha256(img.read_at(0, img.info().size)).hexdigest() == VHD_SHA256


@pytest.mark.parametrize("name", ["ext2.vmdk.gz", "ext2_stream.vmdk.gz", "ext2.qcow2.gz", "ext2_zstd.qcow2.gz",
                                  "ext2_v2.qcow2.gz"])
def test_vm_disks_read_like_qemu(images, name):
    assert sniff(images[name]) == name.split(".")[1]
    with open_image(images[name]) as img:
        size = img.info().size
        assert size == 4 << 20
        assert hashlib.sha256(img.read_at(0, size)).hexdigest() == VMDK_SHA256


def test_sparseimage_has_gpt_with_hfs(images):
    assert sniff(images["hfsplus.sparseimage.gz"]) == "sparseimage"
    with open_image(images["hfsplus.sparseimage.gz"]) as img:
        assert img.info().size == 4194304
        (part,) = scan(img).partitions
        assert (part.scheme, part.offset, part.label) == ("gpt", 20480, "disk image")


@pytest.mark.parametrize("name", list(IMAGES))
def test_same_files_on_every_file_system(images, name):
    """Through open_evidence: containers are decoded only inside the worker (T-037c)."""
    with open_evidence(images[name]) as img:
        assert isinstance(img, IsolatedImage) == (sniff(images[name]) != "raw")
        fs = worker_fs(img)
        assert hashlib.sha256(fs.read("/passwords.txt", 0, 4096)).hexdigest() == PASSWORDS_SHA256
        assert len(fs.read("/a_directory/a_file", 0, 4096)) == 53
        assert len(fs.read("/a_directory/another_file", 0, 4096)) == 22
        entries: list = []
        fs.walk("/", True, entries.append)
        assert fs.fs_type == IMAGES[name]
    paths = {e.path for e in entries if e.allocated}
    assert {"/passwords.txt", "/a_directory/a_file", "/a_directory/another_file"} <= paths


@pytest.mark.parametrize("name", ["ext4.raw.gz", "ext2.vmdk.gz"])
def test_ext_xattrs_match_debugfs(images, name):
    """ext4 keeps them inside the inode, this ext2 in an external block; values as `debugfs ea_list`."""
    selinux = {"security.selinux": b"unconfined_u:object_r:unlabeled_t:s0\0"}
    with open_image(images[name]) as img:
        fs = worker_fs(img)
        e, sizes = fs.stat("/a_directory/a_file")
        assert sizes == {"security.selinux": 37, "user.myxattr": 21}
        assert ExtXattrs(img, 0).read(e.inode) == {**selinux, "user.myxattr": b"My extended attribute"}
        assert fs.stat("/passwords.txt")[1] == {"security.selinux": 37}


@pytest.mark.parametrize("name", ["apfs.raw.gz", "hfsplus.raw.gz"])
def test_macos_xattrs_resource_fork_and_symlink(images, name):
    with open_image(images[name]) as img:
        fs = worker_fs(img)
        e, sizes = fs.stat("/a_directory/a_file")
        assert sizes == {"myxattr": len(b"My extended attribute")} and e.btime_ns is not None
        _, rsrc = fs.stat("/a_directory/a_resourcefork")
        assert rsrc == {"com.apple.ResourceFork": len(b"My resource fork\n")}
        link, _ = fs.stat("/a_link")
        assert link.kind == "symlink"
    if name.startswith("apfs"):
        assert e.mtime_ns % 10**9 != 0  # APFS keeps nanoseconds


@pytest.mark.parametrize("name", ["apfs.raw.gz", "hfsplus.raw.gz"])
def test_fsevents_written_by_macos(images, name, tmp_path, capsys):
    from analizator.casedb import CaseDB
    from analizator.plugins.standard.macos_fsevents import flag_names

    case = str(tmp_path / "c.noindex")
    assert main(["scan", images[name], "--case", case, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["artifacts"] == {"fsevents": 9}
    ev = {a["data"]["path"]: flag_names(a["data"]["flags"]) for a in CaseDB(f"{case}/case.db").artifacts("fsevent")
          if a["data"]["path"] != "/"}
    assert ev["/a_directory"] == ["DirectoryCreated", "IsDirectory"]
    assert ev["/a_directory/a_file"] == ["Created", "Modified", "ExtendedAttributeModified", "IsFile"]
    assert ev["/a_link"] == ["Created", "IsSymbolicLink"]
    assert ev["/passwords.txt"] == ["Created", "Modified", "IsFile"]


def test_e01_stored_md5_verifies(images, capsys):
    assert main(["hash", images["ext2.E01"]]) == 0
    out = capsys.readouterr().out
    assert "stored  md5=196066add11fb71c4c49cf1bb50d6d24 OK" in out


@pytest.fixture(scope="module")
def encrypted(tmp_path_factory):
    dst = tmp_path_factory.mktemp("enc") / "apfs_encrypted.dmg"
    dst.write_bytes(gzip.decompress((DATA / "apfs_encrypted.dmg.gz").read_bytes()))
    return str(dst)


def test_encrypted_apfs_unlock_through_worker(encrypted, tmp_path, monkeypatch, capsys):
    """FileVault-style encrypted APFS volume (dfvfs, password "apfs-TEST"); secret never in argv or audit."""
    import subprocess

    from analizator.unlock import SECRET_ENV

    seen: list = []
    real = subprocess.Popen

    def spy(cmd, *a, **kw):
        seen.append((list(cmd), dict(kw.get("env") or {})))
        return real(cmd, *a, **kw)

    monkeypatch.setattr(subprocess, "Popen", spy)
    monkeypatch.setenv("EVPW", "apfs-TEST")
    case = str(tmp_path / "c.noindex")
    assert main(["ls", encrypted, "--partition", "1", "-r", "--password-env", "EVPW"]) == 1  # no legal basis
    assert "legal-basis" in capsys.readouterr().err and not seen
    assert main(["scan", encrypted, "--partition", "1", "--case", case, "--password-env", "EVPW",
                 "--legal-basis", "test data", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["fs_type"] == "apfs"
    assert seen and all("apfs-TEST" not in " ".join(cmd) for cmd, _ in seen)
    fs_runs = [env for cmd, env in seen if "analizator.worker.tasks.fs" in cmd]
    assert fs_runs and all(env.get(SECRET_ENV) == "apfs-TEST" for env in fs_runs)
    assert all(SECRET_ENV not in env for cmd, env in seen if "analizator.worker.tasks.fs" not in cmd)
    audit = open(f"{case}/audit.jsonl").read()
    assert "apfs-TEST" not in audit and '"legal_basis": "test data"' in audit
    monkeypatch.setenv("EVPW", "wrong")
    assert main(["ls", encrypted, "--partition", "1", "--password-env", "EVPW", "--legal-basis", "x"]) == 1
    assert "unlock failed" in capsys.readouterr().err
    assert main(["ls", encrypted, "--partition", "1"]) == 1
    assert "encrypted and locked" in capsys.readouterr().err


def test_encrypted_apfs_content(encrypted, monkeypatch):
    from analizator.commands_fs import scan_partitions

    with open_image(encrypted) as img:
        part = scan_partitions(img).partitions[0]
        fs = WorkerFs(img, part, unlock=("password", "apfs-TEST"))
        assert hashlib.sha256(fs.read("/passwords.txt", 0, 4096)).hexdigest() == PASSWORDS_SHA256


@pytest.mark.parametrize("name", [n for n in IMAGES if n.endswith(".gz") and "raw" not in n])
def test_cli_hash_and_partitions_of_containers_match_parent_decoder(images, name, capsys):
    """`hash` and `partitions` of a container come from the worker and equal the in-process decoder."""
    with open_image(images[name]) as ref:
        want = hashlib.sha256(ref.read_at(0, ref.info().size)).hexdigest()
        want_parts = [(p.index, p.offset, p.length) for p in scan(ref).partitions]
    assert main(["hash", images[name], "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["sha256"] == want and out["format"] == sniff(images[name])
    assert main(["partitions", images[name], "--json"]) == 0
    got = json.loads(capsys.readouterr().out)["partitions"]
    assert [(p["index"], p["offset"], p["length"]) for p in got] == want_parts
