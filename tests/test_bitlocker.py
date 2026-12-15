# FILE: tests/test_bitlocker.py
"""BitLocker (T-058): metadata, protectors, unlock (password, recovery key, .BEK, clear key), decrypted
NTFS through the worker; real Windows volumes from cryptsetup's test set when available."""
import configparser
import gzip
import hashlib
import json
import os
import random
import struct
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
from analizator.cli import main
from analizator.contracts.types import ImageInfo, Partition
from analizator.fs import bitlocker_volume as bv
from analizator.fs.bitlocker_keys import BitLockerError, parse_bek, recovery_key, unlock
from analizator.fs.bitlocker_meta import kind, read
from tests.bitlocker_build import build

DATA = Path(__file__).parent / "data"
PW = "Haslo-Testowe-1"
RK = "235818-357951-253979-013365-241120-245575-342914-591910"
REAL = os.environ.get("ANALIZATOR_BITLK_IMAGES", "")


class Mem:
    def __init__(self, b: bytes) -> None:
        self.b = b

    def info(self) -> ImageInfo:
        return ImageInfo("<mem>", len(self.b), "raw", 512)

    def read_at(self, o: int, n: int) -> bytes:
        return self.b[o:o + n]

    def close(self) -> None:
        pass


@pytest.fixture(scope="module")
def plain() -> bytes:
    return gzip.decompress((DATA / "ntfs.raw.gz").read_bytes())


@pytest.fixture(scope="module")
def vol(plain: bytes):
    return build(plain, {"password": PW, "recovery": RK, "bek": ""})


def test_recovery_key_forms() -> None:
    want = recovery_key(RK)
    assert len(want) == 16 and recovery_key(RK.replace("-", "")) == want == recovery_key(RK.replace("-", " "))
    for bad in ("1234", RK[:-1] + "1", RK.replace("235818", "235819")):
        with pytest.raises(BitLockerError):
            recovery_key(bad)


def test_metadata_and_identifiers(vol) -> None:
    src = Mem(vol.image)
    assert kind(vol.image[:512]) == "bitlocker" and kind(b"\0" * 512) is None
    info = read(src).info()
    assert (info["cipher"], info["key_bits"], info["volume_guid"], info["metadata_crc_ok"]) == (
        "aes-xts", 128, vol.volume_guid, True)
    assert [(p["type"], p["identifier"]) for p in info["protectors"]] == [
        ("password", vol.ids["password"]), ("recovery password", vol.ids["recovery"]),
        ("startup key", vol.ids["bek"])]
    assert info["description"] == "TEST E: 15/12/2026" and "salt" not in json.dumps(info)


def test_unlock_each_protector(vol, plain: bytes) -> None:
    src = Mem(vol.image)
    m = read(src)
    assert parse_bek(vol.bek)[0] == vol.ids["bek"]
    for k, secret, pid in (("password", PW, "password"), ("recovery", RK, "recovery"), ("bek", vol.bek.hex(), "bek")):
        keys = unlock(m, k, secret)
        assert (keys.protector, keys.validation) == (vol.ids[pid], "ok")
        v = bv.BitLockerVolume(src, m, keys)
        assert v.read_at(0, len(plain)) == plain and v.read_at(1000, 77) == plain[1000:1077]
    with pytest.raises(BitLockerError, match="wrong password"):
        unlock(m, "password", "nope")
    with pytest.raises(BitLockerError, match="no matching"):
        unlock(m, "recovery", RK, key_id=vol.ids["password"])
    with pytest.raises(BitLockerError, match="Identifier|no matching"):
        unlock(m, None, None)  # no clear key


def test_tampered_metadata_is_reported(vol) -> None:
    img = bytearray(vol.image)
    for off in read(Mem(vol.image)).fve_offsets:  # change the description in every copy, fix the CRC
        i = img.index("TEST E".encode("utf-16-le"), off)
        img[i:i + 2] = "X".encode("utf-16-le")
        size = struct.unpack_from("<H", img, off + 8)[0] << 4
        import zlib

        struct.pack_into("<I", img, off + size + 4, zlib.crc32(img[off:off + size]))
    m = read(Mem(bytes(img)))
    assert m.crc_ok and unlock(m, "password", PW).validation == "mismatch"


def test_elephant_batch_matches_single_sector() -> None:
    rnd = random.Random(7)
    data = bytes(rnd.getrandbits(8) for _ in range(4 * 512))
    keys = bytes(rnd.getrandbits(8) for _ in range(4 * 32))
    want = b""
    for i in range(4):
        w = list(struct.unpack("<128I", data[i * 512:(i + 1) * 512]))
        bv.diffuser_b_decrypt(w)
        bv.diffuser_a_decrypt(w)
        raw = struct.pack("<128I", *w)
        ks = keys[i * 32:(i + 1) * 32] * 16
        want += bytes(a ^ b for a, b in zip(raw, ks, strict=True))
    assert bv.elephant_decrypt(data, keys, 512) == want


def test_cli_bitlocker_and_ls(vol, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                              capsys: pytest.CaptureFixture[str]) -> None:
    img = tmp_path / "bl.raw"
    img.write_bytes(vol.image)
    bek = tmp_path / "key.BEK"
    bek.write_bytes(vol.bek)
    assert main(["bitlocker", str(img), "--json"]) == 0
    assert [p["identifier"] for p in json.loads(capsys.readouterr().out)["protectors"]] == list(vol.ids.values())
    assert main(["ls", str(img)]) != 0
    err = capsys.readouterr().err
    assert "locked" in err and vol.ids["recovery"] in err
    monkeypatch.setenv("RK", RK)
    assert main(["ls", str(img), "--recovery-key-env", "RK", "--json"]) == 1
    assert "legal-basis" in capsys.readouterr().err
    assert main(["ls", str(img), "--recovery-key-env", "RK", "--legal-basis", "test", "--key-id",
                 "{" + vol.ids["recovery"].upper() + "}", "--json"]) == 0
    out = capsys.readouterr()
    assert "/passwords.txt" in [json.loads(x)["path"] for x in out.out.splitlines()]
    assert vol.ids["recovery"] in out.err
    assert main(["ls", str(img), "--bek-file", str(bek), "--legal-basis", "test"]) == 0
    assert "startup key" in capsys.readouterr().err
    monkeypatch.setenv("RK", RK.replace("235818", "000000"))
    assert main(["ls", str(img), "--recovery-key-env", "RK", "--legal-basis", "test"]) != 0
    assert "wrong recovery password" in capsys.readouterr().err


def test_clear_key_and_scan_artifact(plain: bytes, tmp_path: Path) -> None:
    from analizator.fsbackend import WorkerFs
    from analizator.imageio.raw import RawImage

    built = build(plain, {"clear": ""})
    p = tmp_path / "clear.raw"
    p.write_bytes(built.image)
    img = RawImage(str(p))
    fs = WorkerFs(img, Partition(0, 0, img.info().size, "none", ""))
    arts: list = []
    fs.scan(["signatures"], arts.append)
    vols = [a for a in arts if a.kind == "bitlocker_volume"]
    assert vols and vols[0].data["unlocked_with"] == {"identifier": built.ids["clear"], "type": "clear key"}
    assert fs.fs_type.upper().startswith("NTFS") or "ntfs" in fs.fs_type.lower()


@pytest.mark.skipif(not REAL, reason="ANALIZATOR_BITLK_IMAGES not set (scripts/fetch_bitlocker_samples.sh)")
def test_cryptsetup_images() -> None:
    """Windows-made volumes: every cipher, To Go, 4K sectors, startup keys; SHA-256 of the decrypted
    device as cryptsetup's own test computes it."""
    base = Path(REAL) / "bitlk-images"
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.optionxform = str  # type: ignore[assignment,method-assign]
    cfg.read(base / "images.conf")
    for name in cfg.sections():
        c = cfg[name]
        src = Mem((base / f"{name}.img").read_bytes())
        m = read(src)
        secret = ("bek", (base / f"{c['SK_VMK_GUID'].upper()}.BEK").read_bytes().hex()) if c.get("SK_VMK_GUID") \
            else ("recovery", c["RP"]) if c.get("RP") else (None, None)
        keys = unlock(m, *secret)
        if c.get("SHA256SUM"):
            v = bv.BitLockerVolume(src, m, keys)
            h = hashlib.sha256()
            for o in range(0, len(src.b), 1 << 22):
                h.update(v.read_at(o, 1 << 22))
            assert h.hexdigest() == c["SHA256SUM"], name
        assert m.volume_guid == c["GUID"], name


@pytest.mark.skipif(not REAL, reason="ANALIZATOR_BITLK_IMAGES not set (scripts/fetch_bitlocker_samples.sh)")
def test_dfvfs_togo_windows7(tmp_path: Path) -> None:
    """dfvfs bdetogo.raw: Windows 7 To Go, AES-CBC + Elephant, FAT inside (password bde-TEST)."""
    pytest.importorskip("pytsk3")
    from analizator.fs.tsk import TskFileSystem

    src = Mem((Path(REAL) / "bdetogo.raw").read_bytes())
    m = read(src)
    assert (m.togo, m.cipher, m.crc_ok) == (True, "aes-cbc-elephant", False)
    keys = unlock(m, "password", "bde-TEST")
    assert keys.validation == "mismatch"  # Windows 7 metadata: libbde does not check it either
    fs = TskFileSystem(bv.BitLockerVolume(src, m, keys), Partition(0, 0, len(src.b), "none", ""))
    assert fs.read("/passwords.txt", 0, 19) == b"place,user,password"
