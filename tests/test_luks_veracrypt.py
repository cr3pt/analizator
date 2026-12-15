# FILE: tests/test_luks_veracrypt.py
"""LUKS1/LUKS2 and VeraCrypt/TrueCrypt (T-071): unlock in the worker, decrypted FAT through ls,
locked messages, scan artifacts; cryptsetup-made LUKS volumes (skipped without cryptsetup) and
cryptsetup's VeraCrypt/TrueCrypt test images when ANALIZATOR_TCRYPT_IMAGES is set."""
import gzip
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
from analizator.cli import main
from analizator.contracts.types import ImageInfo
from analizator.fs import luks, veracrypt
from tests.veracrypt_build import build

DATA = Path(__file__).parent / "data"
PW = "Haslo-Testowe-1"
TCRYPT = os.environ.get("ANALIZATOR_TCRYPT_IMAGES", "")
CRYPTSETUP = shutil.which("cryptsetup") or (Path("/usr/sbin/cryptsetup").exists() and "/usr/sbin/cryptsetup")


class Mem:
    def __init__(self, b: bytes) -> None:
        self.b = b

    def info(self) -> ImageInfo:
        return ImageInfo("<mem>", len(self.b), "raw", 512)

    def read_at(self, o: int, n: int) -> bytes:
        return self.b[o:o + n]


@pytest.fixture(scope="module")
def fat() -> bytes:
    return gzip.decompress((DATA / "fat12.raw.gz").read_bytes())


def _ls(img: Path, capsys: pytest.CaptureFixture[str], *extra: str) -> list[str]:
    capsys.readouterr()
    assert main(["ls", str(img), "-r", "--json", *extra]) == 0
    return [json.loads(x)["path"] for x in capsys.readouterr().out.splitlines() if x.strip()]


def test_veracrypt_secret_and_kdf() -> None:
    assert veracrypt.parse_secret(":pw") == (0, "pw")
    assert veracrypt.parse_secret("7:a:b") == (7, "a:b")
    for bad in ("pw", "x:pw", "1:", "1:" + "a" * 129):
        with pytest.raises(veracrypt.VeraCryptError):
            veracrypt.parse_secret(bad)


def test_veracrypt_normal_hidden_backup(fat: bytes) -> None:
    hidden = fat[:1 << 20]
    img = build(fat, PW, 1, hidden, "ukryte")
    u = veracrypt.unlock(Mem(img), f"1:{PW}")
    assert (u.which, u.kdf, u.offset) == ("normal", "pbkdf2-sha512", 131072)
    assert veracrypt.VeraCryptVolume(Mem(img), u).read_at(0, len(fat)) == fat
    h = veracrypt.unlock(Mem(img), "1:ukryte")
    assert h.which == "hidden" and veracrypt.VeraCryptVolume(Mem(img), h).read_at(100, 5000) == hidden[100:5100]
    broken = bytes(512) + img[512:]  # wiped primary header: the backup one opens the volume
    assert veracrypt.unlock(Mem(broken), f"1:{PW}").which == "backup"
    with pytest.raises(veracrypt.VeraCryptError, match="VeraCrypt volume is locked"):
        veracrypt.unlock(Mem(img), f"2:{PW}")


def test_cli_veracrypt(fat: bytes, tmp_path: Path, capsys: pytest.CaptureFixture[str],
                       monkeypatch: pytest.MonkeyPatch) -> None:
    img = tmp_path / "vc.hc"
    img.write_bytes(build(fat, PW, 1))
    monkeypatch.setenv("VCPW", PW)
    assert main(["ls", str(img), "--veracrypt", "--password-env", "VCPW"]) != 0  # no legal basis
    assert main(["ls", str(img), "--pim", "1", "--legal-basis", "t"]) != 0  # PIM without a password
    paths = _ls(img, capsys, "--veracrypt", "--pim", "1", "--password-env", "VCPW", "--legal-basis", "t")
    plain = tmp_path / "plain.raw"
    plain.write_bytes(fat)
    assert paths == _ls(plain, capsys)
    assert main(["ls", str(img)]) != 0  # no signature, no filesystem: nothing without --veracrypt


def _cryptsetup(img: Path, *args: str) -> None:
    subprocess.run([str(CRYPTSETUP), "reencrypt", "--encrypt", "-q", "--key-file", "-", "--force-offline-reencrypt",
                    "--reduce-device-size", "4M", *args, str(img)], input=PW.encode(), check=True,
                   capture_output=True)


LUKS_CASES = {
    "luks2-xts-argon2id": ("--type", "luks2", "--pbkdf", "argon2id", "--pbkdf-memory", "8192",
                           "--pbkdf-force-iterations", "4", "--luks2-metadata-size", "16k",
                           "--luks2-keyslots-size", "1M"),
    "luks2-cbc-plain64-4k": ("--type", "luks2", "--cipher", "aes-cbc-plain64", "--key-size", "256",
                             "--sector-size", "4096", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"),
}


@pytest.mark.skipif(not CRYPTSETUP, reason="cryptsetup not installed")
@pytest.mark.parametrize("case", sorted(LUKS_CASES))
def test_luks_cryptsetup(case: str, fat: bytes, tmp_path: Path, capsys: pytest.CaptureFixture[str],
                         monkeypatch: pytest.MonkeyPatch) -> None:
    img = tmp_path / f"{case}.img"
    # 4096-byte sectors: cryptsetup refuses them over a 512-byte FAT, so random bytes stand in for it
    plain = os.urandom(len(fat)) if "4k" in case else fat
    img.write_bytes(plain + bytes(4 << 20))
    _cryptsetup(img, *LUKS_CASES[case])
    raw = img.read_bytes()
    u = luks.unlock(Mem(raw), PW)
    assert luks.LuksVolume(Mem(raw), u).read_at(0, len(fat)) == plain
    assert luks.LuksVolume(Mem(raw), u).read_at(12345, 9000) == plain[12345:21345]
    with pytest.raises(luks.LuksError, match="wrong password"):
        luks.unlock(Mem(raw), PW + "x")
    capsys.readouterr()
    assert main(["ls", str(img)]) != 0
    assert "LUKS volume is locked" in capsys.readouterr().err
    if plain is fat:
        monkeypatch.setenv("LPW", PW)
        assert _ls(img, capsys, "--password-env", "LPW", "--legal-basis", "t")


def _essiv_encrypt(key: bytes, data: bytes) -> bytes:
    """Test-side AES-CBC-ESSIV:SHA256 encryption (dm-crypt layout), independent of fs/luks.py."""
    import hashlib
    import struct

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    salt = hashlib.sha256(key).digest()
    out = bytearray()
    for i in range(0, len(data), 512):
        e = Cipher(algorithms.AES(salt), modes.ECB()).encryptor()
        iv = e.update(struct.pack("<Q", i // 512) + bytes(8)) + e.finalize()
        c = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        out += c.update(data[i:i + 512]) + c.finalize()
    return bytes(out)


@pytest.mark.skipif(not CRYPTSETUP, reason="cryptsetup not installed")
def test_luks1_cryptsetup_header(fat: bytes, tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                 monkeypatch: pytest.MonkeyPatch) -> None:
    """LUKS1 re-encryption needs device-mapper: cryptsetup makes the header (keyslot, AF, digest), the
    test writes the payload; the master key is checked against cryptsetup's own dump."""
    img = tmp_path / "luks1.img"
    img.write_bytes(bytes(8 << 20))
    args = ["--type", "luks1", "--cipher", "aes-cbc-essiv:sha256", "--key-size", "256",
            "--pbkdf-force-iterations", "1000", "--key-file", "-", "-q"]
    subprocess.run([str(CRYPTSETUP), "luksFormat", *args, str(img)], input=PW.encode(), check=True)
    dump = subprocess.run([str(CRYPTSETUP), "luksDump", "--dump-volume-key", "-q", "--key-file", "-", str(img)],
                          input=PW, check=True, capture_output=True, text=True).stdout
    mk = bytes.fromhex("".join(dump.split("MK dump:")[1].split("\n\n")[0].split()))
    raw = bytearray(img.read_bytes())
    u = luks.unlock(Mem(bytes(raw)), PW)
    assert u.key == mk and u.version == 1 and u.offset == 4096 * 512
    raw[u.offset:u.offset + len(fat)] = _essiv_encrypt(mk, fat)
    img.write_bytes(bytes(raw))
    assert luks.LuksVolume(Mem(bytes(raw)), u).read_at(0, len(fat)) == fat
    monkeypatch.setenv("LPW", PW)
    assert _ls(img, capsys, "--password-env", "LPW", "--legal-basis", "t")


def test_luks_header_checks() -> None:
    head = bytearray(4096)
    head[:6] = luks.MAGIC
    head[7] = 2
    assert luks.detect(bytes(head)) == 2
    head[8:16] = (1 << 40).to_bytes(8, "big")  # absurd JSON area size
    with pytest.raises(luks.LuksError):
        luks.unlock(Mem(bytes(head) + bytes(1 << 20)), PW)
    with pytest.raises(luks.LuksError):
        luks.Cipher.parse("serpent-xts-plain64")
    with pytest.raises(luks.LuksError):
        luks.af_merge(bytes(32), 32, 4000, "sha256")


@pytest.mark.skipif(not TCRYPT, reason="ANALIZATOR_TCRYPT_IMAGES not set (scripts/fetch_tcrypt_samples.sh)")
@pytest.mark.parametrize(("name", "secret", "serial"), [
    ("vc_1-sha512-xts-aes", ":aaaaaaaaaaaa", "deadbabe"),
    ("vc_1-sha256-xts-aes", ":aaaaaaaaaaaa", "deadbabe"),
    ("vc_1-blake2s-xts-aes", ":aaaaaaaaaaaa", "deadbabe"),
    ("vc_1-argon2id-xts-aes", ":aaaaaaaaaaaa", "deadbabe"),
    ("vc_1-sha512-xts-aes-hidden", ":bbbbbbbbbbbb", "cafebabe"),
    ("vcpim_1_1234-sha256-xts-aes", "1234:cccccccccccccccccccc", "deadbabe"),
    ("vcpim_1_8-argon2id-xts-aes", "8:cccccccccccccccccccc", "deadbabe"),
    ("tc_5-sha512-xts-aes", ":aaaaaaaaaaaa", "deadbabe"),
    ("tc_4-sha512-xts-aes-hidden", ":bbbbbbbbbbbb", "cafebabe"),
    ("tc_3-sha512-xts-aes-hidden", ":bbbbbbbbbbbb", "cafebabe"),
])
def test_cryptsetup_tcrypt_images(name: str, secret: str, serial: str) -> None:
    img = Mem((Path(TCRYPT) / "tcrypt-images" / name).read_bytes())
    vol = veracrypt.VeraCryptVolume(img, veracrypt.unlock(img, secret))
    assert vol.read_at(39, 4)[::-1].hex() == serial  # FAT volume serial set by the test-image script
