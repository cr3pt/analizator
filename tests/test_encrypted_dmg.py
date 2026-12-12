# FILE: tests/test_encrypted_dmg.py
"""Encrypted DMG ("encrcdsa" v2, T-008b3): headers and keys written by hdiutil on macOS 27 (data
trimmed, tests/data/README.md), synthetic images for both key wrappings, hostile headers, worker path."""
import gzip
import hashlib
import hmac
import importlib.util
import json
import random
import struct
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from analizator.cli import main
from analizator.imageio import sniff
from analizator.imageio.blob import FileBlob
from analizator.imageio.encrypted_dmg import (
    AES_ALG,
    TDES_ALG,
    EncryptedDmgBlob,
    EncryptedDmgError,
    open_encrypted_dmg,
)

DATA = Path(__file__).parent / "data"
PASSWORD = "test-haslo"


def unpack(tmp_path, name):
    p = tmp_path / name[:-3]
    p.write_bytes(gzip.decompress((DATA / name).read_bytes()))
    return str(p)


@pytest.mark.parametrize("name", ["enc128_macos27.dmg.gz", "enc256_macos27.dmg.gz"])
def test_real_headers_and_keys(tmp_path, name):
    p = unpack(tmp_path, name)
    assert sniff(p) == "encrypted-dmg"
    blob = EncryptedDmgBlob(FileBlob(p), PASSWORD)
    assert blob.pread(2, 0) == b"\x78\x01"  # inner UDIF: first chunk is zlib (kept in the fixture)
    assert blob.pread(8, blob.size - 512) == b"koly\0\0\0\x04"  # UDIF trailer (kept)
    with pytest.raises(EncryptedDmgError, match="wrong password"):
        EncryptedDmgBlob(FileBlob(p), "zle-haslo")
    with pytest.raises(EncryptedDmgError, match="password is needed"):
        open_encrypted_dmg(FileBlob(p), None)


def _cbc(alg, key, iv, data):
    algo = TripleDES(key) if alg == TDES_ALG else algorithms.AES(key)
    return Cipher(algo, modes.CBC(iv)).encryptor().update(data)


def make_encrypted(raw: bytes, wrap_alg: int, bits: int = 128, iters: int = 1000, bs: int = 512) -> bytes:
    """encrcdsa v2 image in the layout hdiutil writes (one password key at 0x60)."""
    rng = random.Random(bits + wrap_alg)
    aes, hkey, salt = rng.randbytes(bits // 8), rng.randbytes(20), rng.randbytes(20)
    iv = rng.randbytes(8)
    plain = aes + hkey + b"CKIE\0"
    block = 8 if wrap_alg == TDES_ALG else 16
    pad = block - len(plain) % block
    derived = hashlib.pbkdf2_hmac("sha1", PASSWORD.encode(), salt, iters, 24)
    blob = _cbc(wrap_alg, derived, iv.ljust(block, b"\0"), plain + bytes([pad]) * pad)
    kd = bytearray(0x268)
    struct.pack_into(">4I", kd, 0, 103, 0, iters, len(salt))
    kd[16:36] = salt
    struct.pack_into(">I", kd, 48, len(iv))
    kd[52:60] = iv
    struct.pack_into(">5I", kd, 84, 192, wrap_alg, 7, 6, len(blob))
    kd[104:104 + len(blob)] = blob
    off = 0x1000
    h = bytearray(off)
    h[:8] = b"encrcdsa"
    struct.pack_into(">IIIIII", h, 8, 2, 16, 5, AES_ALG, bits, 0x5B)
    struct.pack_into(">IQQI", h, 0x34, bs, len(raw), off, 1)
    struct.pack_into(">IQQ", h, 0x4C, 1, 0x60, len(kd))
    h[0x60:0x60 + len(kd)] = kd
    out = bytearray(h)
    for n in range(0, -(-len(raw) // bs)):
        ivn = hmac.new(hkey, struct.pack(">I", n), hashlib.sha1).digest()[:16]
        out += _cbc(AES_ALG, aes, ivn, raw[n * bs:(n + 1) * bs].ljust(bs, b"\0"))
    return bytes(out)


@pytest.mark.parametrize("wrap_alg,bits", [(AES_ALG, 128), (AES_ALG, 256), (TDES_ALG, 128)])
def test_synthetic_round_trip(tmp_path, wrap_alg, bits):
    raw = bytes(range(256)) * 20 + b"tail"
    p = tmp_path / "s.dmg"
    p.write_bytes(make_encrypted(raw, wrap_alg, bits))
    with open_encrypted_dmg(FileBlob(str(p)), PASSWORD) as img:
        assert img.info().size == len(raw) and img.info().format == "encrypted-dmg"
        assert img.read_at(0, len(raw) + 100) == raw
        assert img.read_at(1000, 1100) == raw[1000:2100]


def test_hostile_headers_only_raise_value_errors(tmp_path):
    good = make_encrypted(bytes(4096), AES_ALG)
    rng = random.Random(3)
    for i in range(300):
        d = bytearray(good)
        for _ in range(rng.randint(1, 4)):
            d[rng.randrange(0x60 + 0x70)] = rng.randrange(256)
        p = tmp_path / f"h{i}.dmg"
        p.write_bytes(bytes(d))
        try:
            EncryptedDmgBlob(FileBlob(str(p)), PASSWORD).pread(4096, 0)
        except ValueError:
            pass
    d = bytearray(good)
    struct.pack_into(">I", d, 0x60 + 8, 1 << 30)  # PBKDF2 iteration count as a CPU bomb
    p = tmp_path / "iter.dmg"
    p.write_bytes(bytes(d))
    with pytest.raises(EncryptedDmgError, match="key derivation"):
        EncryptedDmgBlob(FileBlob(str(p)), PASSWORD)


@pytest.mark.integration
@pytest.mark.skipif(importlib.util.find_spec("pytsk3") is None, reason="pytsk3 not installed")
def test_cli_lists_files_through_the_worker(tmp_path, monkeypatch, capsys):
    fat = gzip.decompress((DATA / "fat12.raw.gz").read_bytes())
    p = tmp_path / "fat.dmg"
    p.write_bytes(make_encrypted(fat, AES_ALG, 256))
    monkeypatch.setenv("DMG_PW", PASSWORD)
    assert main(["ls", str(p), "-r", "--password-env", "DMG_PW", "--legal-basis", "test"]) == 0
    assert "/passwords.txt" in capsys.readouterr().out
    assert main(["ls", str(p), "-r"]) != 0
    assert "password is needed" in capsys.readouterr().err


def test_cli_hash_and_partitions_with_password(tmp_path, monkeypatch, capsys):
    fat = gzip.decompress((DATA / "fat12.raw.gz").read_bytes())
    p = tmp_path / "fat.dmg"
    p.write_bytes(make_encrypted(fat, AES_ALG))
    monkeypatch.setenv("DMG_PW", PASSWORD)
    pw = ["--password-env", "DMG_PW", "--legal-basis", "test"]
    case = str(tmp_path / "c.noindex")
    assert main(["hash", str(p), "--json", "--case", case, *pw]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["sha256"] == hashlib.sha256(fat).hexdigest() and out["format"] == "encrypted-dmg"
    audit = (Path(case) / "audit.jsonl").read_text()
    assert '"legal_basis": "test"' in audit and PASSWORD not in audit
    assert main(["partitions", str(p), "--json", *pw]) == 0
    assert json.loads(capsys.readouterr().out)["scheme"] is None
    assert main(["hash", str(p), "--password-env", "DMG_PW"]) != 0  # no legal basis
    assert "legal-basis" in capsys.readouterr().err
