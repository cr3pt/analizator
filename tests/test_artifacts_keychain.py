# FILE: tests/test_artifacts_keychain.py
import random
from pathlib import Path

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.macos_keychain import KEYCHAIN, KeychainError, parse, scan_keychain

DATA = (Path(__file__).parent / "data" / "login.keychain").read_bytes()


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]


def test_items_match_known_contents():
    path = "/Users/moxilo/Library/Keychains/login.keychain"
    errors: list[str] = []
    files = {path: DATA, "/Library/Keychains/System.keychain": b"kych" + bytes(4)}
    arts = list(scan_keychain(FakeFs(files), [FileEntry(p, 1, "file", len(d)) for p, d in files.items()], errors))
    pw = [a.data for a in arts if a.data["class"].endswith("password")]
    assert [(d["class"], d["label"], d["account"]) for d in pw] == [
        ("generic_password", "Secret Application", "moxilo"), ("generic_password", "Secret Note", ""),
        ("internet_password", "plaso.kiddaland.net", "MrMoreno"), ("internet_password", "imap.gmail.com", "moxilo")]
    note, web = pw[1], pw[2]
    assert note["item_type"] == "note" and note["description"] == "secure note"
    assert web["server"] == "plaso.kiddaland.net" and web["protocol"] == "http" and web["auth_type"] == "dflt"
    assert arts[0].timestamp_ns == 1390747949 * 10**9 and pw[0]["created_ns"] == 1390747908 * 10**9
    keys = [a.data for a in arts if a.data["class"] == "symmetric_key"]
    assert len(keys) == 4 and all(k["label"].startswith("hex:73736770") for k in keys)
    assert len(errors) == 1 and "System.keychain" in errors[0]
    assert all("data" not in a.data and "password" not in a.data for a in arts)


def test_paths():
    for p in ("/Users/a/Library/Keychains/login.keychain-db", "/Library/Keychains/System.keychain",
              "/private/var/root/Library/Keychains/x.keychain"):
        assert KEYCHAIN.match(p)
    for p in ("/Users/a/Library/Keychains/UUID/keychain-2.db", "/tmp/login.keychain"):
        assert not KEYCHAIN.match(p)


def test_mutations_only_raise_keychain_error():
    rng = random.Random(3)
    with pytest.raises(KeychainError):
        list(parse(b"kyce" + DATA[4:]))
    for _ in range(1500):
        data = bytearray(DATA)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            list(parse(bytes(data)))
        except KeychainError:
            pass
    for n in (0, 10, 30, 200, 5000):
        with pytest.raises(KeychainError):
            list(parse(DATA[:n]))
