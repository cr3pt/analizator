# FILE: tests/test_imageio_sparsebundle.py
import os
import plistlib
import shutil
import subprocess

import pytest

from analizator.imageio import SparseBundleImage, open_image, sniff


def bundle(root, data: bytes, band: int, skip: tuple[int, ...] = (), short: dict[int, int] | None = None) -> str:
    os.makedirs(root / "bands")
    (root / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleInfoDictionaryVersion": "6.0", "band-size": band, "bundle-backingstore-version": 1,
        "diskimage-bundle-type": "com.apple.diskimage.sparsebundle", "size": len(data)}))
    for n in range(0, (len(data) + band - 1) // band):
        part = data[n * band:(n + 1) * band]
        if n in skip or not part.strip(b"\x00"):
            continue
        (root / "bands" / format(n, "x")).write_bytes(part[:(short or {}).get(n, len(part))])
    return str(root)


def test_bands_missing_and_short_read_as_zeros(tmp_path):
    data = bytes((i * 7) % 256 for i in range(20 * 4096 + 100))
    path = bundle(tmp_path / "a.sparsebundle", data, 4096, skip=(3,), short={11: 1000})
    want = bytearray(data)
    want[3 * 4096:4 * 4096] = bytes(4096)
    want[11 * 4096 + 1000:12 * 4096] = bytes(4096 - 1000)
    assert sniff(path) == "sparsebundle"
    with open_image(path) as img:
        assert isinstance(img, SparseBundleImage) and img.info().size == len(data)
        assert img.read_at(0, len(data) + 50) == bytes(want)
        assert img.read_at(4096 * 3 - 5, 10) == bytes(want[4096 * 3 - 5:4096 * 3 + 5])
    assert os.path.exists(os.path.join(path, "bands", "10"))  # hex names: band 16 is "10"


def test_rejects_encrypted_and_invalid(tmp_path):
    path = bundle(tmp_path / "e.sparsebundle", b"x" * 100, 4096)
    (tmp_path / "e.sparsebundle" / "token").write_bytes(b"encrcdsa" + bytes(100))
    with pytest.raises(ValueError, match="encrypted"):
        SparseBundleImage(path)
    (tmp_path / "e.sparsebundle" / "token").write_bytes(b"")
    (tmp_path / "e.sparsebundle" / "Info.plist").write_bytes(plistlib.dumps({
        "diskimage-bundle-type": "com.apple.diskimage.sparsebundle", "size": 10, "band-size": 0}))
    with pytest.raises(ValueError, match="band-size"):
        SparseBundleImage(path)


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("mke2fs") is None, reason="e2fsprogs not installed")
def test_cli_lists_ext4_inside_sparsebundle(tmp_path, capsys):
    pytest.importorskip("pytsk3")
    from analizator.cli import main

    (tmp_path / "tree/x").mkdir(parents=True)
    (tmp_path / "tree/x/b.txt").write_text("in a bundle")
    raw = tmp_path / "fs.img"
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-F", "-d", str(tmp_path / "tree"), str(raw), "4M"],
                   check=True, capture_output=True)
    path = bundle(tmp_path / "d.sparsebundle", raw.read_bytes(), 1 << 20)
    assert main(["ls", path, "-r"]) == 0
    assert "/x/b.txt" in capsys.readouterr().out
