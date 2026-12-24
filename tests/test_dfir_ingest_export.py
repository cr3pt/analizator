"""DFIR-09: independently anchored RAW acquisition, filesystem read and xattr export."""
import gzip
import hashlib
import json
import os
from pathlib import Path

import pytest

from analizator import commands_fs
from analizator.audit import verify
from analizator.cli import main
from analizator.partitions import scan
from analizator.worker import supervisor
from tests.test_export_ads import _loopback

# Independent references: sha256sum of the RAW fixture; debugfs 1.47.2 stat/dump/ea_get,
# then sha256sum of the external extracts. See docs/VALIDATION.md.
IMAGE_SHA = "d88dd5f6774526a94ad74e061c6a4245fef302e03c917277fb4043e30ed8b434"
FILE_SHA = "4a49638d0e1055fd9e4c17fef7fdf4d6ccf892b6d9c2f64164203c4bfb0ec92d"
XATTR_SHA = "020a20a87f957aa2015b220913eebe2518c266255d54ce47eb5026e0e6ecd43a"
SOURCE_FILE = "/a_directory/a_file"
SOURCE_ATTR = "user.myxattr"
INODE = 13


def _sha(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


@pytest.mark.integration
@pytest.mark.parametrize("native", [
    pytest.param(False, id="loopback"),
    pytest.param(True, id="sandbox", marks=pytest.mark.skipif(
        os.environ.get("ANALIZATOR_TEST_DFIR_SANDBOX") != "1",
        reason="requires a host with native worker isolation",
    )),
])
def test_known_raw_acquire_read_and_export(noindex_dir, capsys, monkeypatch, native):
    pytest.importorskip("pytsk3")
    source = noindex_dir / "reference.raw"
    image = noindex_dir / "copy.dd"
    case = noindex_dir / "case.noindex"
    fixture = Path(__file__).parent / "data" / "ext4.raw.gz"
    source.write_bytes(gzip.decompress(fixture.read_bytes()))
    source.chmod(0o400)

    if not native:
        # Same partition decoder and real filesystem worker task over a local wire-codec channel.
        # The test-only substitution is never used by the CLI in production.
        monkeypatch.setattr(commands_fs, "select_partition",
                            lambda img, index, **kw: commands_fs.resolve_partition(img, index, scan(img).partitions))
        monkeypatch.setattr(supervisor, "run_worker", _loopback)

    def cli(*args):
        rc = main([*map(str, args), "--json"])
        output = capsys.readouterr()
        assert rc == 0, output.err
        return output.out

    assert _sha(source) == IMAGE_SHA
    acquired = json.loads(cli("acquire", source, "--out", image, "--case", case))
    assert acquired["verified"] is True and acquired["digests"]["sha256"] == IMAGE_SHA
    assert acquired["read_status"] == "full_read_at_acquisition"
    assert _sha(source) == _sha(image) == IMAGE_SHA

    listed = [json.loads(row) for row in cli("ls", image, "--path", "/a_directory").splitlines()]
    entry, = [r for r in listed if r["path"] == SOURCE_FILE]
    assert entry["inode"] == INODE and entry["size"] == 53 and entry["allocated"]

    exported = json.loads(cli("export", image, "--case", case, "--path", SOURCE_FILE, "--include-xattrs"))
    out = case / exported["out"]
    manifest_path = out / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    owner, = [r for r in manifest["files"] if "xattr_name" not in r]
    attr, = [r for r in manifest["files"] if r.get("xattr_name") == SOURCE_ATTR]
    assert owner["path"] == SOURCE_FILE and owner["inode"] == INODE
    assert owner["error"] is None and _sha(out / owner["file"]) == owner["sha256"] == FILE_SHA
    assert attr["error"] is None and _sha(out / attr["file"]) == attr["sha256"] == XATTR_SHA
    assert attr["read_status"] == "complete" and attr["size"] == 21
    assert attr["source_entry"] == {"path": SOURCE_FILE, "inode": INODE}
    assert attr["source_record_seq"] == owner["seq"]
    assert manifest["source_view"]["image_path"] == str(image)
    assert manifest["source_view"]["partition_offset"] == 0

    inventory = json.loads(cli("evidence-status", "--case", case, "--check-paths"))
    registered, = inventory["evidence"]
    assert registered["verification"] == "verified_at_acquisition" and registered["sha256"] == IMAGE_SHA
    assert registered["path"] == str(image) and registered["availability"] == "path_present"
    assert registered["audit_line"] == 2 and inventory["content_rechecked"] is False
    audit_path = case / "audit.jsonl"
    events = [json.loads(line)["event"] for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert [ev["action"] for ev in events] == ["acquire_start", "acquire_done", "export_start", "export_done"]
    assert events[2]["target"] == str(image) and events[2]["sha256"] == IMAGE_SHA
    assert events[3]["sha256"] == _sha(manifest_path)
    assert verify(str(audit_path)).ok
    assert _sha(source) == _sha(image) == IMAGE_SHA
