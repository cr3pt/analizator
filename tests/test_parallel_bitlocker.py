"""Recovery-protected synthetic NTFS: native sequential/parallel preliminary scan parity."""
import gzip
import hashlib
import json
import os
from contextlib import closing
from pathlib import Path
from threading import Barrier, Lock

import pytest

from analizator import commands_fs, known, parallel_digests
from analizator.cli import main
from analizator.detect.hashlist import HashDB
from analizator.imageio.ewf_writer import EwfWriter
from analizator.scan_resources import available_memory
from analizator.worker.digest_batch import CONTROL_FILE

pytestmark = pytest.mark.integration
NATIVE = os.environ.get("ANALIZATOR_TEST_PARALLEL_BITLOCKER") == "1"
SECRET_ENV = "ANALIZATOR_SYNTHETIC_BITLOCKER_KEY"
RECOVERY = "-".join(f"{n * 11:06d}" for n in range(1, 9))


@pytest.mark.skipif(not NATIVE, reason="requires native worker isolation")
@pytest.mark.parametrize("kind", ["raw", "E01"])
def test_parallel_preliminary_bitlocker(kind, noindex_dir, monkeypatch, capsys):
    pytest.importorskip("cryptography")
    pytest.importorskip("pytsk3")
    if kind == "E01":
        pytest.importorskip("pyewf")
    from tests.bitlocker_build import build

    # Only the test protector is accepted; no clear key is present in the fixture.
    ntfs = gzip.decompress((Path(__file__).parent / "data/ntfs_idx.raw.gz").read_bytes())
    volume = build(ntfs, {"recovery": RECOVERY})
    path = noindex_dir / f"locked.{kind}"
    if kind == "raw":
        path.write_bytes(volume.image)
    else:
        handle = EwfWriter(str(path), len(volume.image))
        handle.write(volume.image)
        handle.finish(hashlib.md5(volume.image, usedforsecurity=False).hexdigest(),
                      hashlib.sha1(volume.image, usedforsecurity=False).hexdigest())
    source_sha = hashlib.sha256(path.read_bytes()).digest()

    db = noindex_dir / "test-nsrl.db"
    with closing(HashDB(str(db))) as hashes:
        hashes.import_lines("test-nsrl", "good", [hashlib.sha256(b"1\n").hexdigest()])
        hashes.import_lines("test-ioc", "bad", [hashlib.sha256(b"2\n").hexdigest()])
    monkeypatch.setattr(known, "MAX_SIZE", 4 << 20)
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [("detect.signature", "signatures")])
    monkeypatch.setenv(SECRET_ENV, RECOVERY)
    args = ["scan", str(path), "--preliminary", "--hashdb", str(db), "--progress", "--json",
            "--recovery-key-env", SECRET_ENV, "--key-id", volume.ids["recovery"], "--legal-basis", "test"]
    baseline = None
    # The fixture has 47 files. Force several bounded batches and rendezvous
    # the first two real recipients before either starts hashing, so a report
    # from one busy worker and two idle ones cannot satisfy this regression.
    # The synthetic encrypted volume is smaller than the production size gate.
    monkeypatch.setattr(parallel_digests, "MIN_VOLUME", 1)
    monkeypatch.setattr(parallel_digests, "BATCH_ENTRIES", 12)
    gate, lock = Barrier(2, timeout=15), Lock()
    consumers = set()
    original = parallel_digests.FeedHandler.__call__

    def observe(handler, req):
        data = original(handler, req)
        if req.file == CONTROL_FILE and data:
            with lock:
                join = handler not in consumers and len(consumers) < 2
                consumers.add(handler)
            if join:
                gate.wait()
        return data

    monkeypatch.setattr(parallel_digests.FeedHandler, "__call__", observe)
    for workers in (1, 4):
        # The macOS CI host exposes three CPUs. Force only the test's worker plan
        # while leaving isolation, real decryption, limits and CLI untouched.
        lane_bytes = min(2 << 30, available_memory() * 4 // 5 // workers - (16 << 20))
        assert lane_bytes >= 256 << 20
        chosen = None if workers == 1 else parallel_digests.Plan(workers, lane_bytes)
        monkeypatch.setattr(parallel_digests, "plan", lambda *_, selected=chosen: selected)
        case = noindex_dir / f"{kind}-{workers}.noindex"
        code = main([*args, "--case", str(case)])
        output = capsys.readouterr()
        assert code == 0, output.err
        audit = (case / "audit.jsonl").read_text(encoding="utf-8")
        assert RECOVERY not in output.out + output.err + audit, "test key appeared in published output"
        assert ("hashes completed with 4 workers" in output.err) == (workers == 4)
        assert f"Identifier {{{volume.ids['recovery']}}}" in output.err
        result = json.loads(output.out)
        assert result["known_files"] == 1 and result["artifacts"]["hashes"] == 1
        if baseline is not None:
            assert result == baseline
        baseline = result
    assert len(consumers) >= 2

    # In parallel mode a wrong but syntactically valid key still fails closed.
    if kind == "E01":
        invalid = "-".join(f"{n * 11:06d}" for n in range(2, 10))
        monkeypatch.setenv(SECRET_ENV, invalid)
        case = noindex_dir / "rejected.noindex"
        assert main([*args, "--case", str(case)]) != 0
        output = capsys.readouterr()
        assert "wrong recovery password" in output.err
        assert "hashes completed" not in output.err and invalid not in output.out + output.err
    assert hashlib.sha256(path.read_bytes()).digest() == source_sha
