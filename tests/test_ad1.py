import hashlib
import os
import struct
import zlib
from io import BytesIO
from pathlib import Path

import pytest

from analizator import isolated_ad1 as session
from analizator.contracts.types import Artifact
from analizator.imageio.ad1 import AD1
from analizator.ipc.frames import read_frame, write_frame
from analizator.ipc.messages import (
    WORKER_TO_PARENT,
    ArtifactMsg,
    Done,
    Hello,
    ProtocolError,
    ReadRequest,
    ReadResult,
    decode,
    encode,
)
from analizator.worker.supervisor import WorkerResult
from analizator.worker.tasks import ad1 as task


class Memory:
    name = "test.ad1"
    closed = False

    def __init__(self, data: bytes):
        self.data = data
        self.size = len(data)

    def pread(self, n: int, offset: int) -> bytes:
        assert 0 <= n <= 131072 and 0 <= offset <= self.size - n
        return self.data[offset : offset + n]

    def close(self) -> None:
        self.closed = True


def sample(last: bytes = zlib.compress(b"XYZ")) -> bytes:
    data = bytearray(512 + 92)
    struct.pack_into("<16s8xII8xI", data, 0, b"ADSEGMENTEDFILE", 1, 1, 512)
    struct.pack_into("<16sI4xI8xQI", data, 512, b"ADLOGICALIMAGE", 4, 65536, 92, 0)
    first = zlib.compress(b"A" * 65536)
    name = b"../label"
    start = 92 + 56 + len(name)
    middle = start + 32 + len(first)
    end = middle + len(last)
    data.extend(struct.pack("<5QII", 0, 0, end, start, 65539, 0, len(name)))
    data.extend(name + bytes(8))
    data.extend(struct.pack("<4Q", 2, start + 32, middle, end))
    return bytes(data) + first + last


def test_range():
    reader = AD1(Memory(sample()))
    assert reader.items[0].name == "../label"
    assert reader.read_at(92, 65534, 30) == b"AAXYZ"
    assert reader.read_at(92, 65539, 2) == b""
    with pytest.raises(ValueError):
        reader.read_at(92, -1, 1)
    with pytest.raises(ValueError):
        reader.read_at(92, 0, 4194305)


@pytest.mark.parametrize(
    "at,value",
    [
        (28, 2),
        (528, 3),
        (604, 92),
        (612, 999999),
        (648, 4097),
        (660, 1),
        (668, 3),
        (676, 0),
        (692, 999999),
    ],
)
def test_bad_structure(at, value):
    data = bytearray(sample())
    struct.pack_into("<I", data, at, value)
    with pytest.raises(ValueError):
        AD1(Memory(bytes(data)))


@pytest.mark.parametrize(
    "last",
    [
        b"bad",
        zlib.compress(b"XYZ")[:-1],
        zlib.compress(b"XYZ") + b"tail",
        zlib.compress(bytes(1000000)),
    ],
)
def test_bad_chunk(last):
    reader = AD1(Memory(sample(last)))
    assert reader.read_at(92, 0, 1) == b"A"
    with pytest.raises(ValueError):
        reader.read_at(92, 65536, 1)


def test_ftk_multi():
    path = os.environ.get("ANALIZATOR_TEST_AD1")
    if not path:
        pytest.skip("Set ANALIZATOR_TEST_AD1 to lean-multi-ntfs-c9.ad1")
    assert Path(path).stat().st_size == 35556
    data = Path(path).read_bytes()
    assert (
        hashlib.sha256(data).hexdigest()
        == "793d0a2e9e50c06ffab827de51db4a42d3bb22e22e4e4470484aa10b4a311415"
    )
    reader = AD1(Memory(data))
    assert len(reader.items) == 15
    assert sum(i.parent == 0 for i in reader.items) == 2
    files = {i.name: i for i in reader.items if i.kind != 5}
    assert len(files) == 9
    assert files["extra"].parent == files["readme.txt"].key
    assert files["to-delete.txt"].kind == 2
    # lean_manifest.txt from abrignoni/ewfprobe, before imaging.
    expected = {
        "pattern-100k.bin": (102400, "7e273ecc3a5e329add28f1a9220f3359cc9c3b21"),
        "second.txt": (15, "4ac0f5539be89bbedaae85edaf4e29c7e6badd7c"),
        "exact-64k.bin": (65536, "c72f261fdd29e101464103851a1098318e2ce2da"),
        "empty.bin": (0, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        "hidden.txt": (13, "c15cef0711ebb0136ebe443e74dc6900e62a6b57"),
        "readme.txt": (21, "f33c13f71befe11ce5f2f828b3a0ca5ecad9a811"),
        "readonly.txt": (16, "bd1fab7a2d65afc13d20451302ea70230e735fa4"),
    }
    for name, (size, digest) in expected.items():
        item = files[name]
        assert item.size == size
        raw = reader.read_at(item.key, 0, size)
        assert hashlib.sha1(raw, usedforsecurity=False).hexdigest() == digest
    for name in ("extra", "to-delete.txt"):
        item = files[name]
        assert len(reader.read_at(item.key, 0, item.size)) == item.size
    with pytest.raises(IsADirectoryError):
        reader.read_at(reader.items[0].key, 0, 10)


def test_invalid_middle_pointer():
    data = bytearray(sample())
    struct.pack_into("<Q", data, 684, 1)
    reader = AD1(Memory(bytes(data)))
    with pytest.raises(ValueError, match="bounds"):
        reader.read_at(92, 0, 1)


def test_short_read():
    blob = Memory(sample())
    blob.data = blob.data[:-1]
    reader = AD1(blob)
    with pytest.raises(ValueError, match="truncated"):
        reader.read_at(92, 65536, 1)


def _loopback(module, limits, on_read, *, params, sandbox, on_artifact=None):
    """Replay the single cached window of a tiny fixture through the real wire codec."""
    assert sandbox is True and module == task.TASK
    assert set(params) <= {"size", "op", "key", "offset", "length"}
    inp, out = BytesIO(), BytesIO()
    request = ReadRequest(1, 0, params["size"])
    write_frame(inp, encode(ReadResult(1, on_read(request))))
    inp.seek(0)
    assert task.main(inp, out, params) == 0
    out.seek(0)
    messages = []
    while (frame := read_frame(out)) is not None:
        messages.append(decode(frame, WORKER_TO_PARENT))
    assert isinstance(messages[0], Hello)
    assert messages[1] == request
    assert isinstance(messages[-1], Done)
    results = []
    for msg in messages[2:-1]:
        assert isinstance(msg, ArtifactMsg)
        if on_artifact:
            on_artifact(msg.artifact)
        else:
            results.append(msg.artifact)
    return WorkerResult("ok", tuple(results))


def test_session_ipc(tmp_path, monkeypatch):
    path = tmp_path / "synthetic.ad1"
    path.write_bytes(sample())
    monkeypatch.setattr(session, "run_worker", _loopback)
    with session.IsolatedAD1(str(path)) as image:
        assert image.items == (session.LogicalItem(92, 0, "../label", 0, 65539),)
        assert image.read_at(92, 65535, 99) == b"AXYZ"
        assert image.read_at(92, 65539, 1) == b""
        with pytest.raises(ValueError):
            image.read_at(92, 0, 524289)
        with pytest.raises(KeyError):
            image.read_at(88, 0, 1)
        monkeypatch.setattr(
            session,
            "run_worker",
            lambda *a, **kw: WorkerResult(
                "ok", (Artifact(task.TASK, "data", "/", None, {"bytes": "YQ=="}),)
            ),
        )
        with pytest.raises(ProtocolError):
            image.read_at(92, 0, 3)
    with pytest.raises(ValueError):
        image.read_at(92, 0, 1)


@pytest.mark.parametrize("failure", ["sandbox", "partial", "duplicate", "orphan", "count"])
def test_failed_tree_closes_blob(monkeypatch, failure):
    blob = Memory(sample())
    monkeypatch.setattr(session, "FileBlob", lambda _: blob)

    def invalid(*args, on_artifact, sandbox, **kwargs):
        assert sandbox
        if failure == "sandbox":
            return WorkerResult("sandbox")
        item = Artifact(
            task.TASK,
            "item",
            "/",
            None,
            {
                "key": 92,
                "parent": 55 if failure == "orphan" else 0,
                "kind": 0,
                "size": 65539,
                "name": "x",
            },
        )
        on_artifact(item)
        if failure == "duplicate":
            on_artifact(item)
        if failure == "count":
            on_artifact(Artifact(task.TASK, "total", "/", None, {"count": 2}))
        return WorkerResult("ok")

    monkeypatch.setattr(session, "run_worker", invalid)
    with pytest.raises((OSError, ProtocolError)):
        session.IsolatedAD1("synthetic.ad1")
    assert blob.closed


@pytest.mark.parametrize(
    "patch", [{"length": True}, {"offset": -1}, {"length": 524289}, {"path": "host"}]
)
def test_bad_request(patch):
    with pytest.raises(ValueError):
        task.validate({"op": "read", "size": 800, "key": 92, "offset": 0, "length": 1, **patch})


def _check_multi_session(path: str):
    with session.IsolatedAD1(path) as image:
        assert len(image.items) == 15
        by_name = {item.name: item for item in image.items}
        assert by_name["extra"].parent == by_name["readme.txt"].key
        key = by_name["pattern-100k.bin"].key
        hashes = image.hash_streams()
        assert len(hashes) == 9
        assert hashes[key].sha1 == "7e273ecc3a5e329add28f1a9220f3359cc9c3b21"
        assert hashes[by_name["exact-64k.bin"].key].md5 == "931c16b5fb19651e435e08b9db899364"
        assert hashes[by_name["empty.bin"].key].sha256 == hashlib.sha256(b"").hexdigest()
        assert hashes[by_name["extra"].key].size == 23
        assert hashes[by_name["to-delete.txt"].key].size == 37
        data = image.read_at(key, 0, 102400)
        assert hashes[key].sha256 == hashlib.sha256(data).hexdigest()
        assert (
            hashlib.sha1(data, usedforsecurity=False).hexdigest()
            == "7e273ecc3a5e329add28f1a9220f3359cc9c3b21"
        )
        assert image.read_at(key, 65530, 20) == data[65530:65550]


def test_multi_ipc(monkeypatch):
    path = os.environ.get("ANALIZATOR_TEST_AD1")
    if not path:
        pytest.skip("Set ANALIZATOR_TEST_AD1 to lean-multi-ntfs-c9.ad1")
    assert Path(path).stat().st_size == 35556
    assert (
        hashlib.sha256(Path(path).read_bytes()).hexdigest()
        == "793d0a2e9e50c06ffab827de51db4a42d3bb22e22e4e4470484aa10b4a311415"
    )
    monkeypatch.setattr(session, "run_worker", _loopback)
    _check_multi_session(path)


def test_multi_sandbox():
    path = os.environ.get("ANALIZATOR_TEST_AD1_SANDBOX")
    if not path:
        pytest.skip("Set ANALIZATOR_TEST_AD1_SANDBOX on a sandbox-capable host")
    _check_multi_session(path)


def test_hash_streams_one_worker(tmp_path, monkeypatch):
    path = tmp_path / "synthetic.ad1"
    path.write_bytes(sample())
    monkeypatch.setattr(session, "run_worker", _loopback)
    monkeypatch.setattr(task, "CHUNK", 4096)
    with session.IsolatedAD1(str(path)) as image:
        result = image.hash_streams()
        assert result[92].sha256 == hashlib.sha256(b"A" * 65536 + b"XYZ").hexdigest()
    with pytest.raises(ValueError):
        image.hash_streams()


@pytest.mark.parametrize(
    "failure", ["partial", "duplicate", "changed", "bad_hash", "bad_key", "timeout"]
)
def test_no_partial_hash_results(tmp_path, monkeypatch, failure):
    path = tmp_path / "synthetic.ad1"
    path.write_bytes(sample())
    monkeypatch.setattr(session, "run_worker", _loopback)

    def invalid(*args, on_artifact, sandbox, **kwargs):
        assert sandbox
        if failure == "partial":
            return WorkerResult("ok")
        data = dict(
            key=92,
            parent=0,
            kind=0,
            name="../label",
            size=65539,
            md5="0" * 32,
            sha1="1" * 40,
            sha256="2" * 64,
        )
        if failure == "changed":
            data["name"] = "other"
        if failure == "bad_hash":
            data["sha256"] = "z" * 64
        if failure == "bad_key":
            data["key"] = 93
        art = Artifact(task.TASK, "digest", "/", None, data)
        on_artifact(art)
        if failure == "duplicate":
            on_artifact(art)
        return WorkerResult("timeout" if failure == "timeout" else "ok")

    with session.IsolatedAD1(str(path)) as image:
        monkeypatch.setattr(session, "run_worker", invalid)
        with pytest.raises((ProtocolError, OSError)):
            image.hash_streams()


def test_ad1_case_job(tmp_path, monkeypatch, capsys):
    import json
    from contextlib import closing

    from analizator.audit import verify
    from analizator.cli import main
    from analizator.commands import Case
    from analizator.gui.jobs import ad1_job

    folder = tmp_path / "case.noindex"
    path = tmp_path / "synthetic.ad1"
    path.write_bytes(sample())
    args = list(ad1_job(str(folder), str(path), "Examiner").args)
    monkeypatch.setattr(session, "run_worker", _loopback)
    with closing(Case(str(folder), "Examiner", False)) as case:
        assert main(args) == 0
        assert main(args) == 0
        output = capsys.readouterr().out
        assert output.count("digest_scope=physical_segments ftk_logical_verification=not_performed") == 2
        (evidence,) = case.db.list_evidence()
        assert evidence["format"] == "ad1"
        assert evidence["sha256"] == hashlib.sha256(sample()).hexdigest()
        (row,) = case.db.artifacts("ad1_stream")
        assert row["source_path"] == "ad1://1/92"
        assert row["data"]["name"] == "../label"
        assert row["data"]["sha256"] == hashlib.sha256(b"A" * 65536 + b"XYZ").hexdigest()
        assert row["data"]["evidence_id"] == evidence["id"]
        log = folder / "audit.jsonl"
        events = [json.loads(line)["event"] for line in log.read_text().splitlines()]
        assert [e["action"] for e in events] == [
            "ad1_start",
            "ad1_added",
            "ad1_start",
            "ad1_duplicate",
        ]
        for event in (events[1], events[3]):
            assert event["details"]["digest_scope"] == "physical_segments"
            assert event["details"]["ftk_logical_verification"] == "not_performed"
        assert verify(str(log)).ok
        log.write_text("invalid\n")
        assert main(args) == 1
        assert len(case.db.list_evidence()) == 1


def test_ad1_failed_session(tmp_path, monkeypatch):
    from contextlib import closing

    from analizator.audit import verify
    from analizator.cli import main
    from analizator.commands import Case

    folder = tmp_path / "case.noindex"
    path = tmp_path / "sample.ad1"
    path.write_bytes(sample())
    monkeypatch.setattr(session, "run_worker", lambda *a, **kw: WorkerResult("sandbox"))
    with closing(Case(str(folder), "Examiner", False)) as case:
        assert main(["add-ad1", "--case", str(folder), str(path)]) == 1
        assert not case.db.list_evidence() and not case.db.artifacts()
        log = folder / "audit.jsonl"
        assert "ad1_failed" in log.read_text()
        assert verify(str(log)).ok


def test_ad1_atomic_rollback():
    from contextlib import closing

    from analizator.casedb import CaseDB
    from analizator.hashing import hash_chunks

    with closing(CaseDB(":memory:")) as db:
        items = [
            session.LogicalItem(1, 0, "folder", 5, 0),
            session.LogicalItem(2, 1, "child", 0, 1),
        ]
        with pytest.raises(ValueError):
            db.store_ad1("image", hash_chunks([sample()]), items, {})
        assert not db.list_evidence() and not db.artifacts()


def test_changed_segment_not_registered(tmp_path, monkeypatch):
    from contextlib import closing

    from analizator.cli import main
    from analizator.commands import Case

    folder = tmp_path / "case.noindex"
    path = tmp_path / "changed.ad1"
    path.write_bytes(sample())
    monkeypatch.setattr(session, "run_worker", _loopback)
    original = session.IsolatedAD1.container_digests

    def changed(image):
        result = original(image)
        with path.open("ab") as fh:
            fh.write(b"x")
        return result

    monkeypatch.setattr(session.IsolatedAD1, "container_digests", changed)
    with closing(Case(str(folder), "Examiner", False)) as case:
        assert main(["add-ad1", "--case", str(folder), str(path)]) == 1
        assert not case.db.list_evidence() and not case.db.artifacts()


def test_compare_saved_ad1_offline_and_report(tmp_path):
    import json
    from contextlib import closing

    from analizator.audit import verify
    from analizator.cli import main
    from analizator.commands import Case
    from analizator.detect.hashlist import HashDB
    from analizator.gui.jobs import match_ad1_job
    from analizator.hashing import hash_chunks

    folder = tmp_path / "offline.noindex"
    index = str(tmp_path / "labels.db")
    digest = hash_chunks([b"abc"])
    with closing(HashDB(index)) as db:
        db.import_lines("NSRL", "good", [digest.md5])
        db.import_lines("IOC", "bad", [digest.sha256 + " <label>"])
        db.import_lines("Review", "info", [digest.sha1])

    item = session.LogicalItem(11, 0, "test<script>", 0, 3)
    with closing(Case(str(folder), "Examiner", False)) as case:
        for i in (1, 2):
            case.db.store_ad1(
                str(tmp_path / f"offline-{i}.ad1"), hash_chunks([bytes(i)]), [item], {11: digest}
            )
        args = list(match_ad1_job(str(folder), 2, index, "Examiner").args)
        assert main(args) == 0
        hits = case.db.artifacts("ad1_hash_match")
        assert [h["data"]["disposition"] for h in hits] == ["bad", "info", "good"]
        assert all(h["source_path"] == "ad1://2/11" for h in hits)
        assert hits[0]["data"]["severity"] == "high"
        assert hits[0]["data"]["digest"] == digest.sha256
        case.db.tag("artifact", str(hits[0]["id"]), "reviewed")
        assert main(args) == 0
        assert case.db.artifacts("ad1_hash_match") == hits
        assert case.db.tags_for("artifact", str(hits[0]["id"])) == ["reviewed"]
        log = folder / "audit.jsonl"
        events = [json.loads(line)["event"] for line in log.read_text().splitlines()]
        assert [e["details"]["added"] for e in events if e["action"] == "ad1_compared"] == [3, 0]
        for fmt in ("html", "pdf"):
            out = tmp_path / f"report.{fmt}"
            assert (
                main(["report", "--case", str(folder), "--out", str(out), "--max-rows", "1"]) == 0
            )
            if fmt == "html":
                text = out.read_text()
                assert "AD1 hash matches (1 of 3)" in text and digest.sha256 in text
                assert "physical segment files" in text and "FTK Imager logical image checksum" in text
                assert "&lt;label&gt;" in text and "<script>" not in text
            else:
                assert out.read_bytes().startswith(b"%PDF")
        assert verify(str(log)).ok


def test_compare_saved_ad1_bad_database(tmp_path):
    from contextlib import closing

    from analizator.audit import verify
    from analizator.cli import main
    from analizator.commands import Case
    from analizator.hashing import hash_chunks

    folder = tmp_path / "case.noindex"
    index = tmp_path / "missing.db"
    with closing(Case(str(folder), "Examiner", False)) as case:
        case.db.store_ad1(
            "offline",
            hash_chunks([b"x"]),
            [session.LogicalItem(1, 0, "empty", 0, 0)],
            {1: hash_chunks([])},
        )
        args = ["match-ad1", "--case", str(folder), "--hashdb", str(index), "--evidence"]
        assert main(args + ["2"]) == 1
        assert main(args + ["1"]) == 1
        assert not index.exists() and not case.db.artifacts("ad1_hash_match")
        log = folder / "audit.jsonl"
        assert "ad1_compare_failed" in log.read_text() and verify(str(log)).ok


def _split_sample(folder, payload=192):
    data = sample()
    parts = []
    blocks = [data[i : i + payload] for i in range(512, len(data), payload)]
    for number, block in enumerate(blocks, 1):
        header = bytearray(data[:512])
        struct.pack_into("<IIQ", header, 24, number, len(blocks), 512 + payload)
        part = folder / f"case.ad{number}"
        part.write_bytes(header + block)
        parts.append(part)
    return parts


@pytest.mark.parametrize("payload", [53, 109, 172, 192, 260])
def test_segment_boundaries(tmp_path, monkeypatch, payload):
    parts = _split_sample(tmp_path, payload)
    raw = b"".join(p.read_bytes() for p in parts)
    monkeypatch.setattr(session, "run_worker", _loopback)
    with session.IsolatedAD1(str(parts[0])) as image:
        assert image.segment_sizes == [p.stat().st_size for p in parts]
        assert image.read_at(92, 65535, 4) == b"AXYZ"
        assert image.hash_streams()[92].sha256 == hashlib.sha256(b"A" * 65536 + b"XYZ").hexdigest()
        assert image.container_digests().sha256 == hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize(
    "failure", ["missing", "order", "count", "short", "signature", "link", "limit"]
)
def test_bad_segment_sets(tmp_path, monkeypatch, failure):
    parts = _split_sample(tmp_path, 109)

    def unexpected(*args, **kwargs):
        pytest.fail("invalid segment set sent to worker")

    monkeypatch.setattr(session, "run_worker", unexpected)
    if failure == "missing":
        parts[1].unlink()
    elif failure == "link":
        parts[1].unlink()
        try:
            parts[1].symlink_to(parts[0])
        except OSError:
            pytest.skip("symlinks unavailable")
    else:
        path = parts[0] if failure == "limit" else parts[1]
        data = bytearray(path.read_bytes())
        if failure == "short":
            data.pop()
        else:
            at, value = {
                "order": (24, 3),
                "count": (28, 2),
                "signature": (0, 0),
                "limit": (28, 129),
            }[failure]
            struct.pack_into("<I", data, at, value)
        path.write_bytes(data)
    match = rf"missing case\.ad2 \(part 2 of {len(parts)} declared" if failure == "missing" else None
    with pytest.raises((OSError, ValueError), match=match):
        session.IsolatedAD1(str(parts[0]))


def test_segment_replacement(tmp_path, monkeypatch):
    parts = _split_sample(tmp_path)
    monkeypatch.setattr(session, "run_worker", _loopback)
    with session.IsolatedAD1(str(parts[0])) as image:
        with parts[-1].open("ab") as out:
            out.write(b"changed")
        with pytest.raises(OSError, match="changed"):
            image.container_digests()


def _window_loopback(module, limits, on_read, *, params, sandbox, on_artifact=None):
    """Serve the real worker's window requests over framed in-memory IPC."""
    assert sandbox and module == task.TASK
    out = BytesIO()
    results = []

    def receive():
        frame = read_frame(out)
        assert frame is not None
        return decode(frame, WORKER_TO_PARENT)

    class Replies(BytesIO):
        cursor = 0

        def read(self, n=-1):
            if self.tell() == len(self.getvalue()):
                out.seek(self.cursor)
                message = receive()
                if isinstance(message, Hello):
                    message = receive()
                while isinstance(message, ArtifactMsg):
                    assert on_artifact
                    on_artifact(message.artifact)
                    message = receive()
                assert isinstance(message, ReadRequest)
                self.cursor = out.tell()
                self.seek(0)
                self.truncate()
                write_frame(self, encode(ReadResult(message.id, on_read(message))))
                self.seek(0)
            return super().read(n)

    inp = Replies()
    assert task.main(inp, out, params) == 0
    out.seek(inp.cursor)
    msg = receive()
    while isinstance(msg, ArtifactMsg):
        if on_artifact:
            on_artifact(msg.artifact)
        else:
            results.append(msg.artifact)
        msg = receive()
    assert isinstance(msg, Done)
    return WorkerResult("ok", tuple(results))


@pytest.mark.parametrize(
    ("env", "loopback"),
    [
        pytest.param("ANALIZATOR_TEST_AD1_SET", True, id="loopback"),
        pytest.param("ANALIZATOR_TEST_AD1_SET_SANDBOX", False, id="sandbox"),
    ],
)
def test_ftk_four_segments(tmp_path, monkeypatch, env, loopback):
    import json
    from contextlib import closing

    from analizator.audit import verify
    from analizator.cli import main
    from analizator.commands import Case

    path = os.environ.get(env)
    if not path:
        pytest.skip(f"Set {env} to lean-src-c0-1mb.ad1")
    expected = {
        "exact-64k.bin": "c72f261fdd29e101464103851a1098318e2ce2da",
        "café-ñ.txt": "e66dcf2d47fee24b92c18d3af4cc85bf4d27cad5",
        "noise-1100k.bin": "3ad75510e4f36da09ad93740e2962d0b99c34a18",
        "pattern-2300k.bin": "782e99f3ab876d89e56a3c9946683334b27729f4",
        "empty.bin": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "hidden.txt": "c15cef0711ebb0136ebe443e74dc6900e62a6b57",
        "readme.txt": "f33c13f71befe11ce5f2f828b3a0ca5ecad9a811",
        "readonly.txt": "bd1fab7a2d65afc13d20451302ea70230e735fa4",
    }
    sizes = [1048576] * 3 + [410936]
    total = "d4621edc4a890b31bce0a4c68dc8e1d05c4aff72831df2954a5d161d35588f87"
    physical = hashlib.sha256()
    for number, size in enumerate(sizes, 1):
        segment = Path(path).with_suffix(f".ad{number}")
        assert segment.stat().st_size == size
        physical.update(segment.read_bytes())
    assert physical.hexdigest() == total
    if loopback:
        monkeypatch.setattr(session, "run_worker", _window_loopback)
    with session.IsolatedAD1(path) as image:
        assert image.segment_sizes == sizes and len(image.items) == 11
        assert image.container_digests().sha256 == total
        item = next(i for i in image.items if i.name == "noise-1100k.bin")
        step = 512 << 10
        whole = b"".join(
            image.read_at(item.key, offset, min(step, item.size - offset))
            for offset in range(0, item.size, step)
        )
        assert len(whole) == item.size
        assert hashlib.sha1(whole, usedforsecurity=False).hexdigest() == expected[item.name]

        reads = []
        original_pread = session._Segments.pread

        def observe(segments, length, offset):
            reads.append((offset, length))
            return original_pread(segments, length, offset)

        with monkeypatch.context() as trace:
            # Records the physical range served by the parent; the native case still runs
            # the real worker, IPC and OS sandbox, without replacing the read implementation.
            trace.setattr(session._Segments, "pread", observe)
            assert image.read_at(item.key, 950_000, 100_000) == whole[950_000:1_050_000]
        # Cache windows can end exactly at a segment boundary. Require physical data
        # on both sides, not one IPC request straddling the boundary.
        for point in (sizes[0] - 1, sizes[0]):
            assert any(offset <= point < offset + length for offset, length in reads), reads
    folder = tmp_path / "case.noindex"
    with closing(Case(str(folder), "Examiner", False)) as case:
        assert main(["add-ad1", "--case", str(folder), path]) == 0
        (evidence,) = case.db.list_evidence()
        assert evidence["sha256"] == total and evidence["size"] == sum(sizes)
        assert {
            a["data"]["name"]: a["data"]["sha1"] for a in case.db.artifacts("ad1_stream")
        } == expected
        log = folder / "audit.jsonl"
        assert verify(str(log)).ok
        assert (
            json.loads(log.read_text().splitlines()[-1])["event"]["details"]["segment_sizes"]
            == sizes
        )


def test_worker_rechecks_segment_order(tmp_path):
    parts = _split_sample(tmp_path, 109)
    swapped = b"".join(parts[i].read_bytes() for i in (0, 2, 1))
    with pytest.raises(ValueError, match="segment header"):
        AD1(Memory(swapped))


def test_truncated_last_segment(tmp_path):
    parts = _split_sample(tmp_path)
    truncated = b"".join(p.read_bytes() for p in parts)[:-1]
    with pytest.raises(ValueError, match="chunk table"):
        AD1(Memory(truncated))


@pytest.mark.parametrize(
    ("env", "md5", "sha1", "loopback"),
    [
        pytest.param("ANALIZATOR_TEST_AD1", "430943c75fae0ff41334e4291cebf3f7",
                     "c44ff0a31e17decce8776e236fef973f840c4d95", True, id="single-loopback"),
        pytest.param("ANALIZATOR_TEST_AD1_SET", "b545d470bdbd48d48e35b1b8ba8f41e6",
                     "c7e3ba6af6bf6957bb27c253f26ff07e26868703", True, id="four-loopback"),
        pytest.param("ANALIZATOR_TEST_AD1_SET_SANDBOX", "b545d470bdbd48d48e35b1b8ba8f41e6",
                     "c7e3ba6af6bf6957bb27c253f26ff07e26868703", False, id="four-sandbox"),
    ],
)
def test_verify_ad1_ftk_against_reference(env, md5, sha1, loopback, monkeypatch, capsys, tmp_path):
    import json

    from analizator.cli import main

    path = os.environ.get(env)
    if not path:
        pytest.skip(f"Set {env} to the pinned AD1 reference and keep its FTK log beside it")
    log = Path(path + ".txt")
    if not log.is_file():
        pytest.skip("FTK reference log not supplied")
    if loopback:
        monkeypatch.setattr(session, "run_worker", _window_loopback)
    args = ["verify-ad1-ftk", path, "--ftk-log"]
    assert main([*args, str(log)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data == {"scope": "ftk_logical_image", "status": "match",
                    "calculated": {"md5": md5, "sha1": sha1}, "reference": {"md5": md5, "sha1": sha1}}

    unrelated = tmp_path / "different-log.txt"
    unrelated.write_text(f"[Computed Hashes]\nMD5 checksum: {'0' * 32}\nSHA1 checksum: {sha1}\n",
                         encoding="utf-16")
    assert main([*args, str(unrelated)]) == 3
    assert json.loads(capsys.readouterr().out)["status"] == "mismatch"


def test_ftk_reference_requires_both_logical_digests(tmp_path):
    from analizator.commands_case import _ftk_reference

    log = tmp_path / "ftk.txt"
    log.write_text(f"[Computed Hashes]\nMD5 checksum: {'0' * 32}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="both logical MD5 and SHA-1"):
        _ftk_reference(log)


def test_ftk_logical_digest_needs_supported_footer():
    with pytest.raises(ValueError, match="needs both footer blocks"):
        AD1(Memory(sample())).ftk_logical_digests()
