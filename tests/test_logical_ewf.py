"""Public EnCase specimens selected explicitly; no binary sample is bundled."""
import base64
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from analizator import isolated_logical_ewf
from analizator.contracts.types import Artifact
from analizator.ipc.messages import ReadRequest
from analizator.isolated_logical_ewf import IsolatedLogicalEwf
from analizator.worker.tasks import logical_ewf as worker


def test_worker_rejects_host_paths_out_of_range_indices_and_ranges():
    for params in (
        {"op": "tree", "segments": 257},
        {"op": "tree", "segments": 1, "path": "/tmp/outside"},
        {"op": "hash", "segments": 1, "entry": [False]},
        {"op": "read", "segments": 1, "entry": [0], "offset": 0, "length": (512 << 10) + 1},
    ):
        with pytest.raises(ValueError):
            worker.validate(params)


class SyntheticChannel:
    """Transport substitute only; the worker's real libewf parser is not mocked."""

    def __init__(self, handler, receive):
        self.handler, self.receive, self.artifacts = handler, receive, []

    def stat(self, index):
        return self.handler.stat(index)

    def read(self, offset, length, index):
        return self.handler(ReadRequest(0, offset, length, index))

    def artifact(self, item):
        if self.receive:
            self.receive(item)
        else:
            self.artifacts.append(item)


def process(module, limits, handler, params, sandbox, on_artifact):
    assert sandbox and module == worker.TASK
    worker.validate(params)
    channel = SyntheticChannel(handler, on_artifact)
    worker.process(channel, params)
    return SimpleNamespace(status="ok", errors=[], artifacts=channel.artifacts)


@pytest.fixture
def fixtures(monkeypatch):
    folder = os.environ.get("ANALIZATOR_EWFPROBE_FIXTURES")
    if folder is None:
        pytest.skip("set ANALIZATOR_EWFPROBE_FIXTURES to the pinned ewfprobe fixture directory")
    pytest.importorskip("pyewf")
    monkeypatch.setattr(isolated_logical_ewf, "run_worker", process)
    return Path(folder)


@pytest.mark.parametrize("filename", ["lx01-encase-imager-710.Lx01", "lx01-encase-imager-710-nocomp.Lx01"])
def test_real_lx01_streams_match_writer_manifest(fixtures, filename):
    manifest = json.loads((fixtures / "lx01-encase-imager-710.json").read_text())["entries"]
    with IsolatedLogicalEwf(str(fixtures / filename)) as evidence:
        names = {node.index: node.name for node in evidence.entries}
        actual = {"/".join(names[node.index[:i]] for i in range(1, len(node.index) + 1)): node
                  for node in evidence.entries}
        assert set(actual) == {row["path"] for row in manifest}
        for row in manifest:
            node = actual[row["path"]]
            if row["is_dir"]:
                assert node.storage not in ("stream", "empty_stream")
                with pytest.raises(ValueError, match="not a readable"):
                    evidence.read_at(node.index, 0, 1)
                continue
            assert node.size == row["size"]
            data = evidence.read_at(node.index, 0, node.size)
            digest = evidence.digest(node.index)
            assert digest.md5 == row["md5"] and digest.sha1 == row["sha1"]
            assert digest.sha256 == hashlib.sha256(data).hexdigest()
            assert evidence.read_at(node.index, max(0, node.size - 2), 4) == data[-2:]


def test_real_l01_tree_has_readable_hybrid_nodes_and_stream_bytes(fixtures):
    with IsolatedLogicalEwf(str(fixtures / "tracy-phone-2012-07-05-1640.L01")) as evidence:
        assert len(evidence.entries) == 9951
        readable = [n for n in evidence.entries if n.storage == "stream"]
        assert len(readable) == 9342 and sum(n.size for n in readable) == 7721860
        hybrid = next(n for n in readable if n.children)
        assert len(evidence.read_at(hybrid.index, 0, 16)) == min(hybrid.size, 16)
        assert not any(n.storage == "unavailable" for n in evidence.entries)


def test_lx01_truncated_terminal_fails_closed(fixtures, tmp_path):
    p = fixtures / "lx01-encase-imager-710.Lx01"
    truncated = tmp_path / p.name
    truncated.write_bytes(p.read_bytes()[:-64])
    with pytest.raises(ValueError, match="terminal marker"):
        IsolatedLogicalEwf(str(truncated))


def test_supervisor_does_not_accept_file_data_from_an_unexpected_message(fixtures, monkeypatch):
    p = fixtures / "lx01-encase-imager-710.Lx01"

    def forged(module, limits, handler, params, sandbox, on_artifact):
        if params["op"] == "read":
            return SimpleNamespace(status="ok", errors=[], artifacts=[
                Artifact(worker.TASK, "data", "/unexpected", None, {"data": base64.b64encode(b"A").decode()})
            ])
        return process(module, limits, handler, params, sandbox, on_artifact)

    monkeypatch.setattr(isolated_logical_ewf, "run_worker", forged)
    with IsolatedLogicalEwf(str(p)) as evidence:
        item = next(n for n in evidence.entries if n.storage == "stream")
        with pytest.raises(ValueError, match="unexpected"):
            evidence.read_at(item.index, 0, 1)


def test_cli_dispatches_list_read_and_hash_of_actual_stream(fixtures, capsys):
    from analizator.cli import main

    p = str(fixtures / "lx01-encase-imager-710.Lx01")
    assert main(["logical-ewf", "ls", p]) == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    key = next(row["id"] for row in rows if row["name"] == "one.bin")
    assert main(["logical-ewf", "read", p, "--entry", key]) == 0
    assert json.loads(capsys.readouterr().out) == {"offset": 0, "size": 1, "base64": "QQ=="}
    assert main(["logical-ewf", "hash", p, "--entry", key]) == 0
    assert json.loads(capsys.readouterr().out)["sha256"] == hashlib.sha256(b"A").hexdigest()


def test_segment_discovery_does_not_open_or_parse_evidence(tmp_path):
    from analizator.isolated_logical_ewf import _segment_paths

    first = tmp_path / "source.Lx01"
    next_part = tmp_path / "source.Lx02"
    wrong = tmp_path / "other.Lx03"
    for path in (first, next_part, wrong):
        path.write_bytes(b"not parsed by discovery")
    assert _segment_paths(first) == [first, next_part]
    with pytest.raises(ValueError, match="first"):
        _segment_paths(next_part)
