# FILE: tests/test_gate.py
"""Fail-closed evidence gate (SPEC 4.6 p.5): a host without a worker sandbox never opens evidence.
Windows has one since T-012e3d (AppContainer); a made-up "plan9" host stands in for the rest."""
import types

import pytest

from analizator import acquire, acquire_logical, cli, isolated
from analizator.worker import bootstrap, gate, supervisor
from analizator.worker.bootstrap import NO_SANDBOX_ENV
from analizator.worker.gate import SandboxUnavailable
from analizator.worker.limits import Limits

EVIDENCE_COMMANDS = [
    ["hash", "{img}"],
    ["partitions", "{img}"],
    ["ls", "{img}"],
    ["ls", "{img}", "--unsafe-no-sandbox"],
    ["scan", "{img}", "--case", "{case}", "--unsafe-no-sandbox"],
    ["timeline", "{img}"],
    ["search", "{img}", "--case", "{case}", "--text", "x"],
    ["recover", "{img}", "--case", "{case}"],
    ["carve", "{img}", "--case", "{case}"],
    ["acquire", "{img}", "--out", "{out}"],
    ["collect", "{dir}", "--out", "{out}"],
]


@pytest.fixture
def windows(monkeypatch):  # name kept from T-012e3a: an unsandboxed host
    monkeypatch.setattr(gate, "sys", types.SimpleNamespace(platform="plan9"))


@pytest.fixture
def img(tmp_path):
    p = tmp_path / "evidence.raw"
    p.write_bytes(b"\0" * 4096)
    return p


@pytest.mark.parametrize("plat,ok", [("linux", True), ("darwin", True), ("win32", True),
                                     ("cygwin", False), ("freebsd14", False)])
def test_platforms(plat, ok):
    assert gate.has_worker_sandbox(plat) is ok
    if ok:
        gate.require_worker_sandbox(plat)
    else:
        with pytest.raises(SandboxUnavailable, match="does not apply"):
            gate.require_worker_sandbox(plat)


def test_open_evidence_reads_nothing(windows, monkeypatch, img):
    monkeypatch.setattr(isolated, "sniff", lambda p: pytest.fail("evidence was read"))
    with pytest.raises(SandboxUnavailable, match="plan9"):
        isolated.open_evidence(str(img))
    with pytest.raises(SandboxUnavailable):
        isolated.open_evidence(str(img), sandbox=False)


def test_acquire_and_collect_refused(windows, tmp_path, img):
    with pytest.raises(SandboxUnavailable):
        acquire.acquire(str(img), str(tmp_path / "out.raw"))
    with pytest.raises(SandboxUnavailable):
        acquire_logical.collect(str(tmp_path), str(tmp_path.parent / "out.tar"))
    assert not (tmp_path / "out.raw").exists()


def test_run_worker_refused_even_unsandboxed(windows):
    with pytest.raises(SandboxUnavailable):
        supervisor.run_worker("x", Limits(), lambda r: b"", sandbox=False)


def test_bootstrap_ignores_unsafe_flag(windows, monkeypatch):
    monkeypatch.setenv(NO_SANDBOX_ENV, "1")
    with pytest.raises(SandboxUnavailable):
        bootstrap._sandbox()


@pytest.mark.parametrize("argv", EVIDENCE_COMMANDS, ids=lambda a: " ".join(a[:1] + a[2:]))
def test_cli_refuses(windows, noindex_dir, img, capsys, argv):
    src = noindex_dir / "src"
    src.mkdir()
    fill = {"img": str(img), "case": str(noindex_dir / "case.noindex"), "out": str(noindex_dir / "out.bin"), "dir": str(src)}
    assert cli.main([a.format(**fill) for a in argv]) == 1
    assert "evidence access refused on plan9" in capsys.readouterr().err
    assert not (noindex_dir / "out.bin").exists()


def test_windows_refuses_unsafe_no_sandbox():
    gate.refuse_unsandboxed_windows(True, "win32")
    gate.refuse_unsandboxed_windows(False, "linux")
    with pytest.raises(SandboxUnavailable, match="not available on Windows"):
        gate.refuse_unsandboxed_windows(False, "win32")
