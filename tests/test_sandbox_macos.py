# FILE: tests/test_sandbox_macos.py
"""T-038: Seatbelt for the parser worker. Profile checks run anywhere; enforcement only on macOS."""
import os
import subprocess
import sys
import textwrap

import pytest

from analizator.worker import sandbox_macos as sm
from analizator.worker.sandbox_linux import LandlockError

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
macos_only = pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt exists only on macOS")


def test_profile_denies_by_default_and_names_paths_only_as_parameters():
    text = sm.profile(3)
    assert text.splitlines()[1] == "(deny default)"
    assert '(param "READ2")' in text and '(param "READ3")' not in text and '(param "TMP")' in text
    for word in ("network", "process-fork", "process-exec", "mach-lookup", "iokit"):
        assert word not in text
    assert "(allow file-read-metadata)" not in text
    assert '(allow file-read-metadata (literal "/"))' in text
    assert "/Users" not in text and "/Volumes" not in text
    assert '"/opt"' not in text
    assert '(allow file-read-metadata (literal "/opt"))' in sm.profile(3, homebrew=True)
    for count in (-1, 0, sm.MAX_READ_PARAMS + 1):
        with pytest.raises(LandlockError):
            sm.profile(count)
    with pytest.raises(LandlockError):
        sm.profile(1, n_meta=sm.MAX_READ_PARAMS + 1)


@pytest.mark.parametrize("role", ["scratch", "read"])
def test_root_alias_is_rejected_before_loading_seatbelt(tmp_path, monkeypatch, role):
    if os.name != "posix":
        pytest.skip("POSIX root")
    alias = tmp_path / "alias"
    alias.symlink_to("/", target_is_directory=True)
    monkeypatch.setattr(sm.ctypes.util, "find_library", lambda _: pytest.fail("unexpected library lookup"))
    with pytest.raises(LandlockError, match="filesystem root"):
        if role == "scratch":
            sm.apply_sandbox(str(alias))
        else:
            sm.apply_sandbox(str(tmp_path), [str(alias)])


def test_darwin_bootstrap_propagates_seatbelt_failure(tmp_path, monkeypatch):
    from analizator.worker import bootstrap

    def reject(scratch, reads):
        assert scratch == str(tmp_path)
        assert reads == [str(tmp_path / "rules")]
        raise LandlockError("Seatbelt rejected policy")

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.delenv(bootstrap.NO_SANDBOX_ENV, raising=False)
    monkeypatch.setenv(bootstrap.TMP_ENV, str(tmp_path))
    monkeypatch.setenv(bootstrap.READ_ENV, str(tmp_path / "rules"))
    monkeypatch.setattr(sm, "apply_sandbox", reject)
    with pytest.raises(LandlockError, match="Seatbelt rejected policy"):
        bootstrap._sandbox()


def test_read_roots_are_resolved_directories(tmp_path):
    link = tmp_path / "link"
    link.symlink_to(tmp_path)
    assert sm._real_dirs([str(link), str(tmp_path), "relative", str(tmp_path / "missing")]) == \
        [os.path.realpath(tmp_path)]


def probe(tmp_path, code: str) -> subprocess.CompletedProcess[str]:
    """Run code in a fresh interpreter after the Seatbelt profile is applied."""
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    script = textwrap.dedent(f"""
        import os, sys
        from analizator.worker.sandbox_macos import apply_sandbox
        print(apply_sandbox({str(work)!r}), flush=True)
    """) + textwrap.dedent(code)
    return subprocess.run([sys.executable, "-P", "-c", script], cwd=str(work), capture_output=True,
                          text=True, timeout=60, env={**os.environ, "PYTHONPATH": SRC}, check=False)


@macos_only
def test_worker_uses_resolved_scratch_directory(tmp_path, monkeypatch):
    import tempfile

    from analizator.worker.supervisor import _workdir

    alias = tmp_path / "alias"
    alias.symlink_to(tmp_path, target_is_directory=True)
    monkeypatch.setattr(tempfile, "tempdir", str(alias))
    with _workdir(()) as (directory, _):
        assert directory == os.path.realpath(directory)
        assert os.path.dirname(directory) == str(tmp_path.resolve())
    assert not os.path.exists(directory)


@macos_only
def test_tmpdir_and_imports_allowed_everything_else_denied(tmp_path):
    outside = tmp_path / "outside.txt"
    secret = tmp_path / "evidence.dd"
    secret.write_bytes(b"EVIDENCE")
    res = probe(tmp_path, f"""
        open("inside.txt", "w").write("ok")
        assert os.stat("inside.txt").st_size == 2
        try:
            os.stat({str(secret)!r})
            print("STAT-ALLOWED")
        except (PermissionError, FileNotFoundError):
            pass
        import json, zoneinfo, sqlite3, zlib, bz2, lzma, plistlib  # stdlib, C extensions included
        zoneinfo.ZoneInfo("Europe/Warsaw")
        for target in ({str(outside)!r}, os.path.expanduser("~/analizator-sandbox-probe")):
            try:
                open(target, "a").close()
                print("WRITE-ALLOWED", target)
            except PermissionError:
                pass
        for target in ({str(secret)!r}, os.path.expanduser("~/Library/Preferences")):
            try:
                if os.path.isdir(target):
                    os.listdir(target)
                else:
                    open(target, "rb").read()
                print("READ-ALLOWED", target)
            except PermissionError:
                pass
        print("done")
    """)
    assert res.returncode == 0, res.stderr
    assert res.stdout.startswith("seatbelt") and res.stdout.rstrip().endswith("done"), res.stdout
    assert "ALLOWED" not in res.stdout, res.stdout
    assert not outside.exists() and (tmp_path / "work" / "inside.txt").read_text() == "ok"


@macos_only
def test_network_and_process_creation_denied(tmp_path):
    res = probe(tmp_path, """
        import socket, subprocess
        try:
            socket.create_connection(("127.0.0.1", 9), timeout=2)
            print("NET-ALLOWED")
        except PermissionError as exc:
            print("net", type(exc).__name__)
        try:
            subprocess.run(["/bin/echo", "x"], check=False)
            print("EXEC-ALLOWED")
        except PermissionError as exc:
            print("exec", type(exc).__name__)
        try:
            pid = os.fork()
            if pid == 0:
                os._exit(0)
            os.waitpid(pid, 0)
            print("FORK-ALLOWED")
        except PermissionError as exc:
            print("fork", type(exc).__name__)
        print("done")
    """)
    # ConnectionRefusedError (a closed port) and unrelated OS errors must fail.
    assert res.returncode == 0, (res.stdout, res.stderr)
    assert res.stdout.splitlines() == [
        "seatbelt", "net PermissionError", "exec PermissionError", "fork PermissionError", "done",
    ], (res.stdout, res.stderr)


@macos_only
def test_real_worker_parses_an_image_under_seatbelt(tmp_path, capsys):
    """End to end: `ls` on a container image through the sandboxed worker (fs + image tasks)."""
    import gzip
    from pathlib import Path

    pytest.importorskip("pytsk3")
    from analizator.cli import main

    img = tmp_path / "ext2.qcow2"
    img.write_bytes(gzip.decompress((Path(__file__).parent / "data" / "ext2.qcow2.gz").read_bytes()))
    assert main(["ls", str(img), "--json"]) == 0
    assert "passwords.txt" in capsys.readouterr().out


@pytest.mark.parametrize(("task", "params"), [
    ("clamav_check", {"db": "/case/rules"}),
    ("fs", {"op": "scan", "clamav": {"db": "/case/rules"}}),
    ("documents", {"tool": "clamav", "config": {"db": "/case/rules"}}),
])
def test_clamav_lookup_is_limited_to_a_read_root(task, params):
    from analizator.worker.bootstrap import _clamav_db

    module = f"analizator.worker.tasks.{task}"
    assert _clamav_db(module, params, ["/case/rules", "/some/certs"]) == "/case/rules"
    assert _clamav_db(module, params, ["/case", "/some/certs"]) is None
    assert _clamav_db("analizator.worker.tasks.other", params, ["/case/rules"]) is None


def test_clamav_metadata_is_only_for_exact_parents(tmp_path):
    base = tmp_path.resolve()
    stage = base / "Application Support/rules/.stage"
    certs = base / "vendor/etc/certs"
    unrelated = base / "other/rules"
    for path in (stage, certs, unrelated):
        path.mkdir(parents=True)
    (certs / "clamav.crt").write_bytes(b"fixture")

    extras = list(map(str, (stage, certs, unrelated)))
    meta = sm._metadata_parents(extras, extras, str(stage))
    assert str(stage.parent) in meta
    assert str(certs.parent) in meta
    assert str(unrelated.parent) not in meta
    assert "/" not in meta and not set(meta) & set(extras)
    assert str(unrelated.parent) not in sm._metadata_parents(extras, extras, str(unrelated.parent))
    policy = sm.profile(len(extras), n_meta=len(meta))
    for i, line in enumerate(line for line in policy.splitlines() if 'param "META' in line):
        assert line == f'(allow file-read-metadata (literal (param "META{i}")))'


@macos_only
def test_cvd_canonicalization_does_not_allow_reading_parent(tmp_path):
    base = tmp_path.resolve()
    rules = base / "Library/Application Support/analizator/rules"
    stage = rules / ".staging"
    stage.mkdir(parents=True)
    (stage / "daily.cvd").write_bytes(b"fixture")
    unrelated = rules / "outside.txt"
    unrelated.write_bytes(b"private")
    work = base / "scratch"
    work.mkdir()
    script = textwrap.dedent(f"""
        import ctypes
        import os
        from analizator.worker.sandbox_macos import apply_sandbox

        libc = ctypes.CDLL(None, use_errno=True)
        realpath = libc.realpath
        realpath.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        realpath.restype = ctypes.c_void_p
        output = ctypes.create_string_buffer(4096)
        stage = {str(stage)!r}
        assert apply_sandbox({str(work)!r}, [stage], lookup_dir=stage) == "seatbelt"
        assert realpath(os.fsencode(stage + "/daily.cvd"), output), ctypes.get_errno()
        assert open(output.value, "rb").read() == b"fixture"
        for operation, path in [(lambda p: open(p, "rb"), {str(unrelated)!r}),
                                (os.listdir, {str(rules)!r})]:
            try:
                operation(path)
            except PermissionError:
                pass
            else:
                raise AssertionError("unrelated directory data was readable")
    """)
    result = subprocess.run([sys.executable, "-P", "-c", script], cwd=str(work), capture_output=True,
                            text=True, timeout=60, env={**os.environ, "PYTHONPATH": SRC}, check=False)
    assert result.returncode == 0, result.stderr


def test_bootstrap_passes_only_the_clamav_database_as_lookup_dir(tmp_path, monkeypatch):
    from analizator.worker import bootstrap

    db, libs = str(tmp_path / "rules"), str(tmp_path / "lib")
    calls = []

    def capture(scratch, reads, **kwargs):
        calls.append((scratch, reads, kwargs))

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.delenv(bootstrap.NO_SANDBOX_ENV, raising=False)
    monkeypatch.setenv(bootstrap.TMP_ENV, str(tmp_path))
    monkeypatch.setenv(bootstrap.READ_ENV, os.pathsep.join((db, libs)))
    monkeypatch.setattr(sm, "apply_sandbox", capture)
    bootstrap._sandbox("analizator.worker.tasks.clamav_check", {"db": db, "lib": libs})
    bootstrap._sandbox("analizator.worker.tasks.documents", {"tool": "yara", "config": {"db": db}})
    assert calls == [(str(tmp_path), [db, libs], {"lookup_dir": db}), (str(tmp_path), [db, libs], {})]
