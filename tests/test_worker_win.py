# FILE: tests/test_worker_win.py
"""Parser workers through the supervisor on Windows (T-012e3d): AppContainer + Job. win32 only."""
import json
import struct
import sys
import textwrap

import pytest

if sys.platform != "win32":
    pytest.skip("Windows-only (T-012e3d)", allow_module_level=True)

from analizator import cli
from analizator.worker.limits import Limits
from analizator.worker.supervisor import run_worker, sandbox_mode

HEAD = """
import os, socket, subprocess, sys
from analizator.ipc.frames import read_frame, write_frame
from analizator.ipc.messages import *
from analizator.contracts.types import Artifact

def say(out, msg):
    write_frame(out, encode(msg))

def attempt(fn):
    try:
        fn()
        return "ok"
    except BaseException as e:
        return type(e).__name__
"""


def go(tmp_path, name, body, on_read=lambda r: b""):
    (tmp_path / f"{name}.py").write_text(HEAD + textwrap.dedent(body))
    return run_worker(name, Limits(wall_seconds=60.0, cpu_seconds=30), on_read,
                      extra_pythonpath=[str(tmp_path)])


def test_roundtrip_in_appcontainer(tmp_path):
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        say(out, ReadRequest(1, 100, 4))
        reply = decode(read_frame(inp), PARENT_TO_WORKER)
        say(out, ArtifactMsg(Artifact("w", "k", "/p", 1, {"d": reply.data.decode()}, ())))
        say(out, Done(1))
        return 0
    """
    res = go(tmp_path, "w_ok", body, on_read=lambda r: b"ABCD")
    assert res.status == "ok", (res.detail, res.stderr_tail)
    assert res.artifacts[0].data == {"d": "ABCD"}


def test_worker_is_confined(tmp_path):
    secret = tmp_path.parent / "secret.bin"
    secret.write_bytes(b"evidence")
    body = f"""
    def main(inp, out):
        say(out, Hello("w", "1"))
        tmp = os.environ["ANALIZATOR_WORKER_TMP"]
        r = {{
            "tmp": attempt(lambda: open(os.path.join(tmp, "x"), "w").write("x")),
            "home": attempt(lambda: open(os.path.join(os.path.expanduser("~"), "pwn.txt"), "w")),
            "read": attempt(lambda: open({str(secret)!r}, "rb").read()),
            "net": attempt(lambda: socket.create_connection(("1.1.1.1", 53), timeout=3)),
            "child": attempt(lambda: subprocess.run([sys.executable, "-c", "0"], timeout=10)),
        }}
        say(out, ArtifactMsg(Artifact("w", "probe", "/", 0, r, ())))
        say(out, Done(1))
        return 0
    """
    res = go(tmp_path, "w_box", body)
    assert res.status == "ok", (res.detail, res.stderr_tail)
    r = res.artifacts[0].data
    assert r["tmp"] == "ok", r
    assert all(r[k] != "ok" for k in ("home", "read", "net", "child")), r


def test_unsafe_flag_refused_and_mode_named(tmp_path):
    with pytest.raises(RuntimeError, match="not available on Windows"):
        run_worker("x", Limits(), lambda r: b"", sandbox=False)
    assert sandbox_mode() == "appcontainer+job"


def _mbr_image(path):
    img = bytearray(4 << 20)
    img[446:462] = struct.pack("<B3sB3sII", 0, b"\0\0\0", 0x83, b"\0\0\0", 2048, 4096)
    img[510:512] = b"\x55\xaa"
    path.write_bytes(bytes(img))


def test_cli_partitions_and_hash_through_the_sandbox(tmp_path, capsys):
    img = tmp_path / "disk.raw"
    _mbr_image(img)
    assert cli.main(["partitions", str(img), "--json"]) == 0
    parts = json.loads(capsys.readouterr().out)
    assert parts, parts
    assert cli.main(["hash", str(img), "--json"]) == 0
    assert "sha256" in capsys.readouterr().out
    assert cli.main(["ls", str(img), "--unsafe-no-sandbox"]) == 1
    assert "not available on Windows" in capsys.readouterr().err
