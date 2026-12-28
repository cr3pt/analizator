import os
import struct
import subprocess
import sys

import pytest

from analizator.plugins.custom import loads
from analizator.vm import guest, host, protocol

MANIFEST = b'{"schema":1,"id":"custom.vm-smoke","needles_hex":["746167","766d2d736d6f6b65"]}'


def frame(raw, sample):
    return struct.pack(">I", len(raw)) + raw + sample


def test_custom_guest_literal_or_and_excludes_manifest(monkeypatch):
    def no_scan(*args, **kwargs):
        pytest.fail("Custom passed untrusted data into Standard analysis")

    monkeypatch.setattr(guest, "scan", no_scan)
    monkeypatch.setattr(guest, "run_worker", no_scan)
    assert guest.respond(protocol.CUSTOM_TAG, frame(MANIFEST, b"record tag")) == b"1"
    assert guest.respond(protocol.CUSTOM_TAG, frame(MANIFEST, b"vm-smoke")) == b"1"
    assert guest.respond(protocol.CUSTOM_TAG, frame(MANIFEST, b"record no indicator")) == b"0"


@pytest.mark.parametrize("blob", [
    b"bad", struct.pack(">I", protocol.CUSTOM_MANIFEST_CAP + 1) + b"x",
    frame(MANIFEST, b""), frame(MANIFEST[:-1], b"evidence"), frame(b"{}", b"evidence"),
])
def test_custom_guest_refuses_invalid_request(blob):
    with pytest.raises(ValueError):
        guest.respond(protocol.CUSTOM_TAG, blob)


@pytest.mark.parametrize("runner", [host.exchange, host._pipe_exchange])
def test_custom_transport_one_byte_reply(runner):
    if os.name == "nt" and runner is host.exchange:
        pytest.skip("Windows uses anonymous pipe transport")
    child = """
import sys
from analizator.vm import guest, protocol as p
i, o = sys.stdin.buffer, sys.stdout.buffer
o.write(b'AVM1'); o.flush()
tag, frame = p.read_tagged_frame(i, (p.CUSTOM_TAG,), p.CUSTOM_FRAME_CAP)
raw = guest.respond(tag, frame)
o.write(p.header(p.CUSTOM_REPLY, len(raw)) + raw); o.flush()
"""
    with subprocess.Popen([sys.executable, "-c", child], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        assert runner(proc, b"a tag from a test", timeout=5, custom_wire=MANIFEST) == b"1"


@pytest.mark.parametrize("runner", [host.exchange, host._pipe_exchange])
@pytest.mark.parametrize("tag", [b"RSLT", b"CSTR"])
def test_custom_transport_does_not_accept_guest_text(runner, tag):
    if os.name == "nt" and runner is host.exchange:
        pytest.skip("Windows uses anonymous pipe transport")
    child = f"""
import sys
from analizator.vm import protocol as p
i, o = sys.stdin.buffer, sys.stdout.buffer
o.write(b'AVM1'); o.flush()
p.read_tagged_frame(i, (p.CUSTOM_TAG,), p.CUSTOM_FRAME_CAP)
o.write(p.header({tag!r}, 4) + b'text'); o.flush()
"""
    with subprocess.Popen([sys.executable, "-c", child], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        with pytest.raises(ValueError):
            runner(proc, b"test", timeout=5, custom_wire=MANIFEST)


def test_custom_marker_required_before_invoking_runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(host, "validate_root", lambda root: root)
    seen = []

    def analyse(*args, **kwargs):
        seen.append((args, kwargs))
        return True

    monkeypatch.setattr(host, "_analyse", analyse)
    spec = loads(MANIFEST)
    with pytest.raises(ValueError, match="offline VM"):
        host.analyse(b"test", tmp_path, custom=spec)
    assert not seen
    (tmp_path / host._CUSTOM_MARKER).write_bytes(host._CUSTOM_STAMP + b"tail")
    with pytest.raises(ValueError, match="offline VM"):
        host.require_custom(tmp_path)
    assert not seen
    (tmp_path / host._CUSTOM_MARKER).write_bytes(host._CUSTOM_STAMP)
    assert host.analyse(b"test", tmp_path, custom=spec) is True
    assert len(seen) == 1
