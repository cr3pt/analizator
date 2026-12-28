"""Third-party input supports bounded literals, not executable configuration."""

import json
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

from analizator import commands_fs, commands_vm, fsbackend
from analizator.contracts.types import FileEntry
from analizator.plugins import custom
from analizator.plugins.registry import BY_NAME, WORKER_IDS

SPEC = custom.CustomSpec("custom.test", (b"TRAINING",))
DATA = b"private synthetic evidence for TRAINING"
DOC = {"schema": 1, "id": "custom.test", "needles_hex": ["545241494e494e47"]}


@pytest.mark.parametrize("changes", [
    {"interpreter": "python"},
    {"output_path": "/tmp/file"},
    {"url": "https://example.test/"},
    {"schema": True},
    {"id": "macho"},
    {"id": "custom./wrong"},
    {"needles_hex": [""]},
    {"needles_hex": ["aa", "aa"]},
    {"needles_hex": ["aa" * 65]},
    {"needles_hex": ["not-hex"]},
    {"needles_hex": ["aabb%"]},
    {"needles_hex": ["aa "]},
    {"needles_hex": ["AA"]},
    {"needles_hex": ["aa"] * 17},
])
def test_manifest_rejects_non_declarative_or_invalid_fields(changes):
    with pytest.raises(ValueError, match="declarative JSON"):
        custom.loads(json.dumps({**DOC, **changes}).encode())


def test_manifest_validates_before_registry_or_file_use(tmp_path):
    assert custom.loads(custom.encode(SPEC)) == SPEC
    assert SPEC.id not in WORKER_IDS and SPEC.id not in BY_NAME
    with pytest.raises(ValueError):
        custom.loads(b'{"schema":1,"id":"custom.one","id":"custom.two","needles_hex":["01"]}')
    path = tmp_path / "rule.json"
    path.write_bytes(custom.encode(SPEC))
    assert custom.load_file(path) == SPEC
    script = tmp_path / "rule.py"
    script.write_bytes(custom.encode(SPEC))
    with pytest.raises(ValueError):
        custom.load_file(script)
    path.write_bytes(b" " * (custom.MAX_MANIFEST + 1))
    with pytest.raises(ValueError):
        custom.load_file(path)


def test_manifest_rejects_symlink_before_reading(tmp_path):
    target = tmp_path / "file.json"
    target.write_bytes(custom.encode(SPEC))
    link = tmp_path / "custom.json"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks not available on this test host")
    with pytest.raises(ValueError):
        custom.load_file(link)


def _args(tmp_path):
    image = tmp_path / "image.raw"
    image.write_bytes(DATA)
    manifest = tmp_path / "test.json"
    manifest.write_bytes(custom.encode(SPEC))
    return SimpleNamespace(image=str(image), path="/a", expect_sha256=None, custom_plugin=str(manifest),
                           archive_documents=False, case=None, attempt_id=None, volume=0, snapshot=None, shadow=None)


@pytest.mark.parametrize("change", [{"custom_plugin": ""}, {"archive_documents": True}, {"case": "some-case"}])
def test_custom_rejects_mixed_modes_before_runtime_and_evidence(tmp_path, monkeypatch, change):
    args = _args(tmp_path)
    for key, value in change.items():
        setattr(args, key, value)
    monkeypatch.setattr(commands_vm.host, "runtime", lambda: pytest.fail("Custom bypassed validation"))
    monkeypatch.setattr(commands_fs, "opened", lambda *_: pytest.fail("opened evidence"))
    with pytest.raises(ValueError):
        commands_vm.command(args)


def test_custom_requires_offline_vm_capability_before_opening_evidence(tmp_path, monkeypatch):
    args = _args(tmp_path)
    monkeypatch.setattr(commands_vm.host, "runtime", lambda: tmp_path)

    def unsupported(_root):
        raise ValueError("Custom VM support not installed")

    monkeypatch.setattr(commands_vm.host, "require_custom", unsupported, raising=False)
    monkeypatch.setattr(commands_fs, "opened", lambda *_: pytest.fail("opened evidence before VM check"))
    with pytest.raises(ValueError, match="not installed"):
        commands_vm.command(args)


@pytest.mark.parametrize("reply", [True, False, {"arbitrary": "not a permitted result"}])
def test_custom_sends_only_selected_file_to_vm_and_returns_boolean(tmp_path, monkeypatch, capsys, reply):
    args = _args(tmp_path)
    calls = []

    class Reader:
        def stat(self, path):
            assert path == "/a"
            return FileEntry(path, 1, "file", len(DATA)), {}

        def read(self, path, offset, size):
            assert path == "/a"
            return DATA[offset:offset + size]

    monkeypatch.setattr(fsbackend, "WorkerFs", Reader)
    monkeypatch.setattr(commands_vm.host, "runtime", lambda: tmp_path)
    monkeypatch.setattr(commands_vm.host, "require_custom", lambda root: calls.append(("ready", root)), raising=False)

    def evidence(_):
        calls.append(("evidence", Path(args.image)))
        return nullcontext((object(), Reader(), SimpleNamespace(index=3)))

    monkeypatch.setattr(commands_fs, "opened", evidence)

    def analyse(sample, root, *, custom):
        assert sample == DATA and root == tmp_path and custom == SPEC
        return reply

    monkeypatch.setattr(commands_vm.host, "analyse", analyse)
    if type(reply) is bool:
        assert commands_vm.command(args) == 0
        assert json.loads(capsys.readouterr().out) == {"matched": reply}
    else:
        with pytest.raises(ValueError, match="invalid Custom VM result"):
            commands_vm.command(args)
        assert not capsys.readouterr().out
    assert calls == [("ready", tmp_path), ("evidence", Path(args.image))]
