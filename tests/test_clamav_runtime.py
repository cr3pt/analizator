import hashlib
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

import pytest

from analizator.detect import clamav_lib
from analizator.rules import clamav
from analizator.rules import clamav_runtime as rt


class VendorClamAV(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.target = self.root / "usr/local/clamav"
        expected = {}
        for rel in rt._FILES:
            path = self.target / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            data = rel.encode()
            path.write_bytes(data)
            path.chmod(0o755)
            expected[rel] = hashlib.sha256(data).hexdigest()
        for alias, target in rt._LINKS.items():
            (self.target / "lib" / alias).symlink_to(target)
        for obj, attr, value in ((sys, "platform", "darwin"), (rt, "root", lambda: self.target),
                                 (rt, "_FILES", expected),
                                 (rt, "_safe_metadata", lambda p, k: stat.S_IFMT(p.lstat().st_mode) == k)):
            stub = patch.object(obj, attr, value)
            stub.start()
            self.addCleanup(stub.stop)

    def test_uses_vendor_files_with_original_identity(self):
        before = {rel: (self.target / rel).read_bytes() for rel in rt._FILES}
        with patch.object(rt, "_check", return_value=f"ClamAV {rt.VERSION}") as check:
            runtime = rt.ensure(lambda _: None)
        self.assertEqual(clamav_lib.find_library(), str(runtime.lib))
        self.assertEqual(clamav.freshclam_path(), str(runtime.updater))
        cfg = self.root / "freshclam.conf"
        clamav._freshclam_conf(cfg, self.root)
        self.assertIn(f"CVDCertsDirectory {runtime.certs}", cfg.read_text())
        calls = [call.args for call in check.call_args_list]
        self.assertEqual(len(calls), 6)
        for call in calls:
            self.assertEqual(call[0], "/usr/bin/codesign")
            self.assertIn("--verify", call)
            self.assertEqual(call[-3], "--test-requirement")
            self.assertEqual(call[-2], f'=anchor apple generic and certificate leaf[subject.OU] = "{rt._TEAM}"')
        self.assertEqual(before, {rel: (self.target / rel).read_bytes() for rel in rt._FILES})

    def test_update_invokes_freshclam_with_its_own_config(self):
        staged = self.root / "Application Support" / "stage"
        staged.mkdir(parents=True)
        seen = []

        def command(argv, **kwargs):
            self.assertEqual(argv[0], str(self.target / "bin/freshclam"))
            self.assertIn(f"--datadir={staged}", argv)
            config, = [Path(arg.split("=", 1)[1]) for arg in argv if arg.startswith("--config-file=")]
            self.assertEqual(config.parent, staged.parent)
            self.assertIn(f"DatabaseDirectory {staged}", config.read_text())
            self.assertIn(f"CVDCertsDirectory {self.target / 'etc/certs'}", config.read_text())
            seen.append(config)
            return clamav.subprocess.CompletedProcess(argv, 0, "up to date", "")

        with patch.object(clamav.subprocess, "run", side_effect=command):
            self.assertEqual(clamav.run_freshclam(staged, None, lambda _: None), "up to date")
        self.assertEqual(len(seen), 1)
        self.assertFalse(seen[0].exists())

    def test_changed_binary_does_not_run_updater(self):
        (self.target / "lib/libfreshclam.4.0.0.dylib").write_bytes(b"changed")
        with patch.object(rt, "_check") as check, self.assertRaisesRegex(RuntimeError, "does not match"):
            rt.ensure(lambda _: None)
        check.assert_not_called()

    def test_changed_link_or_certificate_is_rejected(self):
        alias = self.target / "lib/libclamav.12.dylib"
        original = alias.readlink()
        alias.unlink()
        alias.symlink_to("/tmp/libclamav.12.1.0.dylib")
        with self.assertRaisesRegex(clamav_lib.ClamAVUnavailable, "unexpected library link"):
            clamav_lib.find_library()
        alias.unlink()
        alias.symlink_to(original)
        (self.target / "etc/certs/clamav.crt").write_bytes(b"different trusted root")
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            clamav_lib.certs_dir()

    def test_failed_macos_signature_check_does_not_run_updater(self):
        with patch.object(rt, "_check", side_effect=RuntimeError("signature rejected")) as check:
            with self.assertRaisesRegex(RuntimeError, "signature rejected"):
                rt.ensure(lambda _: None)
        self.assertEqual(check.call_count, 1)
        self.assertEqual(check.call_args.args[0], "/usr/bin/codesign")

    def test_missing_package_has_install_hint(self):
        with self.assertRaisesRegex(RuntimeError, "Install the original Cisco ClamAV"):
            rt.locate(self.target / "missing")

    def test_repair_only_staging(self):
        previous, stage = self.root / "previous", self.root / "stage"
        previous.mkdir()
        stage.mkdir()
        (previous / "daily.cvd").write_bytes(b"old")
        (previous / "daily.cvd.sign").write_bytes(b"old signature")
        (previous / "freshclam.dat").write_bytes(b"state")
        bad = RuntimeError(f"Broken or not a CVD file: {stage / 'daily.cvd'}")

        def update(*args, **kwargs):
            if not (stage / "daily.cvd").exists():
                self.assertFalse((stage / "daily.cvd.sign").exists())
                self.assertEqual((stage / "freshclam.dat").read_bytes(), b"state")
                (stage / "daily.cvd").write_bytes(b"new")
            return clamav.subprocess.CompletedProcess([], 0, "", "")

        with (patch.object(sys, "platform", "linux"), patch.object(clamav, "freshclam_path", return_value="/up"),
              patch.object(clamav, "find_library", return_value="/lib"),
              patch.object(clamav.subprocess, "run", side_effect=update) as run,
              patch.object(clamav, "check_in_worker", side_effect=[bad, bad]) as check):
            with self.assertRaisesRegex(RuntimeError, "Broken"):
                clamav.build_clamav(stage, previous, True, lambda _: None)
            self.assertEqual((run.call_count, check.call_count), (2, 2))
            self.assertEqual((previous / "daily.cvd").read_bytes(), b"old")
            self.assertEqual((previous / "daily.cvd.sign").read_bytes(), b"old signature")

    def test_sandbox_ca_metadata(self):
        from analizator.worker.sandbox_macos import profile

        policy = profile(2, n_meta=3)
        self.assertIn('(allow file-read-metadata (literal (param "META2")))', policy)
        self.assertNotIn('subpath (param "META', policy)
        self.assertNotIn("META3", policy)
        self.assertNotIn("(allow network", policy)



def test_vendor_runtime_rejects_writable_or_non_system_components():
    # Restore the real helper scope: this test is outside the patched fixture.
    for uid, mode, accepted in ((0, 0o755, True), (501, 0o755, False), (0, 0o775, False), (0, 0o757, False)):
        path = SimpleNamespace(lstat=lambda uid=uid, mode=mode: SimpleNamespace(st_uid=uid, st_mode=stat.S_IFDIR | mode))
        assert rt._safe_metadata(path, stat.S_IFDIR) is accepted


def test_permission_denial_does_not_trigger_database_redownload(tmp_path):
    previous, stage = tmp_path / "previous", tmp_path / "stage"
    previous.mkdir()
    stage.mkdir()
    for path in (previous, stage):
        (path / "daily.cld").write_bytes(b"unchanged")
    denied = RuntimeError(f"{stage / 'daily.cld'}: Broken or not a CVD file; Invalid CVD file path: "
                          "Operation not permitted (os error 1)")
    with (patch.object(sys, "platform", "linux"), patch.object(clamav, "run_freshclam") as freshclam,
          patch.object(clamav, "find_library", return_value="/lib"), patch.object(clamav, "certs_dir", return_value=None),
          patch.object(clamav, "check_in_worker", side_effect=denied) as check):
        try:
            clamav.build_clamav(stage, previous, True, lambda _: None)
        except RuntimeError as err:
            assert err is denied
        else:
            raise AssertionError("a permission denial must remain an error")
    assert freshclam.call_count == check.call_count == 1
    assert (previous / "daily.cld").read_bytes() == (stage / "daily.cld").read_bytes() == b"unchanged"


def test_installer_hint_only_when_vendor_updater_is_missing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rt, "root", lambda: tmp_path)
    updater = tmp_path / "bin" / "freshclam"
    updater.parent.mkdir()
    updater.touch()
    updater.chmod(0o644)
    rt.print_install_hint("analizator")
    out = capsys.readouterr().out
    assert "Nie znaleziono wymaganego ClamAV" in out
    assert f"clamav-{rt.VERSION}.macos.universal.pkg" in out
    assert rt.RELEASE in out
    assert "analizator rules update clamav" in out
    updater.chmod(0o755)
    rt.print_install_hint("analizator")
    assert not capsys.readouterr().out

@pytest.mark.parametrize(("tty", "answer", "installs"), [
    (True, "tak", True),
    (True, "", False),
    (True, "nie", False),
    (False, "tak", False),
])
def test_macos_package_install_requires_separate_consent(tmp_path, monkeypatch, tty, answer, installs):
    base = tmp_path / "clamav"
    monkeypatch.setattr(rt, "sys", SimpleNamespace(platform="darwin", stdin=SimpleNamespace(isatty=lambda: tty)))
    monkeypatch.setattr(rt.os, "geteuid", lambda: 501, raising=False)
    monkeypatch.setattr(rt, "root", lambda: base)
    monkeypatch.setattr(rt, "_install_target_missing", lambda path: path == base)
    calls = []
    observed = []

    def prompt(message):
        observed.append(message)
        return answer

    def install(package, path):
        assert package.parent.is_dir()
        assert package.name == rt._PACKAGE
        assert path == base
        calls.append(package)

    monkeypatch.setattr("builtins.input", prompt)
    monkeypatch.setattr(rt, "_install_package", install)
    rt.offer_install()
    assert bool(observed) == tty
    assert bool(calls) == installs
    if installs:
        assert not calls[0].parent.exists()


@pytest.mark.parametrize(("failure", "commands"), [
    ("size", ["curl"]),
    ("digest", ["curl"]),
    ("signature", ["curl", "pkgutil"]),
    ("gatekeeper", ["curl", "pkgutil", "spctl"]),
    ("target", ["curl", "pkgutil", "spctl"]),
    (None, ["curl", "pkgutil", "spctl", "sudo"]),
])
def test_vendor_package_checks_precede_sudo(tmp_path, monkeypatch, failure, commands):
    expected = b"pinned-package"
    package = tmp_path / rt._PACKAGE
    monkeypatch.setattr(rt, "_PACKAGE_SHA256", hashlib.sha256(expected).hexdigest())
    monkeypatch.setattr(rt, "_PACKAGE_SIZE", len(expected))
    monkeypatch.setattr(rt, "_install_target_missing", lambda _path: failure != "target")
    calls = []

    def run(args, *, check, **kwargs):
        assert check
        name = Path(args[0]).name
        calls.append(name)
        if name == "curl":
            assert args[1] == "--disable"
            assert args[-1] == rt._PACKAGE_URL and "=https" in args
            package.write_bytes({"size": b"", "digest": b"?" * len(expected)}.get(failure, expected))
        if (failure, name) in {("signature", "pkgutil"), ("gatekeeper", "spctl")}:
            raise subprocess.CalledProcessError(1, args)
        if name == "sudo":
            assert args == ("/usr/bin/sudo", "/usr/sbin/installer", "-pkg", str(package), "-target", "/")

    monkeypatch.setattr(rt.subprocess, "run", run)
    if failure:
        with pytest.raises((ValueError, subprocess.CalledProcessError)):
            rt._install_package(package, tmp_path / "target")
    else:
        rt._install_package(package, tmp_path / "target")
    assert calls == commands


def test_macos_install_never_replaces_existing_path(tmp_path):
    base = tmp_path / "clamav"
    base.mkdir()
    assert not rt._install_target_missing(base)
