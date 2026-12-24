import hashlib
import io
import json
import sys
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from analizator.detect import clamav_lib
from analizator.rules import clamav
from analizator.rules import clamav_runtime as rt


def payload(base):
    root = base / "Payload/usr/local/clamav"
    for rel in ("lib/libclamav.12.dylib", "bin/freshclam", "etc/certs/clamav.crt"):
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"fixture")
        target.chmod(0o700)


def signed_package_layout(base):
    for kind, members in (
        ("programs", ("bin/freshclam", "etc/certs/clamav.crt")),
        ("libraries", ("lib/libclamav.12.1.0.dylib", "lib/libfreshclam.4.0.0.dylib", "lib/libclamav_rust.a")),
    ):
        root = base / f"{rt.TAG}.macos.universal-{kind}.pkg/Payload/usr/local/clamav"
        for rel in members:
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture")
            path.chmod(0o755)
        if kind == "libraries":
            (root / "lib/libclamav.12.dylib").symlink_to("libclamav.12.1.0.dylib")


def otool_listing(binary, *, library=False, second_dep="/usr/lib/libSystem.B.dylib"):
    result = []
    for arch, dep in (("x86_64", "/usr/lib/libSystem.B.dylib"), ("arm64", second_dep)):
        result.append(f"{binary} (architecture {arch}):")
        if library:
            result.append("\t@rpath/libclamav.12.dylib (compatibility version 12.0.0, current version 12.1.0)")
        result.append(f"\t{dep} (compatibility version 1.0.0, current version 1.0.0)")
    return "\n".join(result)


class PrivateClamAV(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.target = self.root / rt.TAG

    def test_universal_otool_headers_do_not_count_as_external_libraries(self):
        for name, library in (("freshclam", False), ("libclamav.12.1.0.dylib", True)):
            binary = self.root / "Application Support" / name
            rt._check_dependencies(binary, otool_listing(binary, library=library))
            output = otool_listing(binary, library=library, second_dep="/usr/local/clamav/lib/external.dylib")
            with self.assertRaisesRegex(RuntimeError, "requires non-private library /usr/local/"):
                rt._check_dependencies(binary, output)

    def test_invalid_otool_output_is_not_accepted(self):
        with self.assertRaisesRegex(RuntimeError, "No dependency rows"):
            rt._check_dependencies(self.root / "freshclam", "")

    def test_isolated_package(self):
        payload(self.target)
        with (patch.object(sys, "platform", "darwin"), patch.object(rt, "root", return_value=self.target),
              patch.object(rt, "_download") as download, patch.object(clamav.shutil, "which") as which):
            runtime = rt.ensure(lambda _: None)
            self.assertEqual(clamav_lib.find_library(), str(runtime.lib))
            self.assertEqual(clamav.freshclam_path(), str(runtime.updater))
            cfg = self.root / "freshclam.conf"
            clamav._freshclam_conf(cfg, self.root)
            self.assertIn(f"CVDCertsDirectory {runtime.certs}", cfg.read_text())
            runtime.lib.unlink()
            with self.assertRaises(clamav_lib.ClamAVUnavailable):
                clamav_lib.find_library()
            download.assert_not_called()
            which.assert_not_called()

    def test_wrong_digest(self):
        data = b"fixture"
        asset = {"name": rt.TAG + ".macos.universal.pkg", "size": len(data),
                 "digest": "sha256:" + hashlib.sha256(b"other").hexdigest()}
        meta = {"tag_name": rt.TAG, "assets": [asset]}
        with (patch.object(rt.urllib.request, "urlopen",
                           side_effect=[io.BytesIO(json.dumps(meta).encode()), io.BytesIO(data)]),
              self.assertRaisesRegex(RuntimeError, "checksum")):
            rt._download(self.root / "bad.pkg")

    def test_publish_only_after_package_checks(self):
        def command(*args):
            if "--expand-full" in args:
                signed_package_layout(Path(args[-1]))
            if args[0] == "/usr/bin/otool":
                binary = Path(args[-1])
                return otool_listing(binary, library=binary.suffix == ".dylib")
            if "--version" in args:
                return "ClamAV " + rt.VERSION
            return rt.VERSION

        with (patch.object(sys, "platform", "darwin"), patch.object(rt, "root", return_value=self.target),
              patch.object(rt, "_download", return_value="digest"),
              patch.object(rt, "_check", side_effect=RuntimeError("signature"))):
            with self.assertRaisesRegex(RuntimeError, "signature"):
                rt.ensure(lambda _: None)
            self.assertFalse(self.target.exists())
            with patch.object(rt, "_check", side_effect=command) as checked:
                self.assertTrue(rt.ensure(lambda _: None).updater.is_file())
                calls = [call.args for call in checked.call_args_list]
                self.assertEqual(len([c for c in calls if c[0] == "/usr/bin/install_name_tool"]), 3)
                original = next(i for i, c in enumerate(calls) if "--check-signature" in c)
                signed = next(i for i, c in enumerate(calls) if "--verify" in c)
                version = next(i for i, c in enumerate(calls) if "--version" in c)
                self.assertLess(original, signed)
                self.assertLess(signed, version)
                self.assertFalse((self.target / "lib/libclamav_rust.a").exists())
                self.assertEqual((self.target / "lib/libclamav.12.dylib").readlink(),
                                 Path("libclamav.12.1.0.dylib"))
                self.assertTrue((self.target / "source.json").is_file())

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

    def test_update_failure_before_extract(self):
        with (patch.object(sys, "platform", "darwin"), patch.object(rt, "root", return_value=self.target),
              patch.object(rt, "_download", side_effect=RuntimeError("checksum")),
              patch.object(rt, "_check") as run, self.assertRaises(RuntimeError)):
            rt.ensure(lambda _: None)
        run.assert_not_called()
        self.assertFalse(self.target.exists())
