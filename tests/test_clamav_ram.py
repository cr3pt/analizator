import os
import sys
from unittest import TestCase, skipUnless
from unittest.mock import patch

from analizator.worker import clamav_ram as ram


class ScanWorkspace(TestCase):
    @skipUnless(sys.platform.startswith("linux"), "Linux tmpfs")
    def test_private_and_removed(self):
        with self.assertRaisesRegex(ValueError, "aborted"):
            with ram.workspace() as path:
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o700)
                self.assertEqual(os.stat(path).st_dev, os.stat("/dev/shm").st_dev)
                raise ValueError("aborted")
        self.assertFalse(os.path.exists(path))

    def test_no_disk_fallback(self):
        with patch.object(sys, "platform", "linux"), patch.object(ram, "_linux_root", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                with ram.workspace():
                    self.fail()

    def test_unverified_device_is_never_modified(self):
        bad = {"system-entities": [{"dev-entry": "/dev/disk12"}]}
        with patch.object(ram, "_plist", side_effect=[bad, {"images": []}]), patch.object(ram, "_run") as run:
            with self.assertRaises(RuntimeError):
                with ram._mac_volume():
                    self.fail()
            run.assert_not_called()

    def test_detach_on_abort(self):
        dev = "/dev/disk12"
        mount = "/Volumes/AZabcd"
        states = [{"system-entities": [{"dev-entry": dev}]},
                  {"DeviceNode": dev, "VolumeName": "AZabcd", "MountPoint": mount}]
        with (patch.object(ram, "_plist", side_effect=states), patch.object(ram, "_is_ram", return_value=True),
              patch.object(ram.secrets, "token_hex", return_value="abcd"),
              patch.object(os.path, "ismount", return_value=True), patch.object(ram, "_run") as run):
            with self.assertRaises(ValueError):
                with ram._mac_volume() as path:
                    self.assertEqual(path, mount)
                    raise ValueError
            run.assert_called_with(ram.HDI, "detach", dev)
