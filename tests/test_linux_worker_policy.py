"""Defensive checks of the Linux worker launch policy and compiled filter decisions."""
import struct
import sys
import unittest
from unittest.mock import Mock, patch

from analizator.worker import sandbox_linux as sl
from analizator.worker import supervisor
from analizator.worker.limits import Limits


def _decision(program: bytes, nr: int, arch: int, *args: int) -> int:
    data = struct.pack("=IIQ6Q", nr, arch, 0, *args, *([0] * (6 - len(args))))
    pc = acc = 0
    for _ in range(len(program) // 8):
        opcode, yes, no, value = struct.unpack_from("=HBBI", program, pc * 8)
        pc += 1
        if opcode == sl.BPF_LD_W_ABS:
            acc = struct.unpack_from("=I", data, value)[0]
        elif opcode == sl.BPF_JEQ_K:
            pc += yes if acc == value else no
        elif opcode == sl.BPF_JGE_K:
            pc += yes if acc >= value else no
        elif opcode == 0x45:
            pc += yes if acc & value else no
        elif opcode == sl.BPF_RET_K:
            return value
        else:
            raise AssertionError(opcode)
    raise AssertionError("unterminated filter")


class LinuxPolicy(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux credentials")
    def test_refuse_privileged_credentials_before_staging(self):
        for getter in ("getresuid", "getresgid"):
            for ids in ((0, 1000, 1000), (1000, 0, 1000), (1000, 1000, 0)):
                with patch.object(supervisor.os, getter, return_value=ids), patch.object(supervisor, "_workdir") as work:
                    for sandbox in (True, False):
                        for cap in (0, 1 << 20):
                            result = supervisor.run_worker("test", Limits(max_file_bytes=cap), Mock(), sandbox=sandbox)
                            self.assertEqual(result.status, "sandbox")
                            self.assertIn("unprivileged", result.detail)
                    work.assert_not_called()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux launch")
    def test_private_child_mask(self):
        with patch.object(supervisor.subprocess, "Popen") as start:
            supervisor._popen(["python"], {}, ".", Limits())
            self.assertEqual(start.call_args.kwargs["umask"], 0o077)

    def test_signal_and_mode_policy_independent_of_landlock(self):
        for machine, blocked in {
            "x86_64": (62, 200, 234, 129, 297, 424, 90, 91, 268, 452, 437, 85, 133, 259),
            "aarch64": (129, 130, 131, 138, 240, 424, 52, 53, 452, 437, 33),
        }.items():
            program = sl.seccomp_program(machine)
            arch = sl.ARCHES[machine][0]
            for nr in blocked:
                self.assertEqual(_decision(program, nr, arch), sl.SECCOMP_RET_KILL_PROCESS)

    def test_file_creation_modes(self):
        for machine, nr, prefix in (("x86_64", 2, (0,)), ("x86_64", 257, (0, 0)), ("aarch64", 56, (0, 0))):
            arch = sl.ARCHES[machine][0]
            with patch.object(sl, "_install_filter") as install:
                sl.apply_seccomp(machine)
            self.assertEqual(install.call_count, 2)
            program = install.call_args.args[0]
            # An ordinary read ignores the unused mode argument.
            self.assertEqual(_decision(program, nr, arch, *prefix, 0, 0xffff), sl.SECCOMP_RET_ALLOW)
            for flags in (0o100, 0o20000000):
                self.assertEqual(_decision(program, nr, arch, *prefix, flags, 0o600), sl.SECCOMP_RET_ALLOW)
                for mode in (0o2600, 0o4600):
                    self.assertEqual(_decision(program, nr, arch, *prefix, flags, mode), sl.SECCOMP_RET_KILL_PROCESS)
