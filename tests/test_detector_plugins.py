"""Registry migrations must not invalidate established scan plan and checkpoint IDs."""
from importlib import import_module

import pytest

from analizator import commands_fs
from analizator.cli import build_parser
from analizator.plugins.registry import BUILTINS, BY_NAME, CLI_SPECS
from analizator.scan_scope import Scope, detector_group, mismatches
from analizator.worker.tasks.fs import DETECTORS, TaskParamsError, validate
from analizator.worker.tasks.fs_scan import scan_steps

CLI_ORDER = """
    signatures launchd quarantine tcc dsstore macho profiles btm system fsevents knowledgec biome unifiedlog
    browsers messages notes keychain spotlight authlog journal shellhistory cron trash mft usnjrnl logfile
    recyclebin pagefile ntfsindex webstorage mail apfsmeta evtx winactivity syslog logins packages minidump
    mysql ransomware iis apache nginx exchange postgresql redis ssh
""".split()
WORKER_ORDER = """
    signatures launchd quarantine quarantine tcc dsstore macho profiles btm system fsevents knowledgec
    biome unifiedlog browsers deep_browsers deep_formats messages notes keychain spotlight authlog journal mft usnjrnl logfile recyclebin
    pagefile ntfsindex webstorage mail apfsmeta winactivity evtx syslog logins packages minidump mysql ransomware
    iis apache nginx exchange postgresql redis ssh binids shellhistory trash clamav yara
""".split()


def test_builtin_registry_preserves_execution_and_cli_identity():
    assert len(BUILTINS) == len(BY_NAME)
    assert [spec.id for spec in CLI_SPECS] == CLI_ORDER
    assert [name for _, name in commands_fs.SCAN_DETECTORS] == CLI_ORDER
    args = build_parser().parse_args(["scan", "source.img", "--case", "case.noindex",
                                *(f"--no-{name}" for name in CLI_ORDER)])
    assert all(getattr(args, f"no_{name}") for name in CLI_ORDER)
    assert set(DETECTORS) == set(CLI_ORDER) | {"binids", "clamav", "yara", "deep_browsers", "deep_formats"}
    assert scan_steps(sorted(DETECTORS)) == WORKER_ORDER
    assert scan_steps(["cron", "shellhistory", "clamav", "macho", "yara", "binids"], "recognized") == [
        "macho_recognized", "binids_recognized", "shellhistory", "clamav_recognized", "yara_recognized",
    ]
    assert scan_steps(["cron"]) == ["cron"]


def test_installed_entrypoints_exist_but_example_and_parent_stages_stay_unregistered():
    for spec in BUILTINS:
        if spec.id in DETECTORS:
            assert spec.parser_module.startswith("analizator.")
            module = import_module(spec.parser_module)
            assert all(callable(getattr(module, name)) for name in spec.entrypoints)
        else:
            assert not spec.parser_module and not spec.entrypoints
    for name in ("example_log", "hashes", "evtx_rules"):
        with pytest.raises(TaskParamsError):
            validate({"op": "scan", "size": 1, "detectors": [name]})


def test_platforms_are_shared_and_filesystems_are_independent():
    assert BY_NAME["quarantine"].platforms == ("linux", "macos")
    assert set(BY_NAME["browsers"].platforms) == {"windows", "linux", "macos"}
    assert detector_group("macho_unrecognized") == "macos"
    assert detector_group("mft") == "filesystems"
    assert detector_group("evtx_rules") == "windows"
    # A parser for NTFS is useful even on a Linux evidence volume identified via OS files.
    assert mismatches(Scope("linux", "ntfs"), ["quarantine", "browsers", "mft", "apfsmeta"]) == [
        ("apfsmeta", "apfs"),
    ]

@pytest.mark.parametrize("name", ["iis", "apache", "nginx", "exchange", "mysql", "postgresql", "redis", "ssh"])
def test_server_detectors_have_dedicated_group(name):
    assert detector_group(name) == "servers"
