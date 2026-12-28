"""Built-in scan plugin descriptors: parsed as data; implemented in the isolated worker.

Only this installed registry supplies entry points. Never discover Python from evidence,
a case directory, the current working directory, or the repository's example plugins/.
"""

from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

WINDOWS: Final = ("windows",)
MACOS: Final = ("macos",)
LINUX: Final = ("linux",)
UNIX: Final = ("linux", "macos")
ALL_PLATFORMS: Final = ("windows", "linux", "macos")

Strategy = Literal["simple", "shell", "trash", "clamav", "yara", "parent"]
Pool = Literal["none", "sparse", "files", "engine"]


@dataclass(frozen=True, slots=True)
class DetectorSpec:
    id: str
    artifact_modules: tuple[str, ...]
    parser_module: str = ""
    entrypoints: tuple[str, ...] = ()
    strategy: Strategy = "simple"
    group: str = "common"
    platforms: tuple[str, ...] = ALL_PLATFORMS
    filesystem: str | None = None
    default: bool = True
    help: str | None = None
    priority: bool = False
    pool: Pool = "none"
    fixed_paths: bool = False
    activity: bool = False
    mft_context: bool = False
    worker_before: str | None = None
    candidate: str | None = None


# Historical CLI/checkpoint identities and order. The worker's simple pass runs
# winactivity before EVTX and coalesces the shell/cron work in its tail.
BUILTINS: Final[tuple[DetectorSpec, ...]] = (
    DetectorSpec(
        "signatures",
        ("detect.signature",),
        "analizator.detect.signatures",
        ("scan_signatures",),
        priority=True,
        pool="engine",
        activity=True,
    ),
    DetectorSpec(
        "launchd",
        ("detect.launchd",),
        "analizator.detect.persistence_launchd",
        ("scan_launchd",),
        group="macos",
        platforms=MACOS,
    ),
    DetectorSpec(
        "quarantine",
        ("macos.quarantine", "linux.origin"),
        "analizator.artifacts.macos_quarantine",
        ("scan_events_db", "scan_xattrs"),
        group="unix",
        platforms=UNIX,
        help="skip quarantine xattrs and events DB",
    ),
    DetectorSpec(
        "tcc",
        ("macos.tcc",),
        "analizator.artifacts.macos_tcc",
        ("scan_tcc",),
        group="macos",
        platforms=MACOS,
        help="skip TCC.db privacy permissions",
        pool="sparse",
        fixed_paths=True,
    ),
    DetectorSpec(
        "dsstore",
        ("macos.dsstore",),
        "analizator.artifacts.macos_dsstore",
        ("scan_dsstore",),
        group="macos",
        platforms=MACOS,
        help="skip Finder .DS_Store file names",
        pool="sparse",
    ),
    DetectorSpec(
        "macho",
        ("detect.macho",),
        "analizator.detect.macho_scan",
        ("scan_macho",),
        group="macos",
        platforms=MACOS,
        help="skip Mach-O code-signing checks",
        priority=True,
        pool="files",
        activity=True,
    ),
    DetectorSpec(
        "profiles",
        ("macos.profiles",),
        "analizator.artifacts.macos_profiles",
        ("scan_profiles",),
        group="macos",
        platforms=MACOS,
        help="skip configuration profiles / MDM",
        pool="sparse",
    ),
    DetectorSpec(
        "btm",
        ("macos.btm",),
        "analizator.artifacts.macos_btm",
        ("scan_btm",),
        group="macos",
        platforms=MACOS,
        help="skip login/background items and Recent Items",
        pool="sparse",
    ),
    DetectorSpec(
        "system",
        ("macos.system",),
        "analizator.artifacts.macos_system",
        ("scan_system",),
        group="macos",
        platforms=MACOS,
        help="skip install history and loginwindow/firewall",
    ),
    DetectorSpec(
        "fsevents",
        ("macos.fsevents",),
        "analizator.artifacts.macos_fsevents",
        ("scan_fsevents",),
        group="macos",
        platforms=MACOS,
        help="skip .fseventsd records (can be millions)",
    ),
    DetectorSpec(
        "knowledgec",
        ("macos.knowledgec",),
        "analizator.artifacts.macos_knowledgec",
        ("scan_knowledgec",),
        group="macos",
        platforms=MACOS,
        help="skip knowledgeC.db usage events",
        pool="sparse",
    ),
    DetectorSpec(
        "biome",
        ("macos.biome",),
        "analizator.artifacts.macos_biome",
        ("scan_biome",),
        group="macos",
        platforms=MACOS,
        help="skip Biome (SEGB) stream records",
        pool="sparse",
    ),
    DetectorSpec(
        "unifiedlog",
        ("macos.unifiedlog",),
        "analizator.artifacts.macos_unifiedlog",
        ("scan_unifiedlog",),
        group="macos",
        platforms=MACOS,
        help="skip Unified Logs (.tracev3; up to 500k events per scan)",
    ),
    DetectorSpec(
        "browsers",
        ("browser",),
        "analizator.artifacts.browsers",
        ("scan_browsers",),
        group="apps",
        help="skip browser history and downloads (Safari, Chromium family, Firefox)",
    ),
    DetectorSpec(
        "messages",
        ("macos.messages",),
        "analizator.artifacts.macos_messages",
        ("scan_messages",),
        group="macos",
        platforms=MACOS,
        help="skip iMessage/SMS (chat.db)",
    ),
    DetectorSpec(
        "notes",
        ("macos.notes",),
        "analizator.artifacts.macos_notes",
        ("scan_notes",),
        group="macos",
        platforms=MACOS,
        help="skip Apple Notes (NoteStore.sqlite)",
    ),
    DetectorSpec(
        "keychain",
        ("macos.keychain",),
        "analizator.artifacts.macos_keychain",
        ("scan_keychain",),
        group="macos",
        platforms=MACOS,
        help="skip keychain item metadata (never secrets)",
    ),
    DetectorSpec(
        "spotlight",
        ("macos.spotlight",),
        "analizator.artifacts.macos_spotlight",
        ("scan_spotlight",),
        group="macos",
        platforms=MACOS,
        help="skip Spotlight store.db (can be millions of items)",
    ),
    DetectorSpec(
        "authlog",
        ("linux.auth", "macos.auth"),
        "analizator.artifacts.unix_auth",
        ("scan_authlog",),
        group="unix",
        platforms=UNIX,
        help="skip auth.log/secure and macOS system.log (ssh, sudo, su)",
    ),
    DetectorSpec(
        "journal",
        ("linux.journal",),
        "analizator.artifacts.linux_journal",
        ("scan_journal",),
        group="linux",
        platforms=LINUX,
        help="skip systemd journal files",
    ),
    DetectorSpec(
        "shellhistory",
        ("unix.shell",),
        "analizator.artifacts.unix_shell",
        ("scan_shell",),
        strategy="shell",
        group="unix",
        platforms=UNIX,
        help="skip bash/zsh history",
    ),
    DetectorSpec(
        "cron",
        ("unix.cron",),
        "analizator.artifacts.unix_shell",
        ("scan_shell",),
        strategy="shell",
        group="unix",
        platforms=UNIX,
        help="skip crontabs",
    ),
    DetectorSpec(
        "trash",
        ("macos.trash",),
        "analizator.artifacts.macos_trash",
        ("scan_trash",),
        strategy="trash",
        group="macos",
        platforms=MACOS,
        help="skip Trash items and Put Back locations",
    ),
    DetectorSpec(
        "mft",
        ("windows.mft",),
        "analizator.artifacts.ntfs_mft",
        ("scan_mft",),
        group="filesystems",
        filesystem="ntfs",
        help="skip NTFS $MFT (volume summary, deleted records, timestomping)",
        fixed_paths=True,
        mft_context=True,
    ),
    DetectorSpec(
        "usnjrnl",
        ("windows.usnjrnl",),
        "analizator.artifacts.ntfs_usn",
        ("scan_usnjrnl",),
        group="filesystems",
        filesystem="ntfs",
        help="skip NTFS USN journal $UsnJrnl:$J (can be millions)",
        fixed_paths=True,
        mft_context=True,
    ),
    DetectorSpec(
        "logfile",
        ("windows.logfile",),
        "analizator.artifacts.ntfs_logfile",
        ("scan_logfile",),
        group="filesystems",
        filesystem="ntfs",
        help="skip NTFS $LogFile (file names in log records)",
        fixed_paths=True,
        mft_context=True,
    ),
    DetectorSpec(
        "recyclebin",
        ("windows.recyclebin",),
        "analizator.artifacts.windows_recyclebin",
        ("scan_recyclebin",),
        group="windows",
        platforms=WINDOWS,
        help="skip Windows Recycle Bin $I files",
    ),
    DetectorSpec(
        "pagefile",
        ("windows.pagefile",),
        "analizator.artifacts.windows_pagefile",
        ("scan_pagefile",),
        group="windows",
        platforms=WINDOWS,
        help="skip pagefile.sys/swapfile.sys strings and PE headers (reads the whole file)",
        fixed_paths=True,
    ),
    DetectorSpec(
        "ntfsindex",
        ("windows.ntfsindex",),
        "analizator.artifacts.ntfs_indexes",
        ("scan_ntfsindex",),
        group="filesystems",
        filesystem="ntfs",
        help="skip NTFS view indexes ($ObjId, $Reparse, $Quota, $Secure:$SII/$SDH) and their slack",
        fixed_paths=True,
        mft_context=True,
    ),
    DetectorSpec(
        "webstorage",
        ("browser.webstorage",),
        "analizator.artifacts.chromium_webstorage",
        ("scan_webstorage",),
        group="apps",
        help="skip Local/Session Storage and IndexedDB of Chromium browsers and Electron apps (LevelDB)",
    ),
    DetectorSpec(
        "mail",
        ("mail.store",),
        "analizator.artifacts.mail_stores",
        ("scan_mail",),
        group="apps",
        help="skip finding mail stores (PST/OST, mbox, folders of .eml/.emlx/.msg) for the Mail tab",
    ),
    DetectorSpec(
        "apfsmeta",
        ("macos.apfs",),
        "analizator.artifacts.macos_apfsmeta",
        ("scan_apfsmeta",),
        group="filesystems",
        filesystem="apfs",
        help="skip APFS clones, sparse files and firmlinks (own parser over the volume's file-system tree)",
    ),
    DetectorSpec(
        "evtx",
        ("windows.evtx",),
        "analizator.artifacts.windows_evtx",
        ("scan_evtx",),
        group="windows",
        platforms=WINDOWS,
        help="skip Windows Event Logs (*.evtx: every record, also recovered ones; can be millions)",
        pool="files",
    ),
    DetectorSpec(
        "winactivity",
        ("windows.activity",),
        "analizator.artifacts.windows_activity",
        ("scan_activity",),
        group="windows",
        platforms=WINDOWS,
        help="skip Shimcache, Amcache and SRUM",
        worker_before="evtx",
    ),
    DetectorSpec(
        "syslog",
        ("linux.syslog", "macos.syslog"),
        "analizator.artifacts.unix_syslog",
        ("scan_syslog",),
        group="unix",
        platforms=UNIX,
        help="skip syslog/messages/kern.log/daemon.log/cron/mail and macOS system.log lines (every line)",
    ),
    DetectorSpec(
        "logins",
        ("linux.logins",),
        "analizator.artifacts.unix_logins",
        ("scan_logins",),
        group="linux",
        platforms=LINUX,
        help="skip wtmp/btmp/utmp login records and lastlog",
    ),
    DetectorSpec(
        "packages",
        ("linux.packages", "macos.packages"),
        "analizator.artifacts.unix_packages",
        ("scan_packages",),
        group="unix",
        platforms=UNIX,
        help="skip dpkg, apt history, yum/dnf and macOS install.log package events",
    ),
    DetectorSpec(
        "minidump",
        ("windows.minidump",),
        "analizator.artifacts.windows_minidump",
        ("scan_minidump",),
        group="windows",
        platforms=WINDOWS,
        help="skip process minidumps (MDMP: WER, procdump, LSASS dumps = T1003.001)",
        pool="files",
    ),
    DetectorSpec(
        "mysql",
        ("mysql",),
        "analizator.artifacts.mysql",
        ("scan_mysql",),
        group="apps",
        help="skip MySQL/MariaDB binary and text logs, server UUID and mysql.ibd account metadata",
    ),
    DetectorSpec(
        "ransomware",
        ("detect.ransomware",),
        "analizator.detect.ransomware",
        ("scan_ransomware",),
        help="skip ransomware impact heuristics (ransom notes and matching renamed files)",
    ),
    DetectorSpec(
        "iis",
        ("server.iis",),
        "analizator.plugins.standard.iis_logs",
        ("scan",),
        group="apps",
        platforms=WINDOWS,
        help="skip Microsoft IIS W3C site logs",
        pool="sparse",
        candidate="is_iis_log",
    ),
    DetectorSpec(
        "apache",
        ("server.apache",),
        "analizator.plugins.standard.web_logs",
        ("scan_apache",),
        group="apps",
        help="skip Apache HTTP Server logs",
        pool="sparse",
        candidate="is_apache_log",
    ),
    DetectorSpec(
        "nginx",
        ("server.nginx",),
        "analizator.plugins.standard.web_logs",
        ("scan_nginx",),
        group="apps",
        help="skip NGINX logs",
        pool="sparse",
        candidate="is_nginx_log",
    ),
    DetectorSpec(
        "exchange",
        ("server.exchange",),
        "analizator.plugins.standard.exchange_logs",
        ("scan",),
        group="apps",
        platforms=WINDOWS,
        help="skip Microsoft Exchange Server logs",
        pool="sparse",
        candidate="is_exchange_log",
    ),
    DetectorSpec(
        "binids",
        (),
        "analizator.artifacts.binary_ids",
        ("scan_binids",),
        default=False,
        priority=True,
        activity=True,
    ),
    DetectorSpec(
        "clamav",
        ("detect.clamav",),
        "analizator.detect.clamav_scan",
        ("scan_clamav",),
        strategy="clamav",
        default=False,
        priority=True,
        pool="engine",
        activity=True,
    ),
    DetectorSpec(
        "yara",
        ("detect.yara",),
        "analizator.detect.yara_scan",
        ("scan_yara",),
        strategy="yara",
        default=False,
        priority=True,
        pool="engine",
        activity=True,
    ),
    DetectorSpec("hashes", (), strategy="parent", default=False),
    # Evaluates previously parsed Windows records from the case, on any filesystem.
    DetectorSpec(
        "evtx_rules", ("detect.evtx_rules",), strategy="parent", group="windows", default=False
    ),
)
BY_NAME = MappingProxyType({spec.id: spec for spec in BUILTINS})
CLI_SPECS = tuple(spec for spec in BUILTINS if spec.default)
WORKER_IDS = frozenset(spec.id for spec in BUILTINS if spec.strategy != "parent")
STAGE_BY_MODULE = MappingProxyType(
    {module: spec.id for spec in BUILTINS for module in spec.artifact_modules}
)


def simple_entrypoints() -> dict[str, tuple[str, tuple[str, ...]]]:
    entries = [spec.id for spec in BUILTINS if spec.strategy == "simple"]
    for spec in BUILTINS:
        if spec.worker_before is not None:
            entries.remove(spec.id)
            entries.insert(entries.index(spec.worker_before), spec.id)
    return {name: (BY_NAME[name].parser_module, BY_NAME[name].entrypoints) for name in entries}


def tail_detectors(selected: list[str]) -> tuple[DetectorSpec, ...]:
    """The shared shell parser keeps one historical completion key for shellhistory + cron."""
    return tuple(
        spec
        for spec in BUILTINS
        if spec.id in selected
        and spec.strategy not in ("simple", "parent")
        and not (spec.id == "cron" and "shellhistory" in selected)
    )
