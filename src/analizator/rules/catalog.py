# FILE: src/analizator/rules/catalog.py
"""Sources that `rules update` can fetch. URLs and licences checked 2026-12-13."""
from dataclasses import dataclass

NSRL_RELEASE = "2026.03.1"  # latest FULL RDS release (2026.12.1 is delta-only)
_NSRL = f"https://s3.amazonaws.com/rds.nsrl.nist.gov/RDS/rds_{NSRL_RELEASE}/RDS_{NSRL_RELEASE}"
_GH = "https://github.com"


@dataclass(frozen=True, slots=True)
class Source:
    name: str
    kind: str  # yara | sigma | attack | nsrl | clamav
    url: str
    license: str
    description: str
    default: bool
    size_hint: str
    max_bytes: int  # download cap (hostile or broken server)
    checksum_url: str = ""  # NSRL publishes "SHA1(<file>)= <hex>"
    mirrors: tuple[str, ...] = ()  # same file elsewhere; tried in turn when a transfer breaks


# NIST has no mirror or torrent (checked 2026-12-14): the other endpoints of the same S3 bucket are
# separate entry points; the published SHA-1 still has to match, whichever one served the bytes.
_S3_ENDPOINTS = ("https://s3.us-east-1.amazonaws.com/", "https://s3.dualstack.us-east-1.amazonaws.com/")


def s3_mirrors(url: str) -> tuple[str, ...]:
    path = url.removeprefix("https://s3.amazonaws.com/")
    return tuple(e + path for e in _S3_ENDPOINTS) if path != url else ()


SOURCES: tuple[Source, ...] = (
    Source("yara-forge-extended", "yara",
           f"{_GH}/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-extended.zip",
           "mixed: per rule set (licence in each set header of the .yar)",
           "YARA Forge extended: more rules, more false positives", True, "5 MB", 128 << 20),
    Source("yara-forge-core", "yara", f"{_GH}/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip",
           "mixed: per rule set (licence in each set header of the .yar)",
           "YARA Forge core: ~5000 curated YARA rules (high accuracy, low FP)", True, "2 MB", 64 << 20),
    Source("sigma-all", "sigma", f"{_GH}/SigmaHQ/sigma/releases/latest/download/sigma_all_rules.zip",
           "Detection Rule License (DRL) 1.1", "SigmaHQ all rules (incl. experimental)", True, "3 MB",
           128 << 20),
    Source("sigma-core", "sigma", f"{_GH}/SigmaHQ/sigma/releases/latest/download/sigma_core.zip",
           "Detection Rule License (DRL) 1.1", "SigmaHQ core rules (stable/test, high+critical)", True, "1.5 MB",
           64 << 20),
    Source("attack-enterprise", "attack",
           "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/"
           "enterprise-attack.json",
           "MITRE ATT&CK Terms of Use (royalty-free, attribution required)",
           "MITRE ATT&CK Enterprise (STIX 2.1) -> offline technique catalogue", True, "50 MB", 512 << 20),
    Source("clamav", "clamav", "https://database.clamav.net (via the host's freshclam)",
           "ClamAV signatures: GPL-2.0 (Cisco Talos); needs ClamAV installed on the host",
           "ClamAV official signatures (main, daily, bytecode) -> `scan --clamav installed`", True, "350 MB",
           2 << 30),
    Source("nsrl-modern-minimal", "nsrl", f"{_NSRL}_modern_minimal.zip",
           "NIST NSRL RDS: public domain (US government work)",
           f"NIST NSRL RDS {NSRL_RELEASE} modern minimal -> hash database (known-good)", True, "18 GB",
           64 << 30, checksum_url=f"{_NSRL}_modern_minimal.zip.sha", mirrors=s3_mirrors(f"{_NSRL}_modern_minimal.zip")),
    Source("nsrl-ios-minimal", "nsrl", f"{_NSRL}_ios_minimal.zip",
           "NIST NSRL RDS: public domain (US government work)",
           f"NIST NSRL RDS {NSRL_RELEASE} iOS minimal -> hash database (known-good)", True, "5.6 GB",
           64 << 30, checksum_url=f"{_NSRL}_ios_minimal.zip.sha", mirrors=s3_mirrors(f"{_NSRL}_ios_minimal.zip")),
)
BY_NAME = {s.name: s for s in SOURCES}


KINDS = ("yara", "sigma", "attack", "nsrl", "clamav")


def select(names: list[str] | None, include_all: bool = False, without: list[str] | None = None) -> list[Source]:
    """names=None: every source (Marcin 2026-12-13: default = everything, custom = subtracting);
    without: source names or kinds (yara, sigma, attack, nsrl, clamav) to leave out.
    include_all: kept for older callers, same as the default now. Order = catalogue order: within a
    kind the most complete set comes first, so `installed` picks it."""
    drop = set(without or ())
    bad = [n for n in drop if n not in BY_NAME and n not in KINDS]
    unknown = [n for n in names or () if n not in BY_NAME] + bad
    if unknown:
        raise ValueError(f"unknown source(s): {', '.join(unknown)}; see `analizator rules list --available`")
    chosen = list(SOURCES) if names is None else [BY_NAME[n] for n in dict.fromkeys(names)]
    return [s for s in chosen if s.name not in drop and s.kind not in drop]
