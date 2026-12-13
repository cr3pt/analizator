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


SOURCES: tuple[Source, ...] = (
    Source("yara-forge-core", "yara", f"{_GH}/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip",
           "mixed: per rule set (licence in each set header of the .yar)",
           "YARA Forge core: ~5000 curated YARA rules (high accuracy, low FP)", True, "2 MB", 64 << 20),
    Source("yara-forge-extended", "yara",
           f"{_GH}/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-extended.zip",
           "mixed: per rule set (licence in each set header of the .yar)",
           "YARA Forge extended: more rules, more false positives", False, "5 MB", 128 << 20),
    Source("sigma-core", "sigma", f"{_GH}/SigmaHQ/sigma/releases/latest/download/sigma_core.zip",
           "Detection Rule License (DRL) 1.1", "SigmaHQ core rules (stable/test, high+critical)", True, "1.5 MB",
           64 << 20),
    Source("sigma-all", "sigma", f"{_GH}/SigmaHQ/sigma/releases/latest/download/sigma_all_rules.zip",
           "Detection Rule License (DRL) 1.1", "SigmaHQ all rules (incl. experimental)", False, "3 MB",
           128 << 20),
    Source("attack-enterprise", "attack",
           "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/"
           "enterprise-attack.json",
           "MITRE ATT&CK Terms of Use (royalty-free, attribution required)",
           "MITRE ATT&CK Enterprise (STIX 2.1) -> offline technique catalogue", True, "50 MB", 512 << 20),
    Source("clamav", "clamav", "https://database.clamav.net (via the host's freshclam)",
           "ClamAV signatures: GPL-2.0 (Cisco Talos); needs ClamAV installed on the host",
           "ClamAV official signatures (main, daily, bytecode) -> `scan --clamav installed`", False, "350 MB",
           2 << 30),
    Source("nsrl-modern-minimal", "nsrl", f"{_NSRL}_modern_minimal.zip",
           "NIST NSRL RDS: public domain (US government work)",
           f"NIST NSRL RDS {NSRL_RELEASE} modern minimal -> hash database (known-good)", False, "18 GB",
           64 << 30, checksum_url=f"{_NSRL}_modern_minimal.zip.sha"),
    Source("nsrl-ios-minimal", "nsrl", f"{_NSRL}_ios_minimal.zip",
           "NIST NSRL RDS: public domain (US government work)",
           f"NIST NSRL RDS {NSRL_RELEASE} iOS minimal -> hash database (known-good)", False, "5.6 GB",
           64 << 30, checksum_url=f"{_NSRL}_ios_minimal.zip.sha"),
)
BY_NAME = {s.name: s for s in SOURCES}


def select(names: list[str] | None, include_all: bool = False) -> list[Source]:
    """names=None: the default set (or every source with include_all). NSRL and ClamAV (needs the host's
    ClamAV) are opt-in by name."""
    if names is None:
        return [s for s in SOURCES if s.default or (include_all and s.kind not in ("nsrl", "clamav"))]
    unknown = [n for n in names if n not in BY_NAME]
    if unknown:
        raise ValueError(f"unknown source(s): {', '.join(unknown)}; see `analizator rules list --available`")
    return [BY_NAME[n] for n in dict.fromkeys(names)]
