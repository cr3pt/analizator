# FILE: src/analizator/detect/attack.py
"""Offline MITRE ATT&CK (Enterprise, macOS-relevant) catalogue and case summaries (T-018).

Only techniques the detectors emit (plus common macOS ones usable from YARA meta) are listed;
an unknown ID is reported as such rather than guessed. When `rules update` installed the ATT&CK
STIX catalogue (T-042), describe() uses it first. Source: attack.mitre.org Enterprise matrix; names checked by hand, re-check on ATT&CK updates.
"""
from collections import Counter
from collections.abc import Iterable
from typing import Any

TACTICS = ("initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion",
           "credential-access", "discovery", "lateral-movement", "collection", "command-and-control",
           "exfiltration", "impact")
_P, _PE, _DE, _EX = "persistence", "privilege-escalation", "defense-evasion", "execution"
TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1021": ("Remote Services", ("lateral-movement",)),
    "T1036.008": ("Masquerading: Masquerade File Type", (_DE,)),
    "T1037.002": ("Boot or Logon Initialization Scripts: Login Hook", (_P, _PE)),
    "T1040": ("Network Sniffing", ("credential-access", "discovery")),
    "T1053.003": ("Scheduled Task/Job: Cron", (_EX, _P, _PE)),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", (_EX, _P, _PE)),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", (_EX,)),
    "T1059.003": ("Command and Scripting Interpreter: Windows Command Shell", (_EX,)),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", (_EX,)),
    "T1003.001": ("OS Credential Dumping: LSASS Memory", ("credential-access",)),
    "T1055": ("Process Injection", (_DE, _PE)),
    "T1055.001": ("Process Injection: Dynamic-link Library Injection", (_DE, _PE)),
    "T1055.012": ("Process Injection: Process Hollowing", (_DE, _PE)),
    "T1014": ("Rootkit", (_DE,)),
    "T1547.006": ("Boot or Logon Autostart Execution: Kernel Modules and Extensions", (_P, _PE)),
    "T1105": ("Ingress Tool Transfer", ("command-and-control",)),
    "T1218": ("System Binary Proxy Execution", (_DE,)),
    "T1027": ("Obfuscated Files or Information", (_DE,)),
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", (_DE,)),
    "T1070.003": ("Indicator Removal: Clear Command History", (_DE,)),
    "T1070.004": ("Indicator Removal: File Deletion", (_DE,)),
    "T1070.006": ("Indicator Removal: Timestomp", (_DE,)),
    "T1078": ("Valid Accounts", ("initial-access", _P, _PE, _DE)),
    "T1098": ("Account Manipulation", (_P, _PE)),
    "T1110": ("Brute Force", ("credential-access",)),
    "T1110.001": ("Brute Force: Password Guessing", ("credential-access",)),
    "T1110.003": ("Brute Force: Password Spraying", ("credential-access",)),
    "T1136.001": ("Create Account: Local Account", (_P,)),
    "T1204.002": ("User Execution: Malicious File", (_EX,)),
    "T1543.001": ("Create or Modify System Process: Launch Agent", (_P, _PE)),
    "T1543.003": ("Create or Modify System Process: Windows Service", (_P, _PE)),
    "T1543.004": ("Create or Modify System Process: Launch Daemon", (_P, _PE)),
    "T1546.004": ("Event Triggered Execution: Unix Shell Configuration Modification", (_P, _PE)),
    "T1547.015": ("Boot or Logon Autostart Execution: Login Items", (_P, _PE)),
    "T1548": ("Abuse Elevation Control Mechanism", (_PE, _DE)),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", (_PE, _DE)),
    "T1553.001": ("Subvert Trust Controls: Gatekeeper Bypass", (_DE,)),
    "T1553.004": ("Subvert Trust Controls: Install Root Certificate", (_DE,)),
    "T1557": ("Adversary-in-the-Middle", ("credential-access", "collection")),
    "T1564.001": ("Hide Artifacts: Hidden Files and Directories", (_DE,)),
    "T1574.004": ("Hijack Execution Flow: Dylib Hijacking", (_P, _PE, _DE)),
    "T1574.006": ("Hijack Execution Flow: Dynamic Linker Hijacking", (_P, _PE, _DE)),
}


def describe(tid: str) -> dict[str, Any]:
    """Installed ATT&CK catalogue (`rules update`, current names/tactics) first, then the built-in list."""
    from analizator.rules.installed import attack_catalogue

    t = attack_catalogue().get(tid)
    if isinstance(t, dict) and isinstance(t.get("name"), str) and isinstance(t.get("tactics"), list):
        name, tactics = t["name"], tuple(str(x) for x in t["tactics"])
    else:
        name, tactics = TECHNIQUES.get(tid, ("(not in the offline catalogue)", ()))
    return {"id": tid, "name": name, "tactics": list(tactics),
            "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"}


def summarize(artifacts: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per technique seen in the case: description, count, max severity, sample paths."""
    counts: Counter[str] = Counter()
    worst: dict[str, int] = {}
    paths: dict[str, list[str]] = {}
    rank = {"high": 2, "medium": 1}
    for a in artifacts:
        sev = rank.get(str(a["data"].get("severity")), 0)
        for tid in dict.fromkeys(a["attack"]):
            counts[tid] += 1
            worst[tid] = max(worst.get(tid, 0), sev)
            lst = paths.setdefault(tid, [])
            if len(lst) < 5 and a["source_path"] not in lst:
                lst.append(a["source_path"])
    rows = [{**describe(t), "count": n, "max_severity": ("info", "medium", "high")[worst[t]],
             "examples": paths[t]} for t, n in counts.items()]
    order = {t: i for i, t in enumerate(TACTICS)}
    return sorted(rows, key=lambda r: (min((order[x] for x in r["tactics"]), default=99), r["id"]))
