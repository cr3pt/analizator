"""Correlate time-ordered Windows network logons, retaining original case IDs."""
import re
from collections import Counter, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from ipaddress import IPv6Address, ip_address
from typing import Any

from analizator.contracts.types import Artifact
from analizator.detect.logon_basis import finding_basis
from analizator.detect.windows_sessions import Sessions

KIND = "logon_alert"
Group = tuple[str, str, str]
Edge = tuple[str, str, str, str, int]
Validation = tuple[str, str, str, str]  # workstation, account, validator, NTSTATUS


@dataclass
class Result:
    alerts: list[Artifact] = field(default_factory=list)
    edges: Counter[Edge] = field(default_factory=Counter)
    skipped: int = 0
    sessions: list[Artifact] = field(default_factory=list)
    validations: Counter[Validation] = field(default_factory=Counter)
    unavailable_checks: Counter[str] = field(default_factory=Counter)


def _text(value: object) -> str:
    s = value.strip().casefold() if isinstance(value, str) else ""
    return "" if s in {"-", "?"} else s


def validation(d: dict[str, Any]) -> Validation | None:
    """4776 identifies the validator, never the destination of a network logon."""
    fields = d.get("fields")
    if d.get("event_id") != 4776 or not isinstance(fields, dict):
        return None
    source = _text(fields.get("Workstation"))
    user = _text(fields.get("TargetUserName"))
    validator = _text(d.get("computer"))
    if not source or not user or not validator:
        return None
    raw = fields.get("Status")
    value = str(raw) if type(raw) is int else _text(raw)
    status = "?"
    if re.fullmatch(r"0x[0-9a-f]{1,8}|[0-9]{1,10}", value):
        code = int(value, 16 if value.startswith("0x") else 10)
        if code <= 0xFFFFFFFF:
            status = f"0x{code:08x}"
    return source, user, validator, status


def identity(d: dict[str, Any], *, kerberos: bool = False) -> tuple[Group, str] | None:
    f = d.get("fields")
    if not isinstance(f, dict):
        return None
    host, user = _text(d.get("computer")), _text(f.get("TargetUserName"))
    domain, mode = _text(f.get("TargetDomainName")), str(f.get("LogonType"))
    if kerberos and d.get("event_id") in (4768, 4769, 4771):
        mode = "Kerberos"
    elif mode not in {"3", "10"}:
        return None
    if not host or not user:
        return None
    try:
        addr = ip_address(_text(f.get("IpAddress")))
    except ValueError:
        return None
    if isinstance(addr, IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_loopback or addr.is_unspecified:
        return None
    return (str(addr), host, mode), (domain + "\\" if domain else "") + user


def correlate(rows: Iterable[dict[str, Any]], window: int = 300, threshold: int = 5) -> Result:
    if not 1 <= window <= 86400 or not 2 <= threshold <= 1000:
        raise ValueError("window must be 1..86400 seconds and threshold 2..1000")
    tracker = Sessions(window)
    result = Result(sessions=tracker.closed, alerts=tracker.leads, unavailable_checks=tracker.unavailable)
    # Latest failures for each account and latest failure per distinct account.
    attempts: dict[tuple[Group, str], deque[tuple[int, int]]] = {}
    accounts: dict[Group, dict[str, tuple[int, int]]] = {}
    expiry: deque[tuple[int, int, Group, str]] = deque()
    successes: dict[tuple[str, str], dict[str, tuple[int, int]]] = {}
    reported: dict[tuple[str, str], tuple[int, frozenset[str]]] = {}
    recent: deque[tuple[int, int, tuple[str, str], str]] = deque()
    last_ts: int | None = None
    seen: set[tuple[Group, str, int, int]] = set()
    validation_ts: int | None = None
    validated: set[tuple[Validation, int]] = set()
    for row in rows:
        d = row["data"]
        eid = d.get("event_id")
        if _text(d.get("channel")) != "security":
            continue
        if eid == 4776:
            item = validation(d)
            stamp = row["timestamp_ns"]
            if item is None or d.get("recovered") or type(stamp) is not int:
                if not d.get("recovered"):
                    if type(stamp) is not int:
                        result.unavailable_checks["ntlm_time_missing"] += 1
                    if item is None:
                        result.unavailable_checks["ntlm_identity_missing"] += 1
                result.skipped += 1
                continue
            if stamp != validation_ts:
                validated.clear()
                validation_ts = stamp
            number = d.get("record_id")
            if type(number) is int:
                if (item, number) in validated:
                    result.skipped += 1
                    continue
                validated.add((item, number))
            result.validations[item] += 1
            continue
        if eid not in (4624, 4625):
            if eid in (4608, 4609, 4634, 4648):
                tracker.observe(row)
            continue
        principal = identity(d)
        ts, rid = row["timestamp_ns"], row["id"]
        if not principal or ts is None or d.get("recovered"):
            fields = d.get("fields")
            mode = fields.get("LogonType") if isinstance(fields, dict) else None
            if not d.get("recovered"):
                if mode in (None, "", "-", "?"):
                    result.unavailable_checks["logon_type_missing"] += 1
                elif str(mode) in ("3", "10"):
                    if ts is None:
                        result.unavailable_checks["network_logon_time_missing"] += 1
                    if not principal:
                        # Some values are missing, malformed, or ineligible for a remote logon.
                        result.unavailable_checks["network_identity_unavailable"] += 1
            if eid == 4624:
                tracker.observe(row)
            result.skipped += 1
            continue
        group, user = principal
        if ts != last_ts:
            seen.clear()
            last_ts = ts
        record = d.get("record_id")
        if isinstance(record, int):
            token = (group, user, eid, record)
            if token in seen:
                result.skipped += 1
                continue
            seen.add(token)
        if eid == 4624:
            tracker.observe(row, principal)
        ip, host, mode = group
        result.edges[ip, user, host, mode, eid] += 1
        cutoff = ts - window * 1_000_000_000
        while expiry and expiry[0][0] < cutoff:
            old, oid, g, u = expiry.popleft()
            queue = attempts.get((g, u))
            if queue and queue[0] == (old, oid):
                queue.popleft()
                if not queue:
                    del attempts[g, u]
            if accounts[g].get(u) == (old, oid):
                del accounts[g][u]
                if not accounts[g]:
                    del accounts[g]
        while recent and recent[0][0] < cutoff:
            old, oid, pair, machine = recent.popleft()
            if successes[pair].get(machine) == (old, oid):
                del successes[pair][machine]
                if not successes[pair]:
                    del successes[pair]
                    reported.pop(pair, None)
        key = (group, user)
        failures = attempts.get(key)
        if eid == 4624:
            pair = (ip, user)
            hosts = successes.setdefault(pair, {})
            added = host not in hosts
            hosts[host] = (ts, rid)
            recent.append((ts, rid, pair, host))
            previous = reported.get(pair)
            if (added and len(hosts) == threshold
                    and (not previous or previous[0] < cutoff or previous[1] != hosts.keys())):
                reported[pair] = (ts, frozenset(hosts))
                result.alerts.append(Artifact("detect.logons", KIND, row["source_path"], ts, {
                    "rule": "multiple_hosts", "severity": "medium", "source_ip": ip,
                    "basis": finding_basis("multiple_hosts"),
                    "trigger_user": user, "computers": sorted(hosts), "window_seconds": window,
                    "threshold": threshold, "artifact_ids": [i for _, i in sorted(hosts.values())],
                    "key": f"v1:multiple_hosts:{rid}:{window}:{threshold}",
                }))
            attempts.pop(key, None)
            if not failures or len(failures) < threshold:
                continue
            rule, technique = "success_after_failures", "T1110.001"
            ids = [i for _, i in failures] + [rid]
        else:
            expiry.append((ts, rid, group, user))
            queue = attempts.setdefault(key, deque(maxlen=threshold + 1))
            queue.append((ts, rid))
            users = accounts.setdefault(group, {})
            new_user = user not in users
            users[user] = (ts, rid)
            if new_user and len(users) == threshold:
                rule, technique = "possible_spray", "T1110.003"
                ids = sorted(i for _, i in users.values())
            elif len(queue) == threshold:
                rule, technique = "repeated_failures", "T1110.001"
                ids = [i for _, i in queue]
            else:
                continue
        result.alerts.append(Artifact("detect.logons", KIND, row["source_path"], ts, {
            "rule": rule, "severity": "high" if eid == 4624 else "medium",
            "basis": finding_basis(rule),
            "source_ip": ip, "computer": host, "logon_type": mode, "trigger_user": user,
            "artifact_ids": ids, "window_seconds": window, "threshold": threshold,
            "key": f"v1:{rule}:{rid}:{window}:{threshold}",
        }, (technique,)))
    return result
