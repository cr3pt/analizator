"""Conservative session reconstruction from ordered Windows Security records."""
from collections import Counter, deque
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from analizator.contracts.types import Artifact
from analizator.detect.logon_basis import finding_basis

SESSION = "logon_session"
Fields = dict[str, Any]


def _name(value: object) -> str:
    if isinstance(value, str):
        text = value.strip().casefold()
        if text not in {"-", "?"}:
            return text
    return ""


def _account(f: Fields, prefix: str) -> str:
    domain = _name(f.get(prefix + "DomainName"))
    user = _name(f.get(prefix + "UserName"))
    if not user:
        return ""
    return (domain + "\\" if domain else "") + user


def _luid(value: object) -> int:
    text = str(value).strip().lower()
    if not 1 <= len(text) <= 20 or not text.isascii() or not text.isalnum():
        return 0
    try:
        n = int(text, 16 if text.startswith("0x") else 10)
    except ValueError:
        return 0
    return n if 0 < n < 2**64 else 0


def _guid(value: object) -> str:
    try:
        guid = UUID(_name(value))
    except ValueError:
        return ""
    return str(guid) if guid.int else ""


@dataclass(slots=True)
class Start:
    ts: int
    ident: int
    host: str
    luid: int
    user: str
    ip: str
    mode: str


@dataclass(slots=True)
class Use:
    ts: int
    ident: int
    start: Start
    target: str
    user: str


class Sessions:
    def __init__(self, window: int) -> None:
        self.window = window
        self.active: dict[str, dict[int, Start]] = {}
        self.pending: dict[str, dict[int, Use]] = {}
        # Only sessions with live 4648 records need a reverse index.
        self.by_start: dict[int, set[tuple[str, int]]] = {}
        self.expiry: deque[tuple[int, str, int]] = deque()
        self.last_use_ts: int | None = None
        self.seen_uses: set[tuple[str, int, int, str]] = set()
        self.closed: list[Artifact] = []
        self.leads: list[Artifact] = []
        self.unavailable: Counter[str] = Counter()

    def _discard(self, guid: str, ident: int) -> None:
        candidates = self.pending.get(guid)
        if not candidates or ident not in candidates:
            return  # The source closed before this entry reached the expiry queue.
        start_id = candidates.pop(ident).start.ident
        if not candidates:
            del self.pending[guid]
        refs = self.by_start[start_id]
        refs.remove((guid, ident))
        if not refs:
            del self.by_start[start_id]

    def _retire(self, start: Start) -> None:
        for guid, ident in tuple(self.by_start.get(start.ident, ())):
            self._discard(guid, ident)

    def observe(self, row: Fields, principal: tuple[tuple[str, str, str], str] | None = None) -> None:
        d = row["data"]
        ts, ident = row["timestamp_ns"], row["id"]
        host = _name(d.get("computer"))
        eid = d.get("event_id")
        if d.get("recovered") or _name(d.get("channel")) != "security":
            return
        if not host or ts is None:
            if eid == 4648:
                self.unavailable["credential_use_host_or_time_missing"] += 1
            return
        if eid in (4608, 4609):
            for start in self.active.pop(host, {}).values():
                self._retire(start)
            return
        f = d.get("fields")
        if eid not in (4624, 4634, 4648):
            return
        if not isinstance(f, dict):
            if eid == 4648:
                self.unavailable["credential_use_fields_unavailable"] += 1
            return
        cutoff = ts - self.window * 1_000_000_000
        while self.expiry and self.expiry[0][0] < cutoff:
            _, guid, old = self.expiry.popleft()
            self._discard(guid, old)
        sessions = self.active.setdefault(host, {})
        luid = _luid(f.get("SubjectLogonId" if eid == 4648 else "TargetLogonId"))
        if not luid:
            if eid == 4648:
                self.unavailable["credential_use_session_id_unavailable"] += 1
            return
        user = _account(f, "Target")
        if eid == 4624:
            previous = sessions.pop(luid, None)
            if previous is not None:
                self._retire(previous)
            if not principal:
                return
            (ip, _, mode), user = principal
            start = Start(ts, ident, host, luid, user, ip, mode)
            sessions[luid] = start
            self._link(row, start, _guid(f.get("LogonGuid")))
            return
        current = sessions.get(luid)
        if current is None or ts < current.ts:
            if eid == 4648:
                self.unavailable["credential_use_source_session_unavailable"] += 1
            return
        if eid == 4634:
            del sessions[luid]
            self._retire(current)
            if user != current.user or str(f.get("LogonType")) != current.mode:
                return
            self.closed.append(Artifact("detect.logons", SESSION, row["source_path"], ts, {
                "severity": "info", "computer": host, "user": user, "source_ip": current.ip,
                "logon_type": current.mode, "logon_id": hex(luid), "start_ns": current.ts,
                "end_ns": ts, "duration_ns": ts - current.ts, "artifact_ids": [current.ident, ident],
                "basis": finding_basis("logon_session"),
                "key": f"session:v1:{current.ident}:{ident}",
            }))
            return
        guid = _guid(f.get("TargetLogonGuid"))
        target = _name(f.get("TargetServerName"))
        subject = _account(f, "Subject")
        if not (guid and target and user and _name(f.get("TargetDomainName")) and subject):
            self.unavailable["credential_use_link_fields_unavailable"] += 1
            return
        if target != host and subject == current.user:
            if ts != self.last_use_ts:
                self.seen_uses.clear()
                self.last_use_ts = ts
            record = d.get("record_id")
            if type(record) is int:
                token = (host, luid, record, guid)
                if token in self.seen_uses:
                    return
                self.seen_uses.add(token)
            self.pending.setdefault(guid, {})[ident] = Use(ts, ident, current, target, user)
            self.by_start.setdefault(current.ident, set()).add((guid, ident))
            self.expiry.append((ts, guid, ident))

    def _link(self, row: Fields, dest: Start, guid: str) -> None:
        candidates = self.pending.get(guid)
        if not candidates or len(candidates) != 1:
            return
        use = next(iter(candidates.values()))
        origin = use.start
        if (use.target != dest.host or use.user != dest.user or use.ts >= dest.ts
                or self.active.get(origin.host, {}).get(origin.luid) is not origin):
            return
        self.leads.append(Artifact("detect.logons", "logon_alert", row["source_path"], dest.ts, {
            "rule": "possible_lateral_movement", "severity": "medium", "window_seconds": self.window,
            "basis": finding_basis("possible_lateral_movement"),
            "source_computer": origin.host, "computer": dest.host, "source_user": origin.user,
            "target_user": dest.user, "initial_ip": origin.ip, "source_ip": dest.ip,
            "source_logon_id": hex(origin.luid), "target_logon_id": hex(dest.luid),
            "logon_guid": guid, "artifact_ids": [origin.ident, use.ident, dest.ident],
            "key": f"hop:v1:{origin.ident}:{use.ident}:{dest.ident}",
        }, ("T1021",)))
