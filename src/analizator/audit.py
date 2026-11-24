"""Append-only audit log with SHA-256 hash chain (chain of custody, SPEC 6)."""
import hashlib
import json
import os
import threading
import time
from dataclasses import asdict, dataclass

from analizator.contracts.types import AuditEvent

GENESIS = "0" * 64


@dataclass(frozen=True, slots=True)
class VerifyResult:
    ok: bool
    entries: int
    head: str
    error: str | None = None
    line: int | None = None


def event_hash(event: AuditEvent) -> str:
    blob = json.dumps(asdict(event), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def verify(path: str) -> VerifyResult:
    head, n = GENESIS, 0
    if not os.path.exists(path):
        return VerifyResult(True, 0, head)
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            try:
                rec = json.loads(line)
                ev = AuditEvent(**rec["event"])
                stored = rec["hash"]
            except (ValueError, KeyError, TypeError):
                return VerifyResult(False, n - 1, head, "malformed entry", n)
            if ev.prev_hash != head:
                return VerifyResult(False, n - 1, head, "broken chain link", n)
            if event_hash(ev) != stored:
                return VerifyResult(False, n - 1, head, "entry hash mismatch", n)
            head = stored
    return VerifyResult(True, n, head)


class AuditLog:
    def __init__(self, path: str) -> None:
        res = verify(path)
        if not res.ok:
            raise ValueError(f"audit log corrupt at line {res.line}: {res.error}")
        self._path, self._head = path, res.head
        self._lock = threading.Lock()

    @property
    def head(self) -> str:
        return self._head

    def append(
        self,
        actor: str,
        action: str,
        target: str,
        sha256: str | None = None,
        details: dict[str, object] | None = None,
    ) -> AuditEvent:
        with self._lock:
            ev = AuditEvent(
                time.time_ns(), actor, action, target, self._head, sha256, details or {}
            )
            self._write(ev)
            return ev

    def record(self, event: AuditEvent) -> None:
        with self._lock:
            if event.prev_hash != self._head:
                raise ValueError("prev_hash does not match current chain head")
            self._write(event)

    def _write(self, ev: AuditEvent) -> None:
        h = event_hash(ev)
        line = json.dumps({"event": asdict(ev), "hash": h}, sort_keys=True, ensure_ascii=False)
        with open(self._path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._head = h
