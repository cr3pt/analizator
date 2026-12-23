"""Append-only audit log with SHA-256 hash chain (chain of custody, SPEC 6)."""
import hashlib
import json
import os
import threading
import time
from dataclasses import asdict, dataclass

from analizator.contracts.types import AuditEvent
from analizator.filelock import locked
from analizator.private_output import private_opener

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


def sidecar_path(path: str) -> str:
    """Where AuditLog mirrors the current chain head, rewritten on every append (TP-2)."""
    return path + ".head"


def read_head(path: str) -> str | None:
    """The sidecar head without scanning the log; None when no sidecar exists."""
    try:
        with open(sidecar_path(path), encoding="utf-8") as fh:
            h = fh.read().strip()
    except OSError:
        return None
    return h or None


def verify(path: str) -> VerifyResult:
    head, n = GENESIS, 0
    if not os.path.exists(path):
        return _with_sidecar(VerifyResult(True, 0, head), path)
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
    return _with_sidecar(VerifyResult(True, n, head), path)


def _with_sidecar(res: VerifyResult, path: str) -> VerifyResult:
    """A sidecar whose head disagrees with the scanned chain: one of them moved outside AuditLog."""
    sc = read_head(path)
    if sc is not None and sc != res.head:
        return VerifyResult(False, res.entries, res.head, "sidecar head mismatch", None)
    return res


def tail_head(path: str) -> str:
    """Hash of the last entry, read again before every append: another process (a background scan,
    a tag added from the GUI) may have extended the chain since this one opened it."""
    try:
        with open(path, "rb") as fh:
            end = fh.seek(0, os.SEEK_END)
            step, data = 4096, b""
            while end > 0 and data.count(b"\n") < 2:
                start = max(0, end - step)
                fh.seek(start)
                data = fh.read(end - start) + data
                end = start
    except FileNotFoundError:
        return GENESIS
    lines = data.rstrip(b"\n").rsplit(b"\n", 1)
    if not lines[-1]:
        return GENESIS
    try:
        rec = json.loads(lines[-1])
        stored = rec["hash"]
        ok = event_hash(AuditEvent(**rec["event"])) == stored
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        raise ValueError("audit log corrupt: last entry is malformed or its hash does not match")
    return str(stored)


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
        with self._lock, locked(self._path + ".lock"):
            self._head = tail_head(self._path)
            ev = AuditEvent(
                time.time_ns(), actor, action, target, self._head, sha256, details or {}
            )
            self._write(ev)
            return ev

    def append_scan_done_once(
        self, actor: str, target: str, run_id: str, details: dict[str, object],
    ) -> None:
        """Replay a durable scan result without duplicating an already committed audit event."""
        with self._lock, locked(self._path + ".lock"):
            self._head = tail_head(self._path)
            try:
                with open(self._path, encoding="utf-8") as fh:
                    for line in fh:
                        ev = json.loads(line)["event"]
                        if (ev["action"] == "scan_done" and ev["target"] == target
                                and (ev["details"] or {}).get("run_id") == run_id):
                            return
            except FileNotFoundError:
                pass
            self._write(AuditEvent(time.time_ns(), actor, "scan_done", target, self._head,
                                   None, {**details, "run_id": run_id}))

    def record(self, event: AuditEvent) -> None:
        with self._lock, locked(self._path + ".lock"):
            self._head = tail_head(self._path)
            if event.prev_hash != self._head:
                raise ValueError("prev_hash does not match current chain head")
            self._write(event)

    def _write(self, ev: AuditEvent) -> None:
        h = event_hash(ev)
        line = json.dumps({"event": asdict(ev), "hash": h}, sort_keys=True, ensure_ascii=False)
        with open(self._path, "a", encoding="utf-8", newline="\n", opener=private_opener) as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._head = h
        with open(sidecar_path(self._path), "w", encoding="utf-8", newline="\n", opener=private_opener) as fh:
            fh.write(h + "\n")
            fh.flush()
            os.fsync(fh.fileno())
