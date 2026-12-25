"""Append-only audit log with SHA-256 hash chain (chain of custody, SPEC 6)."""
import hashlib
import json
import os
import re
import tempfile
import threading
import time
from collections.abc import Callable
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
    previous: str | None = None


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


def verify(path: str, *, check_sidecar: bool = True,
           on_event: Callable[[int, AuditEvent], None] | None = None) -> VerifyResult:
    """Visit intact entries in order; consumers must trust them only if the final result is OK."""
    head, n, previous = GENESIS, 0, None
    if not os.path.exists(path):
        res = VerifyResult(True, 0, head)
        return _with_sidecar(res, path) if check_sidecar else res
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
            previous, head = head, stored
            if on_event is not None:
                on_event(n, ev)
    res = VerifyResult(True, n, head, previous=previous)
    return _with_sidecar(res, path) if check_sidecar else res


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


def _atomic_text(path: str, text: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".audit-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        if os.name == "posix":
            directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _pending_path(path: str) -> str:
    return path + ".pending-head"


def _recover_head(path: str) -> None:
    """Finish an interrupted sidecar commit, never modify the append-only JSONL."""
    pending = _pending_path(path)
    try:
        with open(pending, encoding="utf-8") as fh:
            data = json.loads(fh.read(512))
    except FileNotFoundError:
        return
    except (OSError, ValueError) as exc:
        raise ValueError("invalid audit head transaction") from exc
    if not isinstance(data, dict) or set(data) != {"before", "after"}:
        raise ValueError("invalid audit head transaction")
    before, after = data["before"], data["after"]
    if not all(isinstance(h, str) and re.fullmatch(r"[a-f0-9]{64}", h) for h in (before, after)):
        raise ValueError("invalid audit head transaction")
    res = verify(path, check_sidecar=False)
    head = read_head(path)
    if not res.ok or (head is None and os.path.lexists(sidecar_path(path))):
        raise ValueError("audit head transaction does not match the journal")
    if res.head == after and head in (None, before, after):
        # The full valid chain must end in precisely the journaled transition.
        if res.previous != before:
            raise ValueError("audit head transaction does not match the journal")
        if head != after:
            _atomic_text(sidecar_path(path), after + "\n")
    elif res.head != before or head not in (None, before):
        raise ValueError("audit head transaction does not match the journal")
    os.unlink(pending)


def recover_pending_head(path: str) -> None:
    """Finish only a journaled sidecar transition; do not touch the audit history."""
    if os.path.lexists(_pending_path(path)):
        with locked(path + ".lock"):
            _recover_head(path)


class AuditLog:
    def __init__(self, path: str) -> None:
        with locked(path + ".lock"):
            _recover_head(path)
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
            _recover_head(self._path)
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
            _recover_head(self._path)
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

    def append_import_once(self, import_id: str, actor: str, target: str, sha256: str,
                           details: dict[str, object]) -> None:
        if (not isinstance(sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", sha256)
                or not isinstance(details, dict) or details.get("sha256") != sha256):
            raise ValueError("invalid pending import audit record")
        self._append_detection_once("import_detections", "import_id", import_id, actor, target, sha256, details)

    def append_rematch_once(self, run_id: str, actor: str, target: str, sha256: None,
                            details: dict[str, object]) -> None:
        if sha256 is not None:
            raise ValueError("invalid pending rematch audit record")
        self._append_detection_once("rematch_detections", "rematch_id", run_id, actor, target, None, details)

    def _append_detection_once(self, action: str, key: str, run_id: str, actor: str, target: str,
                               sha256: str | None, details: dict[str, object]) -> None:
        """Complete a committed detection operation once, or refuse to extend an invalid audit."""
        if (not re.fullmatch(r"[a-f0-9]{32}", run_id) or not isinstance(actor, str)
                or not isinstance(target, str) or not isinstance(details, dict)):
            raise ValueError("invalid pending detection audit record")
        details = {**details, key: run_id}
        matches: list[AuditEvent] = []

        def collect(_line: int, event: AuditEvent) -> None:
            if event.action == action and isinstance(event.details, dict) and event.details.get(key) == run_id:
                matches.append(event)

        with self._lock, locked(self._path + ".lock"):
            _recover_head(self._path)
            res = verify(self._path, on_event=collect)
            if not res.ok:
                raise ValueError(f"audit log corrupt at line {res.line}: {res.error}")
            if res.entries:
                with open(self._path, "rb") as fh:
                    fh.seek(-1, os.SEEK_END)
                    if fh.read(1) != b"\n":
                        raise ValueError("audit log ends with an incomplete entry")
            self._head = res.head
            if matches:
                if len(matches) != 1 or (matches[0].actor, matches[0].target, matches[0].sha256,
                                         matches[0].details) != (actor, target, sha256, details):
                    raise ValueError("pending detection audit record does not match the journal")
                return
            self._write(AuditEvent(time.time_ns(), actor, action, target, self._head, sha256, details))

    def record(self, event: AuditEvent) -> None:
        with self._lock, locked(self._path + ".lock"):
            _recover_head(self._path)
            self._head = tail_head(self._path)
            if event.prev_hash != self._head:
                raise ValueError("prev_hash does not match current chain head")
            self._write(event)

    def _write(self, ev: AuditEvent) -> None:
        h = event_hash(ev)
        line = json.dumps({"event": asdict(ev), "hash": h}, sort_keys=True, ensure_ascii=False)
        pending = _pending_path(self._path)
        _atomic_text(pending, json.dumps({"before": ev.prev_hash, "after": h}) + "\n")
        with open(self._path, "a", encoding="utf-8", newline="\n", opener=private_opener) as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._head = h
        _atomic_text(sidecar_path(self._path), h + "\n")
        os.unlink(pending)
