"""Reuse a case-local digest only for the exact, still-open evidence and file identity."""
import hashlib
import json
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from typing import Any

from analizator.casedb import CaseDB
from analizator.fsbackend import WorkerFs
from analizator.gui.jobs import Target
from analizator.imageio.raw import RawImage
from analizator.isolated import IsolatedImage
from analizator.scan_resume import file_stamp


class SavedDigestIntegrityError(Exception):
    """The exact file was marked hashed, but its recorded hashes cannot be trusted."""


def _stamp(path: str, opened: Any) -> str | None:
    resolved = Path(path).resolve(strict=True)
    actual = resolved.stat()
    if not stat.S_ISREG(actual.st_mode) or file_stamp(resolved, actual) != file_stamp(resolved, opened):
        return None
    return file_stamp(resolved, actual)


def _source_id(backend: WorkerFs, target: Target) -> str | None:
    source, part = backend._img, backend._part
    if ((target.partition is not None and target.partition != part.index)
            or (target.volume, target.snapshot, target.shadow) != (
                backend._volume, backend._snapshot, backend._shadow)):
        return None
    if type(source) is RawImage and target.image == source.info().path:
        stamps = [_stamp(target.image, source.stat())]
    elif type(source) is IsolatedImage and target.image == source.path:
        members = source.handler().fixed_members()
        if members is None:
            return None  # Mutable directory-image members are not bound to fixed descriptors.
        stamps = [_stamp(path, blob.stat()) for path, blob in members]
    else:
        return None
    if None in stamps or not stamps:
        return None
    scope = [target.image, stamps, part.index, part.offset, part.length,
             target.volume, target.snapshot, target.shadow]
    return hashlib.sha256(json.dumps(scope).encode()).hexdigest()


def find(case: Path, backend: object, target: Target, path: str, identity: tuple[int, int]) -> str | None:
    if type(backend) is not WorkerFs:
        return None
    from analizator.worker.tasks.file_sha256 import validate

    try:
        validate(path, list(identity))
        source = _source_id(backend, target)
        if source is None or not 0 <= identity[1] < 2**63:
            return None
        with closing(CaseDB(str(case / "case.db"), readonly=True)) as case_db:
            # Some old checkpoints recorded that an engine calculated a hash
            # without promising a stored SHA-256. Do not flag those as missing.
            matches = case_db._db.execute("""SELECT DISTINCT h.sha256
                FROM file_history_files f JOIN file_history_runs r USING(run_id)
                JOIN file_history_routes route USING(run_id, identity)
                LEFT JOIN file_history_hashes h USING(run_id, identity)
                WHERE f.path=? AND f.inode=? AND f.size=? AND f.allocated=1 AND r.source_id=?
                    AND route.detector='hashes' AND route.state='checked'
                    AND (h.identity IS NOT NULL OR route.reason IN ('digest_saved','reference_known'))
                LIMIT 2""", (path.encode("utf-8", "surrogatepass"), identity[0].to_bytes(8, "big"),
                             identity[1], source)).fetchall()
        if matches and _source_id(backend, target) == source:
            sha = matches[0][0]
            if len(matches) != 1 or type(sha) is not str or len(sha) != 64 or sha.strip("0123456789abcdef"):
                raise SavedDigestIntegrityError
            return sha
    except (OSError, ValueError, RuntimeError, sqlite3.Error):
        pass  # An old database, unavailable metadata or a source change all fall back to the worker.
    return None
