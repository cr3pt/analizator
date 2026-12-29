"""Remember unfinished and last completed GUI scan options without storing target credentials."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass, replace
from pathlib import Path

from analizator.gui import actions
from analizator.gui.jobs import Target


def settings_key(case: Path, target: Target, *, finished: bool = False) -> str:
    fields = [str(case.resolve()), str(Path(target.image).absolute()), target.partition,
              target.volume, target.snapshot, target.shadow]
    key = hashlib.sha256(json.dumps(fields).encode()).hexdigest()
    namespace = "last-scan" if finished else "unfinished-scan"
    return f"{namespace}/{key}"


@dataclass(frozen=True)
class ScanOptions:
    disabled: tuple[str, ...]
    hashdb: str | None
    yara: str | None
    clamav: str | None
    preliminary: bool
    supplement: bool = False
    hashdb_last: bool = False

    @classmethod
    def load(cls, key: str) -> ScanOptions | None:
        return cls.decode(actions.settings().value(key))

    @classmethod
    def decode(cls, raw: object) -> ScanOptions | None:
        if not isinstance(raw, str) or len(raw) > 32768:
            return None
        try:
            values = json.loads(raw)
            if (not isinstance(values, list) or len(values) not in (5, 6, 7, 8)
                    or (len(values) >= 7 and (type(values[6]) is not int or values[6] != len(values) - 6))):
                return None
            disabled, hashdb, yara, clamav, preliminary = values[:5]
            supplement = values[5] if len(values) >= 6 else False
            hashdb_last = values[7] if len(values) == 8 else False
            if (not isinstance(disabled, list) or not all(isinstance(n, str) for n in disabled)
                    or any(v is not None and not isinstance(v, str) for v in (hashdb, yara, clamav))
                    or type(preliminary) is not bool or type(supplement) is not bool or type(hashdb_last) is not bool):
                return None
            if len(values) < 7:
                # A legacy choice cannot have selected a detector that did not exist.
                disabled = list(dict.fromkeys([*disabled, "postgresql", "redis", "ssh"]))
            return cls(tuple(disabled), hashdb, yara, clamav, preliminary, supplement, hashdb_last)
        except (ValueError, TypeError):
            return None

    def encode(self) -> str:
        return json.dumps([self.disabled, self.hashdb, self.yara, self.clamav, self.preliminary,
                           self.supplement, 2, self.hashdb_last])

    def remember(self, key: str) -> None:
        prefs = actions.settings()
        prefs.setValue(key, self.encode())
        prefs.sync()

    def forget(self, key: str) -> None:
        if self.load(key) == self:
            prefs = actions.settings()
            prefs.remove(key)
            prefs.sync()


@dataclass(frozen=True)
class KnownPass:
    """GUI continuation for a durable worker checkpoint; never saves unlock credentials."""
    token: str
    options: ScanOptions
    clamav_skipped: bool = False

    @staticmethod
    def key(case: Path, target: Target) -> str:
        # A whole raw volume is partition zero in the scan audit.
        return "nsrl-review/" + settings_key(case, replace(target, partition=target.partition or 0))

    @classmethod
    def load(cls, case: Path, target: Target) -> KnownPass | None:
        from analizator.scan_priority import REVIEW_MARKER, review_key

        raw = actions.settings().value(cls.key(case, target))
        if not isinstance(raw, str) or len(raw) > 65536:
            return None
        try:
            token, raw_opts, skipped = json.loads(raw)
            options = ScanOptions.decode(raw_opts)
            if (not isinstance(token, str) or not review_key([REVIEW_MARKER + token])
                    or type(skipped) is not bool or not options or not options.hashdb
                    or options.hashdb_last or options.supplement or (skipped and options.clamav)):
                return None
            return cls(token, options, skipped)
        except (ValueError, TypeError):
            return None

    @classmethod
    def ready(cls, case: Path, target: Target) -> KnownPass | None:
        from analizator.scan_priority import (
            FUSED_HASH_POLICY,
            REVIEW_MARKER,
            review_key,
            review_options_stamp,
            review_scope_key,
        )

        pending = cls.load(case, target)
        try:
            with closing(sqlite3.connect((case / "case.db").resolve().as_uri() + "?mode=ro",
                                         uri=True, timeout=0.25)) as db:
                scope = review_scope_key(target.image, target.partition, target.volume, target.snapshot, target.shadow)
                handoff = db.execute("SELECT value FROM case_meta WHERE key=?", (scope,)).fetchone()
                if handoff is not None:
                    raw = handoff[0]
                    if not isinstance(raw, str) or len(raw) > 1024:
                        return None
                    token, stamp, skipped = json.loads(raw)
                    if (not isinstance(token, str) or not review_key([REVIEW_MARKER + token])
                            or type(skipped) is not bool):
                        return None
                    if pending is None or pending.token != token:
                        options = ScanOptions.load(settings_key(case, target))
                        if options is None and target.partition in (0, None):
                            other = replace(target, partition=None if target.partition == 0 else 0)
                            options = ScanOptions.load(settings_key(case, other))
                        if not options or not options.hashdb or options.supplement or options.hashdb_last:
                            return None
                        pending = cls(token, replace(options, clamav=None) if skipped else options, skipped)
                    options = pending.options
                    if review_options_stamp(options.disabled, options.hashdb, options.yara, options.clamav,
                                            options.preliminary) != stamp or pending.clamav_skipped != skipped:
                        return None
                if pending is None:
                    return None
                row = db.execute("""SELECT 1 FROM case_meta WHERE key IN (?,?)
                    AND CASE WHEN json_valid(value) THEN json_type(value,'$.nsrl_review')='true'
                        AND json_extract(value,'$.hash_policy')=? ELSE 0 END
                    LIMIT 1""", (pending.token, "final:" + pending.token, FUSED_HASH_POLICY)).fetchone()
        except (OSError, sqlite3.Error, ValueError, TypeError):
            return None
        return pending if row is not None else None

    def remember(self, case: Path, target: Target) -> None:
        prefs = actions.settings()
        prefs.setValue(self.key(case, target), json.dumps([self.token, self.options.encode(), self.clamav_skipped]))
        prefs.sync()

    def forget(self, case: Path, target: Target) -> None:
        if self.load(case, target) == self:
            prefs = actions.settings()
            prefs.remove(self.key(case, target))
            prefs.sync()
