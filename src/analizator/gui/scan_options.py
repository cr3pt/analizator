"""Remember unfinished and last completed GUI scan options without storing target credentials."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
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
        raw = actions.settings().value(key)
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

    def remember(self, key: str) -> None:
        prefs = actions.settings()
        prefs.setValue(key, json.dumps([self.disabled, self.hashdb, self.yara, self.clamav, self.preliminary,
                                       self.supplement, 2, self.hashdb_last]))
        prefs.sync()

    def forget(self, key: str) -> None:
        if self.load(key) == self:
            prefs = actions.settings()
            prefs.remove(key)
            prefs.sync()
