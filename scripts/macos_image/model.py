# FILE: scripts/macos_image/model.py
"""What goes onto the synthetic volume, and when (guest clock = event time, so birth time is real)."""
import calendar
import shlex
from dataclasses import dataclass, field

USER, UID, GID = "jdoe", 501, 20
HOME = f"Users/{USER}"
HOST = "MacBook-Pro-Test"


def ts(s: str) -> int:
    """'2026-11-20 10:15:00' (UTC) -> Unix seconds."""
    return calendar.timegm(tuple(int(x) for x in s.replace("-", " ").replace(":", " ").split()) + (0, 0, 0))


@dataclass
class Item:
    path: str               # relative to the volume root, no leading slash
    data: bytes | None      # None = symlink (target in link)
    t: int
    mode: int = 0o644
    uid: int = UID
    gid: int = GID
    link: str = ""


@dataclass
class Plan:
    items: list[Item] = field(default_factory=list)
    xattrs: list[tuple[str, str, bytes]] = field(default_factory=list)
    steps: list[tuple[int, str]] = field(default_factory=list)   # (time, shell command in the VM)
    truth: list[str] = field(default_factory=list)               # README "ground truth" lines

    def add(self, path: str, data: bytes | str, t: int, mode: int = 0o644, uid: int = UID, gid: int = GID) -> None:
        raw = data.encode() if isinstance(data, str) else data
        self.items.append(Item(path, raw, t, mode, uid, gid))

    def root(self, path: str, data: bytes | str, t: int, mode: int = 0o644) -> None:
        self.add(path, data, t, mode, 0, 0)

    def symlink(self, path: str, target: str, t: int) -> None:
        self.items.append(Item(path, None, t, 0o755, 0, 0, target))

    def xattr(self, path: str, name: str, value: bytes) -> None:
        self.xattrs.append((path, name, value))

    def step(self, t: int, cmd: str) -> None:
        self.steps.append((t, cmd))

    def delete(self, path: str, t: int) -> None:
        self.step(t, f"rm -f {q(path)}")

    def note(self, line: str) -> None:
        self.truth.append(line)


def q(path: str) -> str:
    return shlex.quote("/mnt/" + path)
