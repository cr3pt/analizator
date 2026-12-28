# FILE: src/analizator/plugins/standard/unix_shell.py
"""Shell history and cron jobs (T-031a), Linux and macOS.

History: ~/.bash_history ("#<epoch>" lines when HISTTIMEFORMAT was set), ~/.zsh_history
(": <epoch>:<duration>;command", multi-line commands end with a backslash), macOS
~/.zsh_sessions/*.history. Cron: /etc/crontab, /etc/cron.d/*, /var/spool/cron/[crontabs/]<user>,
macOS /usr/lib/cron/tabs/<user> and /private/var/at/tabs/<user>. A cron command or shell command
that downloads and pipes into a shell, or runs from a world-writable directory, is "medium".
"""
import re
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MAX_FILE = 64 << 20
MAX_COMMANDS = 200_000
HISTORY = re.compile(r"^/(?:root|home/(?P<u1>[^/]+)|Users/(?P<u2>[^/]+)|private/var/root)/"
                     r"(?:\.bash_history|\.zsh_history|\.history|\.zsh_sessions/[^/]+\.history)$")
CRON = re.compile(r"^(?:/private)?(?:/etc/crontab|/etc/cron\.d/[^/]+|/var/spool/cron/(?:crontabs/)?(?P<u1>[^/]+)|"
                  r"/usr/lib/cron/tabs/(?P<u2>[^/]+)|/var/at/tabs/(?P<u3>[^/]+))$")
_ZSH = re.compile(r"^: (?P<ts>\d{1,12}):\d+;(?P<cmd>.*)$", re.S)
SUSPICIOUS = re.compile(r"(?:curl|wget|fetch)\b[^|;]*\|\s*(?:ba|z|da)?sh\b|base64\s+(?:-d|--decode)|"
                        r"(?:^|[\s;&|'\"])(?:/tmp|/var/tmp|/dev/shm|/Users/Shared)/|\bnc(?:at)?\b.*\s-e\s|"
                        r"/dev/tcp/|python[\d.]*\s+-c\s|osascript\s+-e")
_SCHEDULE = re.compile(r"^\s*(?P<sched>@\w+|(?:\S+\s+){5})(?P<rest>.+)$")


def _user(m: re.Match[str]) -> str:
    return next((v for k, v in m.groupdict().items() if v), "root")


def history_commands(text: str) -> Iterator[tuple[int | None, str]]:
    ts: int | None = None
    pending = ""
    for line in text.splitlines():
        if pending:
            line, pending = pending + "\n" + line, ""
        if line.endswith("\\") and line.startswith(": "):
            pending = line[:-1]
            continue
        if line.startswith("#") and line[1:].isdigit() and len(line) <= 13:
            ts = int(line[1:]) * 10**9
            continue
        if m := _ZSH.match(line):
            yield int(m["ts"]) * 10**9, m["cmd"]
        elif line.strip():
            yield ts, line
        ts = None


def cron_jobs(text: str, system: bool) -> Iterator[tuple[str, str, str | None]]:
    """(schedule, command, run-as user for /etc/crontab and cron.d)."""
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", s):
            continue
        m = _SCHEDULE.match(s)
        if m is None:
            continue
        rest = m["rest"].strip()
        who = None
        if system:
            who, _, rest = rest.partition(" ")
            rest = rest.strip()
        yield m["sched"].strip(), rest, who


def _read(fs: FileSystem, e: FileEntry) -> str:
    if e.size > MAX_FILE:
        raise OSError(f"{e.size} bytes exceeds {MAX_FILE}")
    return fs.read(e.path, 0, e.size).decode("utf-8", "backslashreplace")


def scan_shell(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str],
               history: bool = True, cron: bool = True) -> Iterator[Artifact]:
    for e in entries:
        if e.kind != "file" or not e.allocated:
            continue
        hm = HISTORY.match(e.path) if history else None
        cm = CRON.match(e.path) if cron else None
        if not hm and not cm:
            continue
        try:
            text = _read(fs, e)
        except OSError as exc:
            errors.append(f"{e.path}: {exc}")
            continue
        if hm:
            for n, (ts, cmd) in enumerate(history_commands(text)):
                if n >= MAX_COMMANDS:
                    errors.append(f"{e.path}: more than {MAX_COMMANDS} commands, rest skipped")
                    break
                bad = bool(SUSPICIOUS.search(cmd))
                yield Artifact("unix.shell", "shell_command", e.path, ts, {
                    "severity": "medium" if bad else "info", "user": _user(hm), "line_no": n + 1,
                    "command": cmd[:4000]}, ("T1059.004",) if bad else ())
        elif cm:
            system = e.path.endswith("/etc/crontab") or "/etc/cron.d/" in e.path
            for sched, cmd, who in cron_jobs(text, system):
                bad = bool(SUSPICIOUS.search(cmd))
                yield Artifact("unix.cron", "cron_job", e.path, e.mtime_ns, {
                    "severity": "medium" if bad else "info", "user": who or _user(cm), "schedule": sched,
                    "command": cmd[:4000]}, ("T1053.003",))
