# FILE: src/analizator/memory/carve_strings.py
"""String artifacts in physical memory without symbols (T-059c), in the spirit of bulk_extractor:
URLs, e-mail addresses, IPv4 endpoints (address:port), suspicious command lines, bash history
with timestamps. URLs/e-mails/endpoints are counted per unique value and reported at the end."""
import bisect
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from analizator.contracts.types import Artifact
from analizator.timeutil import from_unix_s

MODULE = "memory"
MAX_UNIQUE = 100_000
MAX_VALUE = 2048
_U16 = "utf-16-le"

URL = re.compile(rb"(?:https?|ftp)://[A-Za-z0-9][-A-Za-z0-9.]{0,252}(?::\d{1,5})?(?:/[\x21\x23-\x26\x28-\x3b\x3d\x3f-\x5b\x5d-\x7e]*)?")
EMAIL = re.compile(rb"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b")
ENDPOINT = re.compile(rb"(?<![\d.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})"
                      rb":(\d{1,5})(?![\d])")
HISTORY = re.compile(rb"(?:^|[\n\x00])#(1[4-9]\d{8})\n([\x20-\x7e\t]{1,1000})(?=[\n\x00])")
# (label, ATT&CK technique, pattern over ASCII text); UTF-16LE copies are searched too
SUSPICIOUS = (
    ("powershell encoded command", "T1059.001",
     rb"(?i)powershell(?:\.exe)?[\x20-\x7e]{0,80}\s-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"),
    ("powershell download cradle", "T1059.001",
     rb"(?i)(?:iex|invoke-expression)[\x20-\x7e]{0,40}(?:downloadstring|downloadfile|invoke-webrequest|iwr )"),
    ("certutil download", "T1105", rb"(?i)certutil(?:\.exe)?\s+[\x20-\x7e]{0,40}-urlcache[\x20-\x7e]{0,40}https?://"),
    ("mshta / rundll32 script", "T1218", rb"(?i)(?:mshta(?:\.exe)?\s+(?:https?|javascript|vbscript):|rundll32(?:\.exe)?[\x20-\x7e]{0,40}javascript:)"),
    ("reverse shell", "T1059.004", rb"(?:bash|sh) -i\s*>&\s*/dev/tcp/[\x21-\x7e]{3,80}|\bnc(?:at)? [\x20-\x7e]{0,40}-e /bin/(?:ba)?sh"),
    ("download piped to shell", "T1059.004", rb"(?:curl|wget)\s[\x20-\x7e]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"),
    ("base64 piped to shell", "T1027", rb"base64\s+(?:-d|--decode)[\x20-\x7e]{0,40}\|\s*(?:ba|z)?sh\b"),
)


SUSP = [(label, tech, re.compile(rx)) for label, tech, rx in SUSPICIOUS]


@dataclass(slots=True)
class Tally:
    """Unique values -> [count, first physical address]; capped at MAX_UNIQUE."""
    values: dict[tuple[str, str], list[int]] = field(default_factory=dict)
    dropped: int = 0
    dirty: dict[tuple[str, str], None] = field(default_factory=dict)

    def add(self, kind: str, value: str, phys: int) -> None:
        key = (kind, value[:MAX_VALUE])
        hit = self.values.get(key)
        if hit is not None:
            hit[0] += 1
        elif len(self.values) < MAX_UNIQUE:
            self.values[key] = [1, phys]
        else:
            self.dropped += 1
            return
        self.dirty[key] = None

    def artifacts(self) -> Iterator[Artifact]:
        for (kind, value), (count, phys) in self.values.items():
            yield Artifact(MODULE, f"memory_{kind}", "", None,
                           {"severity": "info", "value": value, "count": count, "phys": phys})


ASCII_RUN = re.compile(rb"[\x20-\x7e\t\n]{6,}")
UTF16_RUN = re.compile(rb"(?:[\x20-\x7e\t\n]\x00){6,}")


@dataclass(frozen=True, slots=True)
class Text:
    """Printable runs of one encoding joined by NUL; maps a text position back to a buffer offset."""
    enc: str
    data: bytes
    text_at: list[int]
    buf_at: list[int]

    def where(self, pos: int) -> int:
        i = bisect.bisect_right(self.text_at, pos) - 1
        step = 1 if self.enc == "ascii" else 2
        return self.buf_at[i] + (pos - self.text_at[i]) * step


def texts(buf: bytes) -> list[Text]:
    """ASCII runs and UTF-16LE runs (as their ASCII bytes): regexes then scan text, not raw memory."""
    out = []
    for enc, rx, step in (("ascii", ASCII_RUN, 1), (_U16, UTF16_RUN, 2)):
        parts, text_at, buf_at, pos = [], [], [], 0
        for m in rx.finditer(buf):
            run = m.group()[::step]
            parts.append(run)
            text_at.append(pos)
            buf_at.append(m.start())
            pos += len(run) + 1
        out.append(Text(enc, b"\x00".join(parts), text_at, buf_at))
    return out


def _matches(ts: list[Text], rx: re.Pattern[bytes]) -> Iterator[tuple[str, int, bytes]]:
    for t in ts:
        for m in rx.finditer(t.data):
            yield t.enc, t.where(m.start()), m.group()


def tally_strings(t: Tally, phys: int, ts: list[Text], is_new: Callable[[int], bool]) -> None:
    for kind, rx in (("url", URL), ("email", EMAIL)):
        for _, at, text in _matches(ts, rx):
            if is_new(at):
                t.add(kind, text.rstrip(b".,;:)]}").decode("ascii", "replace"), phys + at)
    for _, at, text in _matches(ts[:1], ENDPOINT):
        addr, _, port = text.partition(b":")
        if is_new(at) and 0 < int(port) < 65536 and not addr.startswith(b"0."):
            t.add("endpoint", text.decode(), phys + at)


def suspicious(phys: int, ts: list[Text], is_new: Callable[[int], bool]) -> Iterator[Artifact]:
    for label, tech, rx in SUSP:
        for enc, at, text in _matches(ts, rx):
            if is_new(at):
                yield Artifact(MODULE, "memory_cmdline", "", None, {
                    "severity": "medium", "rule": label, "encoding": enc, "phys": phys + at,
                    "text": text[:1000].decode("ascii", "replace")}, (tech,))


def history(phys: int, ts: list[Text], is_new: Callable[[int], bool]) -> Iterator[Artifact]:
    for m in HISTORY.finditer(ts[0].data):
        at = ts[0].where(m.start(1) - 1)
        if is_new(at):
            yield Artifact(MODULE, "memory_shell_history", "", from_unix_s(int(m.group(1))), {
                "severity": "info", "command": m.group(2).decode("ascii", "replace"), "phys": phys + at})
