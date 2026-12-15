# FILE: src/analizator/preview/rtf_parse.py
"""RTF tokenizer and walker (T-055a): text, document info, fields, pictures and objects; nothing rendered.

One pass over the bytes with a group stack. Ignorable and table destinations are skipped, \\binN
payloads jumped over, \\uN and \\'hh decoded with the document code page. Outlook's encapsulated
HTML (\\fromhtml1) keeps \\*\\htmltag contents and drops \\htmlrtf regions, so the result is HTML.
"""
import re
from dataclasses import dataclass, field

TOKEN = re.compile(rb"\\([a-zA-Z]{1,32})(-?\d{1,10})? ?|\\'([0-9a-fA-F]{2})|\\([^a-zA-Z])|([{}])|([\r\n]+)|"
                   rb"([^\\{}\r\n]+)")
SKIP = frozenset({"fonttbl", "colortbl", "stylesheet", "listtable", "listoverridetable", "rsidtbl", "themedata",
                  "colorschememapping", "datastore", "latentstyles", "xmlnstbl", "pgdsctbl", "filetbl",
                  "revtbl", "mmathPr", "wgrffmtfilter", "bkmkstart", "bkmkend"})
INFO = frozenset({"title", "subject", "author", "operator", "keywords", "comment", "doccomm", "company",
                  "manager", "category", "hlinkbase", "generator"})
TIMES = frozenset({"creatim", "revtim", "printim", "buptim"})
TIME_PARTS = {"yr": 0, "mo": 1, "dy": 2, "hr": 3, "min": 4, "sec": 5}
SYMBOLS = {b"~": "\u00a0", b"_": "\u2011", b"-": "", b"\\": "\\", b"{": "{", b"}": "}", b"\n": "\n", b"\r": "\n"}
TEXT_WORDS = {"par": "\n", "line": "\n", "tab": "\t", "cell": "\t", "row": "\n", "sect": "\n\n", "page": "\n",
              "emdash": "\u2014", "endash": "\u2013", "bullet": "\u2022", "lquote": "\u2018", "rquote": "\u2019",
              "ldblquote": "\u201c", "rdblquote": "\u201d", "nestcell": "\t", "nestrow": "\n"}
MAX_DEPTH = 1000
MAX_ITEMS = 1000
MAX_TEXT = 4_000_000


@dataclass(slots=True)
class Group:
    dest: str = ""  # "" = document text; "skip"; or the destination being collected
    uc: int = 1
    htmlrtf: bool = False


@dataclass(slots=True)
class RtfDoc:
    text: list[str] = field(default_factory=list)
    info: dict[str, str] = field(default_factory=dict)
    codepage: int = 1252
    words: set[str] = field(default_factory=set)  # every control word seen (findings)
    fields: list[str] = field(default_factory=list)  # \fldinst texts
    pictures: list[dict[str, object]] = field(default_factory=list)
    objects: list[dict[str, object]] = field(default_factory=list)
    unbalanced: int = 0
    too_deep: bool = False
    fromhtml: bool = False

    def plain(self) -> str:
        return "".join(self.text)[:MAX_TEXT]


class _Walker:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.doc = RtfDoc()
        self.stack = [Group()]
        self.pending = bytearray()  # \'hh bytes, decoded together (DBCS code pages)
        self.skip_chars = 0  # characters still to drop after \uN
        self.buf: dict[str, list[str]] = {}  # text collected per destination
        self.times: dict[str, list[int]] = {}
        self.obj: dict[str, object] | None = None
        self.pict: dict[str, object] | None = None

    @property
    def top(self) -> Group:
        return self.stack[-1]

    def emit(self, s: str) -> None:
        g = self.top
        if g.htmlrtf or g.dest == "skip" or not s or len(self.stack) == 1:  # outside {\rtf ...}: ignored
            return
        if g.dest:
            self.buf.setdefault(g.dest, []).append(s)
        elif len(self.doc.text) < MAX_TEXT // 8:
            self.doc.text.append(s)

    def flush(self) -> None:
        if self.pending:
            self.emit(bytes(self.pending).decode(f"cp{self.doc.codepage}", errors="replace")
                      if _codec_ok(self.doc.codepage) else bytes(self.pending).decode("cp1252", errors="replace"))
            self.pending.clear()

    def chars(self, s: str) -> None:
        if self.skip_chars:
            drop = min(self.skip_chars, len(s))
            self.skip_chars -= drop
            s = s[drop:]
        self.emit(s)

    def run(self) -> RtfDoc:
        pos, n = 0, len(self.data)
        while pos < n:
            m = TOKEN.match(self.data, pos)
            if m is None:  # a lone backslash at the end
                break
            pos = m.end()
            word, num, hexa, sym, brace, _nl, text = m.groups()
            if hexa is not None:
                if self.skip_chars:
                    self.skip_chars -= 1
                else:
                    self.pending.append(int(hexa, 16))
                continue
            self.flush()
            if word is not None:
                pos = self.word(word.decode(), None if num is None else int(num), pos)
            elif sym is not None:
                if sym == b"*" and self.top.dest != "skip":
                    self.top.dest = "star"  # ignorable destination: decided by the next word
                else:
                    self.chars(SYMBOLS.get(sym, ""))
            elif brace == b"{":
                if len(self.stack) >= MAX_DEPTH:
                    self.doc.too_deep = True
                    break
                g = self.top
                self.stack.append(Group("skip" if g.dest in ("skip", "star") else g.dest, g.uc, g.htmlrtf))
            elif brace == b"}":
                self.close()
            elif text is not None:
                self.chars(text.decode("latin-1") if self.top.dest in ("objdata", "pictdata")
                           else text.decode(f"cp{self.doc.codepage}" if _codec_ok(self.doc.codepage) else "cp1252",
                                            errors="replace"))
        self.flush()
        self.doc.unbalanced += len(self.stack) - 1
        return self.doc

    def word(self, w: str, num: int | None, pos: int) -> int:
        from analizator.preview.rtf_words import control_word

        return control_word(self, w, num, pos)

    def close(self) -> None:
        if len(self.stack) == 1:
            self.doc.unbalanced += 1
            return
        g = self.stack.pop()
        if g.dest != self.top.dest:
            from analizator.preview.rtf_words import end_destination

            end_destination(self, g.dest)


def _codec_ok(cp: int) -> bool:
    import codecs

    try:
        codecs.lookup(f"cp{cp}")
    except LookupError:
        return False
    return True


def parse(data: bytes) -> RtfDoc:
    return _Walker(data).run()
