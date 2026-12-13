# FILE: src/analizator/preview/html_text.py
"""HTML to plain text for mail previews (T-044g): nothing is rendered or fetched.

The HTML is only tokenized (html.parser); scripts and styles are dropped, links and remote
resources are listed so the examiner sees what a mail client WOULD have loaded.
"""
from html.parser import HTMLParser

BLOCK = frozenset({"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "blockquote",
                   "pre", "hr"})
SKIP = frozenset({"script", "style", "head", "title", "noscript", "template"})
MAX_ITEMS = 2000


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.links: list[tuple[str, str]] = []  # (kind, url)
        self.scripts = 0
        self.forms = 0
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): v or "" for k, v in attrs}
        if tag in SKIP:
            self._skip += 1
            self.scripts += tag == "script"
        if tag in BLOCK:
            self.out.append("\n")
        if tag == "form":
            self.forms += 1
        if len(self.links) < MAX_ITEMS:
            if tag == "a" and a.get("href"):
                self.links.append(("link", a["href"]))
            for key in ("src", "background", "poster"):
                if a.get(key):
                    self.links.append((f"{tag} {key} (blocked)", a[key]))
            if tag == "link" and a.get("href"):
                self.links.append(("stylesheet (blocked)", a["href"]))
            if any(k.startswith("on") for k in a):
                self.scripts += 1

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag in SKIP:
            self._skip -= 1

    def handle_endtag(self, tag: str) -> None:
        if tag in SKIP and self._skip:
            self._skip -= 1
        if tag in BLOCK:
            self.out.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.out.append(data)


def html_to_text(html: str) -> tuple[str, list[tuple[str, str]], int, int]:
    """(text, [(kind, url)], script indicators, forms)."""
    p = _Parser()
    try:
        p.feed(html)
        p.close()
    except (AssertionError, ValueError):  # html.parser on broken markup
        pass
    lines = [" ".join(line.split()) for line in "".join(p.out).splitlines()]
    text = "\n".join(line for i, line in enumerate(lines) if line or (i and lines[i - 1]))
    return text.strip(), p.links, p.scripts, p.forms
