"""Regression tests for ESE evidence past the historical scan cutoffs."""
from types import SimpleNamespace

from analizator.artifacts.windows_records import browse
from analizator.preview import ese_db, ese_pages
from analizator.preview.ese_pages import FLAG_LEAF, TAG_DEFUNCT, Entry, Header, Pages
from analizator.preview.ese_record import TAG_LONG_VALUE, Column, Table


class Tree(Pages):
    def __init__(self):
        super().__init__(None, Header(0x620, 12, 8192, 3, 80))
        self.reads = []

    def leaf_pages(self, root, defunct=False):
        for number in range(1, 71):
            yield number, self.page_entries(number)[1]

    def page_entries(self, number):
        self.reads.append(number)
        key = (1 if number <= 69 else 2).to_bytes(4, "big")
        offset = ((number - 1) << 20) if number <= 69 else 0
        data = b"x" * (1 << 20) if number <= 69 else b"tail"
        return FLAG_LEAF, [Entry(key + offset.to_bytes(4, "big"), data, 0)]


def test_lazy_long_values_and_no_scan_clipping():
    pages = Tree()
    values = ese_db.long_values(pages, Table("History", 3, lv_fdp=4))
    pages.reads.clear()
    assert values[b"\x02\0\0\0"] == b"tail" and pages.reads == [70]
    col = Column(256, "Url", 12, 0, 65001)
    raw = b"\x01\0\0\0"
    assert len(ese_db._tagged_value(col, raw, TAG_LONG_VALUE, values, set())) == 69 << 20


def test_missing_segment_not_joined_to_invent_a_value():
    pages = Tree()
    warnings = set()
    values = ese_db.long_values(pages, Table("History", 3, lv_fdp=4), warnings=warnings)
    key = b"\x01\0\0\0"
    pages.page_entries = lambda n: (FLAG_LEAF, [Entry(key[::-1] + bytes(4), b"x", TAG_DEFUNCT),
                                              Entry(key[::-1] + bytes(3) + b"\x07", b"tail", 0)])
    assert values.get(key) is None
    assert any("expected offset 0, found 7" in s for s in warnings)


def test_repeated_page_reads_are_not_a_file_size_limit():
    pages = Pages(SimpleNamespace(read=lambda off, n: bytes(n)), Header(0x620, 12, 8192, 3, 2))
    pages.read_pages = 2_000_000
    assert len(pages.raw(1)) == 8192


def test_search_matches_beyond_old_row_and_display_boundaries(monkeypatch):
    fs = SimpleNamespace(stat=lambda path: SimpleNamespace(size=8192),
                         read=lambda *args: bytes(4) + ese_pages.SIGNATURE)
    table = Table("History", 3, [Column(256, "Url", 12, 0, 65001)])

    def rows(pages, t, limit, *, warnings):
        assert limit is None
        for _ in range(200_001):
            yield ["miss"]
        warnings.add("unreadable segment")
        yield ["x" * 8000 + "marker"]

    monkeypatch.setattr(ese_pages, "read_header", lambda src: Header(0x620, 12, 8192, 3, 2))
    monkeypatch.setattr(ese_db, "catalog", lambda pages: [table])
    monkeypatch.setattr(ese_db, "rows", rows)
    errors = []
    hit, = browse(fs, "/test.edb", "marker", False, 1, errors)
    assert hit.data["row"] == 200_001 and not hit.data["truncated"]
    assert hit.data["fields"]["Url"].endswith("marker")
    assert hit.data["match_offsets_chars"] == {"Url": 8000}
    assert "unreadable segment" in errors[0]
