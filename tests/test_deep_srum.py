"""SRUM discovery by binary catalog, including renamed evidence and ESE lookalikes."""

import gzip
from collections import Counter
from pathlib import Path

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard import deep_srum as ds
from analizator.plugins.standard.deep_formats import scan_deep_formats
from analizator.plugins.standard.windows_activity import Source, srum

DATA = Path(__file__).parent / "data" / "ese"
RENAMED = "/Users/Analyst/Exports/observations.bin"


class Evidence:
    def __init__(self, data):
        self.data = data
        self.bytes_read = 0

    def read(self, path, offset, length):
        assert path == RENAMED
        self.bytes_read += length
        return self.data[offset:offset + length]


def fixture(name):
    return gzip.decompress((DATA / f"{name}.gz").read_bytes())


def detect(fs, *, path=RENAMED, size=None, allocated=True):
    errors = []
    entry = FileEntry(path, 1, "file", len(fs.data) if size is None else size, allocated)
    return list(ds.scan_renamed_srum(fs, entry, fs.data[:16], errors)), errors


def test_detect_real_renamed_srum_and_preserve_standard_rows():
    fs = Evidence(fixture("SRUDB.dat"))
    errors = []
    recovered = list(scan_deep_formats(fs, [FileEntry(RENAMED, 1, "file", len(fs.data))], errors))
    assert not errors
    assert Counter(a.kind for a in recovered) == {
        "srum_resources": 16183, "srum_network": 1840,
        "srum_connectivity": 260, "srum_network_total": 71,
    }
    assert all(a.source_path == RENAMED for a in recovered)
    assert all(a.module == "windows.activity" for a in recovered)
    assert all(a.data["discovery"] == "deep_signature" for a in recovered)
    standard = list(srum(Source(fs, RENAMED, len(fs.data))))
    assert [(a.kind, a.timestamp_ns, {k: v for k, v in a.data.items() if k != "discovery"})
            for a in recovered] == [(a.kind, a.timestamp_ns, a.data) for a in standard]


@pytest.mark.parametrize("name", ["WebCacheV01.dat", "Catalog1.edb"])
def test_other_genuine_ese_catalogs_are_not_srum(name, monkeypatch):
    fs = Evidence(fixture(name))

    def fail(*args):
        pytest.fail("unrelated ESE must not enter the SRUM row parser")

    monkeypatch.setattr(ds, "srum_tables", fail)
    assert detect(fs) == ([], [])
    assert 668 < fs.bytes_read < len(fs.data)


def test_known_filename_and_unallocated_are_excluded_before_reads():
    fs = Evidence(fixture("SRUDB.dat"))
    assert detect(fs, path="/Windows/System32/sru/SRUDB.DAT") == ([], [])
    assert detect(fs, allocated=False) == ([], [])
    assert fs.bytes_read == 0


def test_recognized_srum_in_large_sparse_file():
    fs = Evidence(fixture("SRUDB.dat"))
    recovered, errors = detect(fs, size=(512 << 20) + len(fs.data))
    assert not errors and len(recovered) == 18_354
    assert 1 << 20 < fs.bytes_read < 512 << 20


def test_unreadable_catalog_is_reported():
    fs = Evidence(fixture("SRUDB.dat")[:668])
    recovered, errors = detect(fs, size=1 << 20)
    assert not recovered and RENAMED in errors[0] and "catalog" in errors[0]


def test_named_srum_is_fallback_only_without_confirmed_activity_stage(monkeypatch):
    fs = Evidence(fixture("SRUDB.dat"))
    named = "/Windows/System32/sru/SRUDB.DAT"
    data = fs.data
    entry = FileEntry(named, 1, "file", len(data))
    monkeypatch.setattr(fs, "read", lambda path, offset, length: data[offset:offset + length])
    errors = []
    assert list(scan_deep_formats(fs, [entry], errors, covered=frozenset({"winactivity"}))) == []
    recovered = list(scan_deep_formats(fs, [entry], errors))
    assert len(recovered) == 18_354
    assert {row.source_path for row in recovered} == {named}
    assert not errors
