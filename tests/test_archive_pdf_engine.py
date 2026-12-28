"""PDF engine adapters use bounded in-memory buffers and fail explicitly."""
from types import SimpleNamespace

import pytest

from analizator.detect import clamav_lib
from analizator.plugins.standard import yara_scan
from analizator.worker.bootstrap import TMP_ENV
from analizator.worker.tasks import archive_pdf_engine as adapter

PDF = b"%PDF-1.7\n%x benign fixture\n%%EOF"


def test_yara_reports_trusted_rules_and_enforces_bounds(tmp_path, monkeypatch):
    pytest.importorskip("yara_x")
    source = tmp_path / "test.yar"
    source.write_text('rule marker { strings: $text = "benign fixture" condition: $text }', encoding="utf-8")
    (tmp_path / yara_scan.RULES_FILE).write_bytes(yara_scan.compile_rules(str(source))[0])
    monkeypatch.setenv(TMP_ENV, str(tmp_path))
    monkeypatch.setattr(yara_scan, "MAX_SIZE", len(PDF))
    with adapter.archive_pdf_engine("yara") as scan:
        assert scan(PDF, "document.pdf") == (["default:marker"], [])
        assert scan(b"%PDF-1.7\n%%EOF", "clean.pdf") == ([], [])
        assert scan(PDF + b"x", "big.pdf")[1]
    assert set(p.name for p in tmp_path.iterdir()) == {source.name, yara_scan.RULES_FILE}


def test_yara_missing_workspace_or_rules_are_not_no_match(tmp_path, monkeypatch):
    monkeypatch.delenv(TMP_ENV, raising=False)
    with pytest.raises(RuntimeError, match="requires the isolated worker workspace"):
        with adapter.archive_pdf_engine("yara"):
            pytest.fail("missing workspace entered")
    monkeypatch.setenv(TMP_ENV, str(tmp_path))
    with pytest.raises(RuntimeError, match="initialization failed"):
        with adapter.archive_pdf_engine("yara"):
            pytest.fail("missing rule pack entered")


def test_yara_limits_indicators_and_reports_scan_errors(tmp_path, monkeypatch):
    class ScanError(Exception):
        pass

    class Scanner:
        def scan(self, data):
            if data == b"error":
                raise ScanError
            matches = [SimpleNamespace(namespace="rule\nspace", identifier="x" * 1000)
                       for _ in range(adapter.MAX_INDICATORS + 1)]
            return SimpleNamespace(matching_rules=matches)

    monkeypatch.setenv(TMP_ENV, str(tmp_path))
    (tmp_path / yara_scan.RULES_FILE).write_bytes(b"fixture")
    monkeypatch.setattr(yara_scan, "load_yara_x", lambda: SimpleNamespace(
        ScanError=ScanError, Scanner=lambda _: Scanner(), Rules=SimpleNamespace(deserialize_from=lambda _: None)))
    with adapter.archive_pdf_engine("yara") as scan:
        hits, warnings = scan(PDF, "marker.pdf")
        assert len(hits) == adapter.MAX_INDICATORS
        assert all(len(hit) == adapter.MAX_LABEL and "\n" not in hit for hit in hits)
        assert warnings == ["YARA PDF indicators truncated"]
        assert scan(b"error", "broken.pdf") == ([], ["YARA could not scan the PDF"])


def test_clamav_initializes_once_and_always_closes(tmp_path, monkeypatch):
    seen = []

    class Engine:
        def __init__(self, lib, db, workspace, limits, certs):
            seen.append((lib, db, workspace, limits["max_filesize"], certs))

        def scan(self, data, name):
            assert name == "archive-member.pdf"
            seen.append(data)
            if data == b"error":
                raise ValueError("/private/host/path should not be reported")
            if data == b"limit":
                return "Heuristics.Limits.Exceeded.MaxFiles"
            return "Test.PDF.Fixture" if data == PDF else None

        def close(self):
            seen.append("close")

    monkeypatch.setenv(TMP_ENV, str(tmp_path))
    monkeypatch.setattr(clamav_lib, "Engine", Engine)
    library, rules = str(tmp_path / "lib"), str(tmp_path / "rules")
    cfg = {"lib": library, "db": rules, "max_size": len(PDF)}
    with pytest.raises(LookupError):
        with adapter.archive_pdf_engine("clamav", cfg) as scan:
            assert scan(PDF, "some/malicious-looking-file-name.pdf") == (["Test.PDF.Fixture"], [])
            assert scan(b"clean", "none.pdf") == ([], [])
            assert scan(b"error", "broken.pdf") == ([], ["ClamAV could not scan the PDF"])
            assert scan(b"limit", "scan-limit.pdf")[1]
            assert scan(PDF + b"x", "big.pdf")[1]
            raise LookupError("simulated caller interruption")
    assert seen == [(library, rules, str(tmp_path), len(PDF), None), PDF, b"clean", b"error", b"limit", "close"]
    assert not list(tmp_path.iterdir())


def test_clamav_initialization_failures_fail_the_pass(tmp_path, monkeypatch):
    monkeypatch.delenv(TMP_ENV, raising=False)
    with pytest.raises(RuntimeError, match="requires the isolated worker RAM workspace"):
        with adapter.archive_pdf_engine("clamav"):
            pytest.fail("missing workspace entered")
    monkeypatch.setenv(TMP_ENV, str(tmp_path))
    with pytest.raises(RuntimeError, match="requires an installed engine"):
        with adapter.archive_pdf_engine("clamav"):
            pytest.fail("missing engine entered")

    def fail(*_args):
        raise OSError("broken library")

    monkeypatch.setattr(clamav_lib, "Engine", fail)
    with pytest.raises(RuntimeError, match="initialization failed"):
        with adapter.archive_pdf_engine("clamav", {"lib": str(tmp_path), "db": str(tmp_path)}):
            pytest.fail("failed engine entered")
