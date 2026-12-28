"""Internet Shortcut analysis without opening the shortcut or emitting its raw URL."""

import json

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard import windows_url
from analizator.worker.tasks.fs_scan import scan_artifacts


def shortcut(url, encoding="utf-8"):
    return f"[InternetShortcut]\r\nURL={url}\r\n".encode(encoding)


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "cp1252"])
def test_worker_winactivity_emits_only_validated_network_origin(encoding):
    path = "/Users/Analyst/Favorites/Example.URL"
    raw = shortcut("https://analyst:my-secret@example.test:8443/path-secret?token=café#private", encoding)

    class Evidence:
        def walk(self, path="/"):
            yield FileEntry("/unallocated.url", 1, "file", len(raw), allocated=False)
            yield FileEntry("/Users/Analyst/Favorites/Example.URL", 2, "file", len(raw))

        def read(self, found, offset, length):
            assert (found, offset, length) == (path, 0, len(raw))
            return raw

    errors = []
    hits = list(scan_artifacts(Evidence(), {"detectors": ["winactivity"], "scan_no_precount": True}, errors))
    assert not errors
    hit, = hits
    assert (hit.module, hit.kind, hit.source_path) == ("windows.activity", "internet_shortcut", path)
    assert hit.timestamp_ns is None
    assert hit.data == {
        "severity": "info", "target_scheme": "https", "target_class": "network",
        "target_host": "example.test", "target_port": 8443, "target_payload_redacted": True,
    }
    assert not any(token in json.dumps(hit.data) for token in ("analyst", "my-secret", "path-secret", "token", "private"))


@pytest.mark.parametrize(("url", "scheme", "category"), [
    ("file:///C:/Users/Analyst/Private", "file", "file"),
    ("mailto:analyst@example.test?subject=private", "mailto", "other"),
])
def test_local_and_other_payloads_are_not_reported(url, scheme, category):
    assert windows_url.internet_shortcut(shortcut(url)) == {
        "target_scheme": scheme, "target_class": category,
        "target_host": None, "target_port": None, "target_payload_redacted": True,
    }


@pytest.mark.parametrize("data", [
    b"[Other]\nURL=https://example.test/",
    b"[InternetShortcut]\nURL=https://one.test/\nURL=https://two.test/",
    b"[InternetShortcut]\nURL=https://example.test:99999/",
    b"[InternetShortcut]\nURL=https://example.test:\x00/",
    b"[InternetShortcut]\nURL=https:///no-host",
    b"[InternetShortcut]\nURL=https://abc%40private.test/",
    b"x" * (windows_url.MAX_URL_FILE + 1),
])
def test_bad_or_oversized_shortcuts_are_rejected_without_storing_values(data):
    with pytest.raises(ValueError) as error:
        windows_url.internet_shortcut(data)
    msg = str(error.value)
    assert "private" not in msg and "example.test" not in msg


def test_case_summary_only_shows_scheme_and_host():
    from analizator.gui.casedata import artifact_summary

    info = windows_url.internet_shortcut(shortcut("https://example.test/secret?credential=redacted"))
    assert artifact_summary("windows.activity", "internet_shortcut", info) == "https · example.test"
