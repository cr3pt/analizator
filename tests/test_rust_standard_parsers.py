"""Native standard-parser helpers preserve bounded failure behavior."""

import pytest

from analizator.native_core import kernel


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("decode_block_stream", (b"\xff", 16, False)),
        ("reg_index", (b"xx",)),
        ("ntfs_page", (b"", 0)),
    ],
)
def test_native_format_helpers_reject_short_or_malformed_input(name, args):
    helper = kernel(name)
    if helper is None:
        pytest.skip("native extension is not installed")
    with pytest.raises(ValueError):
        helper(*args)


def test_native_carver_rejects_incomplete_png_and_zip():
    helper = kernel("carve_end")
    if helper is None:
        pytest.skip("native extension is not installed")
    assert helper(b"\x89PNG\r\n\x1a\n", True) is None
    assert helper(b"PK\x05\x06" + b"\x00" * 5, False) is None


def test_native_detector_helpers_keep_safe_path_and_text_bounds():
    request = kernel("web_request")
    if request is None:
        pytest.skip("native extension is not installed")
    assert request("GET /safe HTTP/1.1")["request_path"] == "/safe"
    assert "request_path" not in request("GET //host HTTP/1.1")
