"""Parity of the optional extension with the reference BinXML value decoder."""

import gzip
import random
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from analizator.artifacts import evtx_binxml as xml
from scripts.benchmark_evtx import SAMPLE, decode, verify_events


@pytest.mark.parametrize("error", [ImportError, OSError])
def test_unavailable_extension(error):
    with patch.object(xml, "import_module", side_effect=error):
        assert xml._load_native() is None


@pytest.mark.parametrize("api", [0, 1, 2])
def test_incompatible_or_incomplete_extension(api):
    with patch.object(xml, "import_module", return_value=SimpleNamespace(API_VERSION=api)):
        assert xml._load_native() is None


def test_scalar_parity():
    native = pytest.importorskip("analizator_evtx")
    assert xml._NATIVE is native
    rng = random.Random(273)
    for size in [*range(80), 1027, 1028, 65535]:
        for raw in (rng.randbytes(size), b"\xff" * size, bytes(size)):
            for kind in (0x0F, 0x13):
                with patch.object(xml, "_NATIVE", None):
                    reference = xml.value(kind, raw)
                result = xml.value(kind, raw)
                assert type(result) is type(reference)
                assert result == reference
    with pytest.raises(ValueError):
        native.guid(b"short")


def test_complete_event_parity():
    pytest.importorskip("analizator_evtx")
    data = gzip.decompress(SAMPLE.read_bytes())
    with patch.object(xml, "_NATIVE", None):
        reference = decode(data)
    actual = decode(data)
    verify_events(actual)
    assert actual == reference


def test_utf16_parity():
    native = pytest.importorskip("analizator_evtx")
    if not hasattr(native, "utf16"):
        pytest.skip("requires extension 0.2 or newer")
    rng = random.Random(274)
    samples = [rng.randbytes(n) for n in range(257)]
    samples += [b"\x00\xd8A", b"\x00\xdc", "a\0😀\0\0".encode("utf-16-le")]
    for raw in samples:
        expected = raw.decode("utf-16-le", "replace").rstrip("\0")
        assert native.utf16(raw) == xml.value(1, raw) == expected


@pytest.mark.parametrize("backend", [None, SimpleNamespace(API_VERSION=1)])
def test_utf16_fallback(backend):
    with patch.object(xml, "_NATIVE", backend):
        assert xml.value(1, b"a\0\0\0") == "a"
        assert xml.value(1, b"\x00\xd8A") == "\ufffd"


@pytest.mark.parametrize("value", [None, "", 0, False, "text", ["a", "b"]])
def test_leaf_substitution(value):
    node = xml.Node("Data", children=[xml.Sub(0, 1, False)])
    children = value if isinstance(value, list) else [value]
    expected = [xml.Node("Data", children=[] if x in (None, "") else [x]) for x in children]
    assert xml.instantiate(node, [value]) == expected
    node.children[0].optional = True
    assert xml.instantiate(node, [value]) == ([] if value in (None, "") else expected)
