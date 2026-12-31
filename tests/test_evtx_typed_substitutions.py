"""Check typed BinXML substitutions and the recovery path for damaged fields."""
import random
import struct
from typing import Any
from unittest.mock import patch

import pytest

from analizator.artifacts import evtx_binxml as xml


def chunk(items: list[tuple[int, bytes]]) -> bytes:
    descriptors = b"".join(struct.pack("<HBx", len(raw), kind) for kind, raw in items)
    return bytes(10) + struct.pack("<I", len(items)) + descriptors + b"".join(raw for _, raw in items)


def parse(data: bytes) -> list[Any]:
    parser = xml.Parser(data)
    parser.templates[0] = xml.Node("Event")
    template, stop = parser._template(0, 0)
    assert stop == len(data)
    return template[2]


def test_mixed_widths_and_damaged_values() -> None:
    rng = random.Random(543)
    items = [(kind, rng.randbytes(n)) for kind in (15, 17, 20, 21) for n in range(20)]
    items.extend([(17, bytes(8)), (17, b"\xff" * 8), (17, b"\x01" + bytes(7)), (20, bytes(4))])
    data = chunk(items)
    with patch.object(xml, "_NATIVE", None):
        expected = parse(data)
    actual = parse(data)
    assert actual == expected
    assert list(map(type, actual)) == list(map(type, expected))
    assert actual[-4] is None
    assert actual[-1] == "0x00000000"
    with pytest.raises(xml.BinXmlError):
        parse(data[:-1])


def test_batch_only_defers_short_fields_and_nested_xml() -> None:
    batch = getattr(xml._NATIVE, "typed_substitutions", None)
    if batch is None:
        pytest.skip("requires native typed substitutions")
    items = [(15, bytes(16)), (17, bytes(8)), (20, bytes(4)), (21, bytes(8)),
             (20, b"\xff"), (33, b"\x00")]
    data = chunk(items)
    wrappers = (xml.HexValue, xml.GuidValue, xml.FileTime)
    values, pending, stop = batch(data, 14, len(items), wrappers)
    assert stop == len(data)
    assert [entry[0] for entry in pending] == [4, 5]
    assert list(map(type, values[:4])) == [xml.GuidValue, type(None), xml.HexValue, xml.HexValue]
    assert batch(data[:-1], 14, len(items), wrappers) is None
    assert batch(data, len(data) + 1, 0, wrappers) is None
