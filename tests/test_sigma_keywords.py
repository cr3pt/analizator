"""Cross-field keyword matching must preserve Sigma's string and regex semantics."""
import random
from unittest.mock import patch

import pytest

from analizator.detect import sigma_rule as sigma


def test_native_keyword_decisions():
    if not hasattr(sigma._literals, "keywords"):
        pytest.skip("requires native keywords 0.13.2")
    match = sigma._literals(["CMD.EXE", "shell"], 1, False, False).keywords
    assert match(["cmd.", "exe"]) is False
    assert match([""] * 300 + ["PowerShell"]) is True
    assert match(["x" * 100000 + "Cmd.Exe"]) is True
    assert match(["ABCDEF", "G"]) is False
    assert match([]) is False
    for value in ("ſhell", "\udcff", 12, None):
        assert match([value]) is None


@pytest.mark.parametrize("words", [
    ["cmd.exe", "Shell"], ["", "abc"], ["x\ny", "a\0b"], ["i", "s"], ["c?d*", r"file\*"],
    ["żółć", "test"], [True, 123, "test"],
])
def test_keyword_parity(words):
    with patch.object(sigma, "_literals", None):
        reference = sigma.selection(words)
    match = sigma.selection(words)
    rng = random.Random(533)
    values = ["cmd.", "exe", "Cmd.ExE", "ſhell", "ı", "İ", "A\0B", "\udc00", "x\nY", "ŻÓŁĆ",
              "", [], None, 123, {"cmd.exe": 1}, ["shell"], True]
    for _ in range(250):
        event = {str(i): rng.choice(values) for i in range(rng.randrange(9))}
        assert match(event) == reference(event)


def test_keyword_fallback_and_malformed_input():
    with patch.object(sigma, "_literals", object()):
        assert sigma.selection(["i"])({"text": "İ"})
    assert not sigma.selection(["cmd.exe"])({"a": ["cmd.exe"], "b": "cmd.", "c": "exe"})
    with pytest.raises(sigma.Unsupported):
        sigma.selection(["cmd.exe", {"x": "y"}])
