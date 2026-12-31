"""Regression tests for order, lazy evaluation and error propagation in Sigma conditions."""
import itertools
import random
from unittest.mock import patch

import pytest

from analizator.detect import sigma_rule as sigma


def test_order_and_short_circuit():
    rng = random.Random(534)
    names = ("a", "b", "c", "d")

    def expression(depth):
        if not depth or rng.randrange(5) == 0:
            return rng.choice((*names, "1 of them", "all of them", "any of a*"))
        if rng.randrange(4) == 0:
            return "not " + expression(depth - 1)
        op = rng.choice((" and ", " or "))
        return "(" + op.join(expression(depth - 1) for _ in range(rng.randint(2, 4))) + ")"

    trace = []

    def predicate(name):
        def evaluate(event):
            trace.append(name)
            return event[name]
        return evaluate

    selectors = {name: predicate(name) for name in names}
    for _ in range(150):
        expr = expression(4)
        match = sigma.condition(expr, selectors)
        with patch.object(sigma, "_logic", None):
            reference = sigma.condition(expr, selectors)
        for bits in itertools.product((False, True), repeat=4):
            row = dict(zip(names, bits, strict=True))
            trace.clear()
            expected = reference(row), trace.copy()
            trace.clear()
            assert (match(row), trace) == expected, expr


def test_predicate_errors():
    def failed(_):
        raise ValueError("predicate failed")

    match = sigma.condition("ok or (ok and fail) or not fail", {"ok": lambda e: e["ok"], "fail": failed})
    assert match({"ok": True})
    with pytest.raises(ValueError, match="predicate failed"):
        match({"ok": False})
    for expression in ("1 of invalid*", "ok and", "not (ok", "ok bad"):
        with pytest.raises(sigma.Unsupported):
            sigma.condition(expression, {"ok": failed})


def test_large_wildcard_group_keeps_last_selection():
    selectors = dict.fromkeys((f"test{i}" for i in range(5000)), lambda _: False)
    selectors["test_last"] = lambda _: True
    assert sigma.condition("1 of test*", selectors)({})


@pytest.mark.skipif(sigma._logic is None, reason="requires Rust 0.13.3")
def test_invalid_program_and_large_group():
    for tokens in ([], [(1, 1)], [(0, 0), (3, 0)], [(0, 0), (0, 1)], [(0, 0), (2, 2**31)], [(4, 1)]):
        with pytest.raises(ValueError):
            sigma._logic(tokens)
    with pytest.raises(IndexError):
        sigma._logic([(0, 8)]).evaluate((), {})
    group = sigma._logic([(0, 0)] * 10000 + [(2, 10000)])
    assert group.evaluate((lambda e: True,), {})
