"""Standard parser implementation layout."""

from importlib import import_module

from analizator.plugins.registry import BUILTINS


def test_standard_entrypoints_are_implemented_in_the_package():
    for spec in BUILTINS:
        if spec.parser_module:
            assert spec.parser_module.startswith("analizator.plugins.standard.")
            parser = import_module(spec.parser_module)
            for name in spec.entrypoints:
                assert callable(getattr(parser, name))
