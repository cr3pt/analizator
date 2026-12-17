"""Audit R5, R6, R10. No external service, real worker or FUSE needed."""
import json
from argparse import Namespace
from unittest.mock import patch

import pytest

from analizator import commands_llm, commands_recover
from analizator.cli_output import print_row
from analizator.expose import MAX_OFFSET, SourceError, Window, WorkerSource


def test_consent_before_case_or_connection():
    with patch.object(commands_llm, "_open") as opened, patch.object(commands_llm, "_provider") as provider:
        with pytest.raises(ValueError, match="--send-case-context"):
            commands_llm.cmd_run(Namespace(send_case_context=False))
        opened.assert_not_called()
        provider.assert_not_called()


def test_terminal_fields_keep_controls_out_of_rows_and_preserve_json(capsys):
    path = "/file\x1b\n\t\u202e"
    print_row(path, "ok")
    assert capsys.readouterr().out == r"/file\u001b\u000a\u0009\u202e" + "\tok\n"
    records = [dict(file=path, path=path, size=1, sha256="x", error=path)]
    commands_recover._print(Namespace(json=False), "out", records, [])
    text = capsys.readouterr().out
    assert len(text.splitlines()) == 2 and text.count("\t") == 4 and "\x1b" not in text
    commands_recover._print(Namespace(json=True), "out", records, [])
    assert json.loads(capsys.readouterr().out)["files"] == records


class Server:
    def __init__(self, value):
        self.value = value

    def serve(self, request, sink):
        self.on_view_size(self.value)
        assert request() is None
        return []


@pytest.mark.parametrize("value", [True, -1, 0, 7.0, 11, MAX_OFFSET])
def test_bad_size(value):
    with pytest.raises(SourceError, match="invalid view size"):
        WorkerSource(Server(value), 10, allow_smaller=True)


def test_smaller_only_for_transformed_views():
    with pytest.raises(SourceError):
        WorkerSource(Server(7), 10)
    source = WorkerSource(Server(7), 10, allow_smaller=True)
    try:
        assert source.size == 7
        with pytest.raises(SourceError):
            source._set_size(6)
        with pytest.raises(SourceError):
            Window(source, 1, 7)
    finally:
        source.close()
