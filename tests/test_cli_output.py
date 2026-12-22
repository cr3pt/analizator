import io

from analizator import cli_output


class Tty(io.StringIO):
    def isatty(self):
        return True


def test_structured_output_is_neutralised_only_on_a_terminal(monkeypatch):
    row = "a,\x1b]0;PWN\x07,\u202egpj\r\n"
    for stream, expected in ((Tty(), "a,\\u001b]0;PWN\\u0007,\\u202egpj\r\n"), (io.StringIO(newline=""), row)):
        monkeypatch.setattr(cli_output.sys, "stdout", stream)
        cli_output.structured_stdout().write(row)
        assert stream.getvalue() == expected
