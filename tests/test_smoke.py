import pytest

from analizator import __version__
from analizator.cli import main


def test_version():
    assert __version__ == "0.0.1"


def test_cli_version_exits_zero(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0
    assert "0.0.1" in capsys.readouterr().out
