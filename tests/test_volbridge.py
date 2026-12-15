"""Volatility 3 bridge (T-059e): locating an install, value conversion, the worker task with a fake
Volatility in the real sandbox, the CLI with a case, and (opt-in) real Volatility on the QEMU sample."""
import datetime
import json
import os
import sqlite3

import pytest

from analizator import cli
from analizator.volbridge import locate
from analizator.volbridge.engine import resolve
from analizator.volbridge.run import finding
from analizator.volbridge.task import validate
from analizator.volbridge.values import convert, first_time_ns
from tests import volbridge_fake

DUMP = b"HEAD" + b"MARK1234" + b"\0" * 4084


@pytest.fixture
def fake_vol(tmp_path):
    return str(volbridge_fake.install(tmp_path / "site"))


@pytest.fixture
def dump(tmp_path):
    p = tmp_path / "mem.raw"
    p.write_bytes(DUMP)
    return str(p)


def _pkg(root, version=None):
    (root / "volatility3" / "framework" / "constants").mkdir(parents=True)
    (root / "volatility3" / "__init__.py").write_text("")
    if version:
        (root / "volatility3" / "framework" / "constants" / "_version.py").write_text(
            "VERSION_MAJOR = {}\nVERSION_MINOR = {}\nVERSION_PATCH = {}\n".format(*version.split(".")))
    return root


def test_root_of_layouts(tmp_path):
    site = _pkg(tmp_path / "venv" / "lib" / "python3.12" / "site-packages", "2.28.2")
    assert locate.root_of(str(tmp_path / "venv")) == str(site.resolve())  # venv / pipx prefix
    assert locate.root_of(str(site)) == str(site.resolve())
    assert locate.root_of(str(site / "volatility3")) == str(site.resolve())
    checkout = _pkg(tmp_path / "checkout")
    (checkout / "vol.py").write_text("")
    assert locate.root_of(str(checkout / "vol.py")) == str(checkout.resolve())
    assert locate.root_of(str(tmp_path / "nothing")) is None
    assert locate.version_of(str(site)) == "2.28.2" and locate.version_of(str(checkout)) == "unknown"


def test_find_order_and_errors(tmp_path, monkeypatch):
    site = _pkg(tmp_path / "a")
    with pytest.raises(locate.VolatilityNotFound):
        locate.find(str(tmp_path / "missing"))
    assert locate.find(str(site)).found_by == "--vol-path"
    monkeypatch.setenv(locate.PATH_ENV, str(site))
    assert locate.find().found_by == locate.PATH_ENV
    monkeypatch.setenv(locate.PATH_ENV, str(tmp_path))
    with pytest.raises(locate.VolatilityNotFound):
        locate.find()


def test_find_from_vol_on_path(tmp_path, monkeypatch):
    prefix = tmp_path / "pipx" / "venvs" / "volatility3"
    site = _pkg(prefix / "lib" / "python3.13" / "site-packages")
    (prefix / "bin").mkdir()
    (prefix / "bin" / "vol").write_text("#!/bin/sh\n")
    os.chmod(prefix / "bin" / "vol", 0o755)
    monkeypatch.delenv(locate.PATH_ENV, raising=False)
    monkeypatch.setenv("PATH", str(prefix / "bin"))
    monkeypatch.setattr(locate.importlib.util, "find_spec", lambda name: None)
    v = locate.find()
    assert v.root == str(site.resolve()) and v.found_by == "vol on PATH"


def test_convert_values():
    class Hex(int):
        pass

    class BaseAbsentValue:
        pass

    class UnreadableValue(BaseAbsentValue):
        pass

    t = datetime.datetime(2026, 1, 2, 3, 4, 5, 6000, tzinfo=datetime.UTC)
    assert convert(Hex(255)) == "0xff" and convert(7) == 7 and convert(True) is True
    assert convert(UnreadableValue()) is None and convert(None) is None
    assert convert(t) == "2026-01-02T03:04:05.006000+00:00"
    assert convert(b"\x01\x02") == "0102" and convert("x" * 5000) == "x" * 4096
    assert first_time_ns([1, "a", t]) == 1767323045006000000
    assert first_time_ns([1, UnreadableValue()]) is None


def test_resolve_plugin_names():
    plugins = {"windows.pslist.PsList": 1, "windows.pstree.PsTree": 2, "windows.malware.malfind.Malfind": 3}
    assert resolve("windows.pslist", plugins) == "windows.pslist.PsList"
    assert resolve("windows.pslist.PsList", plugins) == "windows.pslist.PsList"
    with pytest.raises(LookupError, match="ambiguous"):
        resolve("windows", plugins)
    with pytest.raises(LookupError, match="not found"):
        resolve("linux.pslist", plugins)


def test_finding_and_validate():
    assert finding("windows.malware.malfind.Malfind") == ("medium", ("T1055",))
    assert finding("windows.pslist.PsList") == ("info", ())
    ok = {"size": 1, "vol_root": "/v", "symbol_dirs": [], "plugins": ["a.b"], "max_rows": 1}
    assert validate(ok)["plugins"] == ["a.b"]
    for bad in ({**ok, "plugins": ["a;rm"]}, {**ok, "vol_root": "rel"}, {**ok, "plugins": []},
                {**ok, "extra": 1}, {**ok, "max_rows": 0}, {**ok, "symbol_dirs": ["rel"]}):
        with pytest.raises(ValueError):
            validate(bad)


def test_cli_without_case_in_sandbox(fake_vol, dump, capsys):
    rc = cli.main(["memory", "vol", dump, "--vol-path", fake_vol, "--json", "--plugin", "fake.pslist",
                   "--plugin", "fake.need", "--plugin", "fake.boom", "--plugin", "fake.dumper", "--plugin", "nope"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["volatility"]["version"] == "9.8.7"
    assert out["volatility"]["failed_imports"] == ["volatility3.plugins.broken"]
    by = {p["requested"]: p for p in out["plugins"]}
    assert by["fake.pslist"]["rows"] == 2 and by["fake.pslist"]["columns"][:2] == ["PID", "COMM"]
    assert "requirements not met" in by["fake.need"]["error"] and "--symbols" in by["fake.need"]["error"]
    assert "plugin exploded" in by["fake.boom"]["error"] and "not found" in by["nope"]["error"]
    rows = [r for r in out["rows"] if r["plugin"] == "fake.pslist.PsList"]
    assert rows[0]["row"] == {"PID": 1, "COMM": "MARK1234", "Offset": "0x1000",
                              "CreateTime": "2026-12-15T10:00:00+00:00", "Exit": None}
    assert rows[0]["timestamp_ns"] == 1797328800 * 10**9 and rows[1]["depth"] == 2
    assert any("discarded (100 bytes)" in e for e in out["errors"])


def test_cli_with_case_and_audit(fake_vol, dump, tmp_path, capsys):
    case = tmp_path / "case"
    rc = cli.main(["memory", "vol", dump, "--vol-path", fake_vol, "--case", str(case),
                   "--plugin", "fake.pslist", "--plugin", "fake.malfind"])
    assert rc == 0
    db = sqlite3.connect(case / "case.db")
    kinds = dict(db.execute("SELECT kind, count(*) FROM artifacts WHERE module='volatility' GROUP BY kind").fetchall())
    assert kinds == {"vol_row": 3, "vol_plugin": 2}
    data, attack = db.execute("SELECT data, attack FROM artifacts WHERE kind='vol_row' AND data LIKE '%Malfind%'").fetchone()
    assert json.loads(data)["severity"] == "medium" and "T1055" in attack
    audit = (case / "audit.jsonl").read_text()
    assert "volatility_start" in audit and "volatility_done" in audit and '"9.8.7"' in audit
    assert db.execute("SELECT count(*) FROM evidence").fetchone()[0] == 1


def test_cli_needs_os_or_plugin(fake_vol, dump, capsys):
    assert cli.main(["memory", "vol", dump, "--vol-path", fake_vol]) == 1
    assert "--os" in capsys.readouterr().err


SAMPLE_DIR = os.environ.get("ANALIZATOR_MEMORY_SAMPLE_DIR", "")
REAL_VOL = os.environ.get("ANALIZATOR_VOLATILITY_PATH", "")
ISF = os.environ.get("ANALIZATOR_VOLATILITY_SYMBOLS", "")


@pytest.mark.skipif(not (SAMPLE_DIR and REAL_VOL and ISF), reason="needs ANALIZATOR_MEMORY_SAMPLE_DIR (kernel "
                    "6.8.0-149 sample), ANALIZATOR_VOLATILITY_PATH and ANALIZATOR_VOLATILITY_SYMBOLS")
def test_real_volatility_on_qemu_sample(capsys):
    rc = cli.main(["memory", "vol", os.path.join(SAMPLE_DIR, "guest.elf"), "--symbols", ISF, "--json",
                   "--plugin", "linux.pslist", "--plugin", "linux.sockstat"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and all(p["error"] is None for p in out["plugins"])
    comms = {r["row"]["COMM"] for r in out["rows"] if r["plugin"] == "linux.pslist.PsList"}
    assert {"init", "nc", "kthreadd"} <= comms
    socks = [r["row"] for r in out["rows"] if r["plugin"] == "linux.sockstat.Sockstat"]
    assert any(s["Process Name"] == "nc" and str(s["Source Port"]) == "4444" and s["State"] == "LISTEN" for s in socks)
