# FILE: tests/test_gui_jobs.py
"""Qt-free GUI layer (T-040a): CLI job builder, read-only case view, scan --progress, bare launch."""
import json
import os
import subprocess
import sys

import pytest

from analizator import cli, commands_fs
from analizator.casedb import CaseDB
from analizator.cli import build_parser, main
from analizator.contracts.types import Artifact, FileEntry
from analizator.gui import jobs
from analizator.gui.casedata import CaseView, load_timeline, matches

NS = 1_000_000_000
TREE = {"/a.plist": ("file", b"<plist/>"), "/Library": ("dir", b""), "/Library/LaunchAgents": ("dir", b""),
        "/Library/LaunchAgents/x.plist": ("file", b"<plist/>")}


class FakeFs:
    fs_type = "fake"

    def walk(self, path="/"):
        base = path.rstrip("/")
        kids = sorted(x for x in TREE if x.rsplit("/", 1)[0] == base)
        for p in kids:
            yield FileEntry(p, 1, TREE[p][0], len(TREE[p][1]), True, mtime_ns=2 * NS)
        for p in kids:
            if TREE[p][0] == "dir":
                yield from self.walk(p)

    def read(self, path, offset, size):
        return TREE[path][1][offset : offset + size]

    def stat(self, path):
        return FileEntry(path, 1, TREE[path][0], len(TREE[path][1]), True)


@pytest.fixture
def blank(tmp_path, monkeypatch):
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda img, part: FakeFs())
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    p = tmp_path / "blank.dd"
    p.write_bytes(bytes(64 * 512))
    return str(p)


def run(job: jobs.Job) -> int:
    return main(list(job.args))


def test_case_dir_suffix_and_target_args(tmp_path):
    assert jobs.case_dir(str(tmp_path / "sprawa")).endswith("sprawa.noindex")
    assert jobs.case_dir(str(tmp_path / "s.noindex")) == str(tmp_path / "s.noindex")
    with pytest.raises(ValueError):
        jobs.case_dir("/")
    assert jobs.Target("x.dd", 2, 1).args() == ["x.dd", "--partition", "2", "--volume", "1"]
    assert jobs.Target("x.dd").args() == ["x.dd"]
    assert jobs.hash_job("c", "x.dd").argv()[:4] == [sys.executable, "-I", "-m", "analizator"]


def test_detector_help_covers_every_detector():
    helps = jobs.detector_help()
    assert list(helps) == [n for _, n in commands_fs.SCAN_DETECTORS]
    assert "TCC" in helps["tcc"]


def test_scan_job_validation_and_parse(tmp_path):
    names = list(jobs.detector_help())
    job = jobs.scan_job("c.noindex", jobs.Target("x.dd", 1), ["fsevents", "spotlight"], examiner="M",
                        hashdb="h.db", tz="Europe/Warsaw")
    a = build_parser().parse_args(list(job.args))
    assert a.no_fsevents and a.no_spotlight and not a.no_tcc and a.progress
    assert (a.partition, a.hashdb, a.tz, a.examiner) == (1, "h.db", "Europe/Warsaw", "M")
    with pytest.raises(ValueError, match="unknown"):
        jobs.scan_job("c", jobs.Target("x"), ["nope"])
    with pytest.raises(ValueError, match="no detectors"):
        jobs.scan_job("c", jobs.Target("x"), names)
    assert jobs.scan_job("c", jobs.Target("x"), names, yara="r.yar")
    clam = build_parser().parse_args(list(jobs.scan_job("c", jobs.Target("x"), names, clamav="system").args))
    assert clam.clamav == "system" and clam.clamav_max_size == 100


def test_other_jobs_parse():
    p = build_parser()
    t = p.parse_args(list(jobs.timeline_job("c", jobs.Target("x.dd"), "o.json").args))
    assert (t.format, t.out) == ("json", "o.json")
    assert p.parse_args(list(jobs.report_job("c", "r.PDF").args)).format == "pdf"
    assert p.parse_args(list(jobs.report_job("c", "r.html", tz="UTC").args)).format == "html"
    assert p.parse_args(list(jobs.verify_job("c").args)).file.endswith("audit.jsonl")
    n = p.parse_args(list(jobs.note_job("c", ("file", "1:/a/b"), "hi").args))
    assert (n.evidence, n.file, n.text) == (1, "/a/b", "hi")
    g = p.parse_args(list(jobs.tag_job("c", ("artifact", "3"), "x", remove=True).args))
    assert (g.artifact, g.name, g.remove) == (3, "x", True)
    with pytest.raises(ValueError):
        jobs.note_job("c", ("bogus", "1"), "x")


def test_full_flow_through_jobs_and_case_view(blank, tmp_path, capsys):
    case = jobs.case_dir(str(tmp_path / "flow"))
    assert run(jobs.hash_job(case, blank, "Marcin")) == 0
    view = CaseView(case)
    (ev,) = view.evidence()
    assert ev.path == blank and len(ev.sha256) == 64 and ev.label.startswith("#1 blank.dd")
    assert run(jobs.scan_job(case, jobs.Target(blank), ["signatures"])) == 0
    assert "progress: 0 artifacts (detectors)" in capsys.readouterr().err
    arts = view.artifacts("Europe/Warsaw")
    assert arts and all(r["module"] == "detect.launchd" for r in arts)
    aid = str(arts[0]["id"])
    assert run(jobs.tag_job(case, ("artifact", aid), "ważne")) == 0
    assert run(jobs.note_job(case, ("evidence", "1"), "opis")) == 0
    assert view.artifacts()[0]["tags"] == "ważne"
    kinds = {(r["type"], r["text"]) for r in view.annotations()}
    assert {("tag", "ważne"), ("note", "opis")} <= kinds
    out = str(view.exports_dir() / "t.json")
    os.makedirs(view.exports_dir())
    assert run(jobs.timeline_job(case, jobs.Target(blank), out)) == 0
    rows = load_timeline(out, "Europe/Warsaw")
    assert any(r["path"] == "/a.plist" and r["time"].startswith("1970-01-01T01:00:02") for r in rows)
    assert run(jobs.report_job(case, str(view.exports_dir() / "r.html"))) == 0
    assert run(jobs.verify_job(case)) == 0 and view.verify().ok


def test_case_view_hostile_and_readonly(tmp_path):
    with pytest.raises(ValueError):
        CaseView(str(tmp_path))
    db = CaseDB(str(tmp_path / "case.db"))
    db.add_artifact(Artifact("m\x1b[31m", "k", "/p\x07", 5 * NS, {"severity": "high"}, ("T1543",)))
    db.add_artifact(Artifact("m", "k", "/q", None, {}, ()))
    db.close()
    rows = CaseView(str(tmp_path)).artifacts()
    assert rows[0]["severity"] == "high" and "\x1b" not in rows[0]["module"] and "\x07" not in rows[0]["path"]
    assert rows[1]["time"] == "" and matches(rows[0], "T1543", ["attack"]) and not matches(rows[1], "zz", ["path"])
    assert matches(rows[1], "  ", ["path"])
    assert not (tmp_path / "audit.jsonl").exists()


def test_load_timeline_rejects_garbage(tmp_path):
    p = tmp_path / "t.json"
    p.write_text(json.dumps([{"ts_ns": True}, {"ts_ns": NS, "path": "/x\x1b"}, "junk"]))
    rows = load_timeline(str(p))
    assert len(rows) == 1 and rows[0]["path"] == "/x\\u001b"
    p.write_text("{}")
    with pytest.raises(ValueError):
        load_timeline(str(p))


def test_bare_command_opens_gui_only_with_display(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["analizator"])
    monkeypatch.setattr(cli.importlib.util, "find_spec", lambda name: object())
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert not cli._wants_gui(None)
    monkeypatch.setenv("DISPLAY", ":0")
    assert cli._wants_gui(None) and not cli._wants_gui([])
    monkeypatch.setattr(sys, "argv", ["analizator", "ls"])
    assert not cli._wants_gui(None)
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(sys, "argv", ["analizator"])
    monkeypatch.setattr(cli.importlib.util, "find_spec", lambda name: None)
    assert not cli._wants_gui(None)


def test_python_m_entry_point():
    out = subprocess.run([sys.executable, "-m", "analizator", "--version"], capture_output=True, text=True)
    assert out.returncode == 0 and out.stdout.strip()


def test_partition_labels_are_friendly_and_plain():
    from analizator.contracts.types import Partition
    from analizator.gui.model import partition_label

    apfs = Partition(2, 0, 64 << 20, "gpt", "7C3457EF-0000-11AA-AA11-00306543ECAC", "Macintosh\x1b")
    assert partition_label(apfs) == "2: APFS 64.0 MiB Macintosh\\u001b"
    assert partition_label(Partition(1, 0, 512, "mbr", "99")) == "1: 99 512 B"


def test_time_bounds():
    from analizator.gui.datefilter import parse_when

    assert parse_when("") is None
    day = parse_when("1970-01-02")
    assert day == 86_400 * NS and parse_when("1970-01-02", end=True) == 2 * 86_400 * NS - 1
    assert parse_when("1970-01-01 01:00", "Europe/Warsaw") == 0
    assert parse_when("1970-01-01T00:01", end=True) == 120 * NS - 1
    with pytest.raises(ValueError):
        parse_when("wczoraj")
    b = jobs.bookmark_job("c", 2, "/a b", "kom")
    assert build_parser().parse_args(list(b.args)).comment == "kom"


def test_unlock_secret_stays_out_of_argv_and_repr():
    u = jobs.Unlock("password", "tajne-haslo", "nakaz 1/2026")
    t = jobs.Target("e.dmg", 1, unlock=u)
    for job in (jobs.hash_job("c", "e.dmg", unlock=u), jobs.scan_job("c", t, []), jobs.timeline_job("c", t, "o")):
        assert "tajne-haslo" not in " ".join(job.argv()) and "tajne-haslo" not in repr(job)
        assert job.env == {jobs.SECRET_VAR: "tajne-haslo"}
        a = build_parser().parse_args(list(job.args))
        assert (a.password_env, a.legal_basis) == (jobs.SECRET_VAR, "nakaz 1/2026")
    rk = jobs.Target("e.dmg", unlock=jobs.Unlock("recovery", "KEY", "zgoda"))
    assert build_parser().parse_args(["ls", *rk.args()]).recovery_key_env == jobs.SECRET_VAR
    assert jobs.hash_job("c", "e.dmg", unlock=rk.unlock).env == {}  # a recovery key never opens a DMG
    for bad in (("password", "", "x"), ("password", "p", " "), ("pin", "p", "x")):
        with pytest.raises(ValueError):
            jobs.Unlock(*bad)
    assert "KEY" not in repr(rk)


def test_veracrypt_unlock_args_and_pair():
    u = jobs.Unlock("veracrypt", "tajne:haslo", "nakaz", pim=7)
    a = build_parser().parse_args(["ls", *jobs.Target("x.hc", unlock=u).args()])
    assert (a.veracrypt, a.pim, a.password_env) == (True, 7, jobs.SECRET_VAR)
    assert u.pair() == ("veracrypt", "7:tajne:haslo") and "tajne" not in repr(u) and "pim" not in repr(u)
    assert jobs.Unlock("veracrypt", "p", "n").pair() == ("veracrypt", ":p")
    for pim in (0, -1, 2_000_001):
        with pytest.raises(ValueError):
            jobs.Unlock("veracrypt", "p", "n", pim=pim)
    with pytest.raises(ValueError):
        jobs.Unlock("password", "p", "n", pim=5)


def test_target_shadow_copy():
    a = build_parser().parse_args(["ls", *jobs.Target("x.raw", 2, shadow=3).args()])
    assert (a.partition, a.shadow, a.snapshot) == (2, 3, None)
