import hashlib
import json
import os
import sqlite3
import struct

import pytest

from analizator import commands
from analizator.audit import verify
from analizator.casedb import CaseDB
from analizator.cli import main

MD5_ABC = "900150983cd24fb0d6963f7d28e17f72"


@pytest.fixture
def image(tmp_path):
    p = tmp_path / "disk.dd"
    data = bytearray(os.urandom(64 * 512))
    data[446:510] = bytes(64)
    data[446 + 4] = 0x83
    struct.pack_into("<II", data, 446 + 8, 8, 16)
    data[510:512] = b"\x55\xaa"
    p.write_bytes(bytes(data))
    return str(p)


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def test_no_command_prints_help(capsys):
    assert main([]) == 0
    assert "usage: analizator" in capsys.readouterr().out


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0 and "0.0.1" in capsys.readouterr().out


def test_hash_text_and_json_match_hashlib(image, capsys):
    data = open(image, "rb").read()
    assert main(["hash", image, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["sha256"] == hashlib.sha256(data).hexdigest() and out["md5"] == hashlib.md5(data).hexdigest()
    assert out["size"] == len(data) and out["expect_match"] is None
    assert out["digest_scope"] == "logical_media"
    assert main(["hash", image]) == 0
    assert hashlib.sha1(data).hexdigest() in capsys.readouterr().out


def test_hash_does_not_modify_image(image):
    before, mtime = sha(image), os.stat(image).st_mtime_ns
    assert main(["hash", image]) == 0
    assert sha(image) == before and os.stat(image).st_mtime_ns == mtime


def test_expect_match_and_mismatch(image, capsys):
    good = sha(image)
    assert main(["hash", image, "--expect", good.upper(), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["expect_match"] is True
    assert main(["hash", image, "--expect", "0" * 64]) == 3
    assert "MISMATCH" in capsys.readouterr().err
    assert main(["hash", image, "--expect", "abc"]) == 1


def test_case_records_evidence_and_audit_chain(image, tmp_path, capsys):
    case = str(tmp_path / "case1.noindex")
    assert main(["hash", image, "--case", case, "--examiner", "alice", "--expect", sha(image)]) == 0
    assert os.path.exists(os.path.join(case, ".metadata_never_index"))
    res = verify(os.path.join(case, "audit.jsonl"))
    assert res.ok and res.entries == 2
    lines = [json.loads(x) for x in open(os.path.join(case, "audit.jsonl"))]
    assert [x["event"]["action"] for x in lines] == ["hash_start", "hash_done"]
    assert lines[1]["event"]["actor"] == "alice" and lines[1]["event"]["sha256"] == sha(image)
    db = CaseDB(os.path.join(case, "case.db"))
    ev = db.list_evidence()
    assert len(ev) == 1 and ev[0]["sha256"] == sha(image) and ev[0]["format"] == "raw"
    assert main(["audit-verify", os.path.join(case, "audit.jsonl")]) == 0
    assert "OK: 2 entries" in capsys.readouterr().out


def test_mismatch_is_audited(image, tmp_path):
    case = str(tmp_path / "c.noindex")
    assert main(["hash", image, "--case", case, "--expect", "0" * 32]) == 3
    actions = [json.loads(x)["event"]["action"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert actions == ["hash_start", "hash_mismatch"]


def test_audit_verify_detects_tampering(image, tmp_path, capsys):
    case = str(tmp_path / "c.noindex")
    main(["hash", image, "--case", case])
    capsys.readouterr()
    path = os.path.join(case, "audit.jsonl")
    lines = open(path).read().splitlines()
    rec = json.loads(lines[0])
    rec["event"]["target"] = "/evil"
    lines[0] = json.dumps(rec, sort_keys=True)
    open(path, "w").write("\n".join(lines) + "\n")
    assert main(["audit-verify", path]) == 3
    assert "FAILED at line 1" in capsys.readouterr().out
    assert main(["audit-verify", path, "--json"]) == 3
    assert json.loads(capsys.readouterr().out)["ok"] is False


def test_macos_requires_noindex_case_dir(image, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(commands.sys, "platform", "darwin")
    assert main(["hash", image, "--case", str(tmp_path / "plain")]) == 1
    assert ".noindex" in capsys.readouterr().err
    assert not (tmp_path / "plain").exists()
    assert main(["hash", image, "--case", str(tmp_path / "ok.noindex")]) == 0
    assert main(["hash", image, "--case", str(tmp_path / "forced"), "--allow-indexing"]) == 0


def test_partitions_text_and_json(image, capsys):
    assert main(["partitions", image, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["scheme"] == "mbr" and out["partitions"][0]["offset"] == 8 * 512
    assert main(["partitions", image]) == 0
    assert "scheme: mbr" in capsys.readouterr().out


def test_partitions_audited_and_blank_image(tmp_path, capsys):
    blank = tmp_path / "blank.dd"
    blank.write_bytes(bytes(100 * 512))
    case = str(tmp_path / "c.noindex")
    assert main(["partitions", str(blank), "--case", case]) == 0
    captured = capsys.readouterr()
    assert "scheme: none" in captured.out and "no partition table" in captured.err
    assert verify(os.path.join(case, "audit.jsonl")).entries == 1


def test_missing_image_is_error_not_traceback(tmp_path, capsys):
    assert main(["hash", str(tmp_path / "nope.dd")]) == 1
    assert capsys.readouterr().err.startswith("error:")


def test_hashdb_import_lookup_all_formats(tmp_path, capsys):
    db = str(tmp_path / "h.db")
    lines = tmp_path / "ioc.txt"
    lines.write_text(f"# ioc\n{MD5_ABC} evil.exe\nnothex\n")
    assert main(["hashdb-import", db, "ioc", str(lines), "--disposition", "bad"]) == 0
    assert "format=lines added=1 invalid=1" in capsys.readouterr().out
    csvf = tmp_path / "nsrl.txt"
    csvf.write_text('"SHA-1","MD5","FileName"\n"A9993E364706816ABA3E25717850C26C9CD0D89D","","abc.dll"\n')
    assert main(["hashdb-import", db, "nsrl", str(csvf), "--disposition", "good"]) == 0
    assert "format=csv added=1" in capsys.readouterr().out
    rds = tmp_path / "rds.db"
    con = sqlite3.connect(rds)
    con.execute("CREATE TABLE FILE (sha256 TEXT, sha1 TEXT, md5 TEXT)")
    con.execute("INSERT INTO FILE VALUES (?,?,?)", ("ab" * 32, "cd" * 20, "ef" * 16))
    con.commit()
    con.close()
    before = sha(str(rds))
    args = ["hashdb-import", db, "rds", str(rds), "--disposition", "good", "--algos", "sha256"]
    assert main(args) == 0
    assert "format=nsrl-sqlite added=1" in capsys.readouterr().out and sha(str(rds)) == before
    assert main(["hashdb-lookup", db, MD5_ABC]) == 0
    assert "ioc\tbad\tmd5\tevil.exe" in capsys.readouterr().out
    assert main(["hashdb-lookup", db, "ab" * 32]) == 0
    assert "rds\tgood\tsha256" in capsys.readouterr().out
    assert main(["hashdb-lookup", db, "0" * 32]) == 0
    assert "no match" in capsys.readouterr().out
    assert main(["hashdb-import", db, "ioc", str(lines), "--disposition", "good"]) == 1
