# FILE: tests/test_rules.py
"""T-042: `rules update` (download -> check -> build -> install), store, consumers. No network:
downloads are served from local files through a patched fetch."""
import importlib.util
import io
import json
import shutil
import sqlite3
import zipfile
from pathlib import Path

import pytest

from analizator.rules import fetch as fetch_mod
from analizator.rules import update as upd
from analizator.rules.catalog import BY_NAME, SOURCES, select
from analizator.rules.store import Store
from analizator.rules.unpack import extract

needs_yara = pytest.mark.skipif(importlib.util.find_spec("yara_x") is None, reason="yara-x not installed")
GOOD = 'rule hello_rule { strings: $h = "hello world" condition: $h }\n'


def make_zip(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


def serve(monkeypatch, files: dict[str, Path], final: str = "", texts: dict[str, str] | None = None):
    """Patch the network: URL -> local file (copied as if downloaded)."""
    def fake_fetch(url, dest, max_bytes, progress=None, etag="", last_modified="", **_):
        src = files[url]
        if src.stat().st_size > max_bytes:
            raise ValueError("too big")
        shutil.copyfile(src, dest)
        import hashlib
        data = src.read_bytes()
        return fetch_mod.Download(url, final or url, len(data), hashlib.sha256(data).hexdigest(),
                                  hashlib.sha1(data).hexdigest(), "2026-12-13T00:00:00Z")
    monkeypatch.setattr(upd, "fetch", fake_fetch)
    monkeypatch.setattr(upd, "fetch_text", lambda url, **_: (texts or {})[url])


def install_yara(monkeypatch, tmp_path: Path, rules: dict[str, bytes] | None = None) -> Store:
    src = BY_NAME["yara-forge-core"]
    z = make_zip(tmp_path / "y.zip", rules or {"packages/core/yara-rules-core.yar": GOOD.encode()})
    serve(monkeypatch, {src.url: z}, final="https://github.com/YARAHQ/yara-forge/releases/download/20261206/x.zip")
    store = Store()
    assert upd.update([src], store, say=lambda m: None) == []
    return store


def test_default_selection_and_unknown():
    everything = [s.name for s in select(None)]
    assert everything == [s.name for s in SOURCES] == [s.name for s in select(None, include_all=True)]
    assert everything.index("yara-forge-extended") < everything.index("yara-forge-core")  # `installed` = fuller
    assert [s.name for s in select(None, without=["nsrl", "clamav", "sigma-all"])] == [
        "yara-forge-extended", "yara-forge-core", "sigma-core", "attack-enterprise"]
    assert [s.name for s in select(["clamav", "sigma-core"], without=["clamav"])] == ["sigma-core"]
    with pytest.raises(ValueError, match="unknown source"):
        select(None, without=["nsrll"])
    assert [s.name for s in select(["nsrl-ios-minimal"])] == ["nsrl-ios-minimal"]
    with pytest.raises(ValueError, match="unknown source"):
        select(["nope"])
    assert all(s.url.startswith("https://") for s in BY_NAME.values())


@pytest.mark.parametrize("name", ["../evil.yar", "/abs.yar", "a/../../b.yar", "c:x.yar"])
def test_extract_rejects_traversal(tmp_path, name):
    z = make_zip(tmp_path / "a.zip", {name: b"x"})
    with pytest.raises(ValueError, match="unsafe"):
        extract(z, tmp_path / "out", (".yar",), 1 << 20)
    assert not (tmp_path / "evil.yar").exists()


def test_extract_filters_and_caps(tmp_path):
    z = make_zip(tmp_path / "a.zip", {"r/a.yar": b"a", "r/run.sh": b"#!", "r/b.YARA": b"b"})
    out = extract(z, tmp_path / "o", (".yar", ".yara"), 1 << 20, strip=1)
    assert [p.name for p in out] == ["a.yar", "b.YARA"] and not (tmp_path / "o" / "run.sh").exists()
    big = make_zip(tmp_path / "b.zip", {"x.yar": b"x" * 100})
    with pytest.raises(ValueError, match="limit"):
        extract(big, tmp_path / "o2", (".yar",), 50)


def test_extract_rejects_symlink(tmp_path):
    info = zipfile.ZipInfo("link.yar")
    info.external_attr = 0o120777 << 16
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(info, "/etc/passwd")
    (tmp_path / "s.zip").write_bytes(buf.getvalue())
    with pytest.raises(ValueError, match="symlink"):
        extract(tmp_path / "s.zip", tmp_path / "o", (".yar",), 1 << 20)


def test_fetch_refuses_http_and_oversize(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="HTTPS"):
        fetch_mod.fetch("http://example.org/x", tmp_path / "x", 10)

    class Resp(io.BytesIO):
        headers = {"Content-Length": "20"}
        def geturl(self): return "https://e.org/x"
        def __enter__(self): return self
        def __exit__(self, *a): return False

    class Op:
        def open(self, req, timeout): return Resp(b"y" * 20)
    monkeypatch.setattr(fetch_mod, "_opener", lambda hops=None: Op())
    with pytest.raises(ValueError, match="exceeds"):
        fetch_mod.fetch("https://e.org/x", tmp_path / "y", 10)
    d = fetch_mod.fetch("https://e.org/x", tmp_path / "z", 100)
    assert d.size == 20 and (tmp_path / "z").read_bytes() == b"y" * 20


def test_release_tag():
    assert fetch_mod.release_tag("https://github.com/a/b/releases/download/r2026-07-01/s.zip") == "r2026-07-01"
    assert fetch_mod.release_tag("https://e.org/x.zip") == ""


@needs_yara
def test_yara_compiled_in_worker_and_manifest(tmp_path, monkeypatch):
    store = install_yara(monkeypatch, tmp_path, {"a/good.yar": GOOD.encode(), "a/bad.yar": b"rule x { condition: nope }"})
    e = store.entry("yara-forge-core")
    assert e["version"] == "20261206" and e["stats"]["rules"] == 1 and e["stats"]["source_files_failed"] == 1
    assert e["stats"]["compiled_in"] == "worker"
    assert set(e["files"]) == {"rules.yarc", "compile-errors.txt", "src/a/good.yar", "src/a/bad.yar"}
    assert "a/bad.yar" in (store.path("yara-forge-core") / "compile-errors.txt").read_text()
    assert store.verify("yara-forge-core") == []
    from analizator.rules.installed import yara_rules
    data, digest, files, name = yara_rules("installed")
    assert name == "yara-forge-core" and files == 2 and digest == e["stats"]["compiled_sha256"] and data


@needs_yara
def test_tampered_rules_refused(tmp_path, monkeypatch):
    store = install_yara(monkeypatch, tmp_path)
    (store.path("yara-forge-core") / "rules.yarc").write_bytes(b"evil")
    (store.path("yara-forge-core") / "extra.yar").write_text("x")
    assert any("changed rules.yarc" in p for p in store.verify("yara-forge-core"))
    assert any("unexpected extra.yar" in p for p in store.verify("yara-forge-core"))
    from analizator.rules.installed import yara_rules
    with pytest.raises(ValueError, match="differs from the manifest"):
        yara_rules("installed")


@needs_yara
def test_failed_update_keeps_previous(tmp_path, monkeypatch):
    store = install_yara(monkeypatch, tmp_path)
    before = store.entry("yara-forge-core")
    src = BY_NAME["yara-forge-core"]
    serve(monkeypatch, {src.url: make_zip(tmp_path / "bad.zip", {"x.yar": b"rule { broken"})})
    assert upd.update([src], store, say=lambda m: None) == ["yara-forge-core"]
    assert store.entry("yara-forge-core") == before and store.verify("yara-forge-core") == []
    assert not [p for p in store.root.iterdir() if p.name.startswith((".staging", ".download", ".old"))]


def test_sigma_install(tmp_path, monkeypatch):
    src = BY_NAME["sigma-core"]
    z = make_zip(tmp_path / "s.zip", {"rules/macos/process_creation/a.yml": b"title: a",
                                      "rules/linux/b.yml": b"title: b", "rules-threat-hunting/windows/c.yml": b"t: c",
                                      "LICENSE": b"DRL"})
    serve(monkeypatch, {src.url: z}, final="https://github.com/SigmaHQ/sigma/releases/download/r2026-07-01/s.zip")
    store = Store()
    upd.update_one(src, store, say=lambda m: None)
    e = store.entry("sigma-core")
    assert e["version"] == "r2026-07-01" and e["license"].startswith("Detection Rule License")
    assert e["stats"] == {"rules": 3, "by_product": {"linux": 1, "macos": 1, "windows": 1}}


def _stix(n: int) -> bytes:
    objs = [{"type": "x-mitre-collection", "x_mitre_version": "20.1"}]
    for i in range(n):
        objs.append({"type": "attack-pattern", "name": f"Tech {i}", "external_references": [
            {"source_name": "mitre-attack", "external_id": f"T{1000 + i}"}],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "stealth"}]})
    objs.append({"type": "attack-pattern", "name": "Sub", "external_references": [
        {"source_name": "mitre-attack", "external_id": "T1000.001"}], "kill_chain_phases": []})
    objs.append({"type": "attack-pattern", "name": "Old", "revoked": True, "external_references": [
        {"source_name": "mitre-attack", "external_id": "T1999"}]})
    return json.dumps({"type": "bundle", "objects": objs}).encode()


def test_attack_install_used_by_describe(tmp_path, monkeypatch):
    from analizator.detect.attack import describe
    from analizator.rules.installed import attack_catalogue

    assert describe("T1543.001")["tactics"] == ["persistence", "privilege-escalation"]  # built-in
    src = BY_NAME["attack-enterprise"]
    (tmp_path / "ea.json").write_bytes(_stix(120))
    serve(monkeypatch, {src.url: tmp_path / "ea.json"})
    upd.update_one(src, Store(), say=lambda m: None)
    attack_catalogue.cache_clear()
    assert Store().entry("attack-enterprise")["version"] == "20.1"
    assert describe("T1000.001")["name"] == "Tech 0: Sub"
    assert describe("T1005")["tactics"] == ["stealth"]
    assert describe("T1999")["name"] == "(not in the offline catalogue)"
    assert describe("T1543.001")["name"].startswith("Create or Modify")  # not in STIX: built-in


def test_attack_refuses_tiny_bundle(tmp_path, monkeypatch):
    src = BY_NAME["attack-enterprise"]
    (tmp_path / "ea.json").write_bytes(_stix(5))
    serve(monkeypatch, {src.url: tmp_path / "ea.json"})
    assert upd.update([src], Store(), say=lambda m: None) == ["attack-enterprise"]


def _rds(tmp_path: Path) -> Path:
    db = tmp_path / "RDS_2026.03.1_ios_minimal.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE FILE (sha256 TEXT, sha1 TEXT, md5 TEXT)")
    con.execute("INSERT INTO FILE VALUES (?, ?, ?)", ("a" * 64, "b" * 40, "c" * 32))
    con.commit()
    con.close()
    return make_zip(tmp_path / "RDS_2026.03.1_ios_minimal.zip", {"RDS_2026.03.1_ios_minimal/x.db": db.read_bytes()})


def test_nsrl_checksum_and_hashdb(tmp_path, monkeypatch):
    import hashlib

    from analizator.rules.installed import hashdb_path

    src = BY_NAME["nsrl-ios-minimal"]
    z = _rds(tmp_path)
    sha1 = hashlib.sha1(z.read_bytes()).hexdigest()
    serve(monkeypatch, {src.url: z}, texts={src.checksum_url: f"SHA1({Path(src.url).name})= {'0' * 40}\n"})
    assert upd.update([src], Store(), say=lambda m: None) == ["nsrl-ios-minimal"]  # wrong published SHA-1
    serve(monkeypatch, {src.url: z}, texts={src.checksum_url: f"SHA1({Path(src.url).name})= {sha1}\n"})
    upd.update_one(src, Store(), say=lambda m: None)
    e = Store().entry("nsrl-ios-minimal")
    assert e["stats"]["hashes"] == 3 and set(e["files"]) == {"nsrl.hashdb"}
    path, name = hashdb_path("installed")
    from analizator.detect.hashlist import HashDB
    db = HashDB(path)
    assert [m.disposition for m in db.lookup("b" * 40)] == ["good"]
    db.close()


def test_cli_list_dry_run_verify(capsys, tmp_path):
    from analizator.cli import main

    assert main(["rules", "update", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "yara-forge-core" in out and "nothing downloaded" in out and "nsrl-ios" in out and "clamav" in out
    assert main(["rules", "update", "--dry-run", "--without", "nsrl,clamav"]) == 0
    out = capsys.readouterr().out
    assert "sigma-all" in out and "nsrl" not in out and "clamav" not in out
    assert main(["rules", "list", "--available", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)["sources"]
    assert {r["name"] for r in rows} == set(BY_NAME)
    assert main(["rules", "verify"]) == 0
    case = tmp_path / "c.noindex"
    assert main(["scan", "x.img", "--case", str(case), "--yara", "installed"]) == 1
    assert "no yara content installed" in capsys.readouterr().err and not case.exists()


def test_yara_severity_from_forge_score():
    from analizator.plugins.standard.yara_scan import severity

    assert severity({"severity": "Low", "score": 90}) == "low"
    assert [severity({"score": x}) for x in (85, 70, 45, 10)] == ["high", "medium", "low", "info"]
    assert severity({"score": "90"}) == "high" and severity({}) == "high"
