# FILE: tests/test_rules_cache.py
"""`rules update` skips files that are already downloaded and unchanged (ETag / Last-Modified,
NSRL published SHA-1, identical download); a changed, damaged or --force'd source is fetched again."""
import hashlib
import io
import urllib.error
from pathlib import Path

import pytest

from analizator.rules import fetch as fetch_mod
from analizator.rules import update as upd
from analizator.rules.catalog import BY_NAME
from analizator.rules.store import Store
from tests.test_rules import _rds, make_zip

SIGMA = BY_NAME["sigma-core"]


class Server:
    """Fake network: URL -> local file; ETag = sha256 of the content; honours If-None-Match."""

    def __init__(self, monkeypatch, files: dict[str, Path], conditional: bool = True,
                 texts: dict[str, str] | None = None) -> None:
        self.files, self.conditional, self.calls = files, conditional, []
        monkeypatch.setattr(upd, "fetch", self.fetch)
        monkeypatch.setattr(upd, "fetch_text", lambda url, **_: (texts or {})[url])

    def fetch(self, url, dest, max_bytes, progress=None, etag="", last_modified="", **_):
        data = self.files[url].read_bytes()
        tag = f'"{hashlib.sha256(data).hexdigest()}"'
        self.calls.append(etag)
        if self.conditional and etag == tag:
            return None
        dest.write_bytes(data)
        return fetch_mod.Download(url, url, len(data), hashlib.sha256(data).hexdigest(),
                                  hashlib.sha1(data).hexdigest(), "2026-12-14T00:00:00Z", tag, "")


def _sigma_zip(tmp_path: Path, n: int) -> Path:
    return make_zip(tmp_path / f"s{n}.zip", {f"rules/linux/r{i}.yml": b"title: x" for i in range(n)})


def _built(monkeypatch) -> list[str]:
    built: list[str] = []
    real = upd._build
    monkeypatch.setattr(upd, "_build", lambda s, *a: built.append(s.name) or real(s, *a))
    return built


def test_unchanged_is_not_downloaded_again(tmp_path, monkeypatch):
    srv = Server(monkeypatch, {SIGMA.url: _sigma_zip(tmp_path, 2)})
    built, store, msgs = _built(monkeypatch), Store(), []
    upd.update_one(SIGMA, store, say=msgs.append)
    first = store.entry("sigma-core")
    assert first["download"]["etag"].startswith('"') and built == ["sigma-core"]
    upd.update_one(SIGMA, store, say=msgs.append)
    assert srv.calls[-1] == first["download"]["etag"] and built == ["sigma-core"]
    assert "up to date" in msgs[-1] and "not modified" in msgs[-1]
    after = store.entry("sigma-core")
    assert after["installed_utc"] == first["installed_utc"] and "checked_utc" in after
    assert store.verify("sigma-core") == []


def test_changed_file_is_installed(tmp_path, monkeypatch):
    files = {SIGMA.url: _sigma_zip(tmp_path, 2)}
    Server(monkeypatch, files)
    store = Store()
    upd.update_one(SIGMA, store, say=lambda m: None)
    files[SIGMA.url] = _sigma_zip(tmp_path, 3)
    upd.update_one(SIGMA, store, say=lambda m: None)
    assert store.entry("sigma-core")["stats"]["rules"] == 3


def test_identical_download_without_conditional_support(tmp_path, monkeypatch):
    Server(monkeypatch, {SIGMA.url: _sigma_zip(tmp_path, 2)}, conditional=False)
    built, store, msgs = _built(monkeypatch), Store(), []
    upd.update_one(SIGMA, store, say=msgs.append)
    upd.update_one(SIGMA, store, say=msgs.append)
    assert built == ["sigma-core"] and "identical" in msgs[-1]


def test_damaged_copy_and_force_download_again(tmp_path, monkeypatch):
    srv = Server(monkeypatch, {SIGMA.url: _sigma_zip(tmp_path, 2)})
    built, store, msgs = _built(monkeypatch), Store(), []
    upd.update_one(SIGMA, store, say=msgs.append)
    victim = next(p for p in store.path("sigma-core").rglob("*") if p.is_file())
    victim.write_bytes(victim.read_bytes() + b"x")
    upd.update_one(SIGMA, store, say=msgs.append)
    assert srv.calls[-1] == "" and any("damaged" in m for m in msgs) and len(built) == 2
    assert upd.update([SIGMA], store, say=msgs.append, force=True) == []
    assert srv.calls[-1] == "" and len(built) == 3 and store.verify("sigma-core") == []


def test_nsrl_published_sha1_skips_download(tmp_path, monkeypatch):
    src = BY_NAME["nsrl-ios-minimal"]
    z = _rds(tmp_path)
    sha1 = hashlib.sha1(z.read_bytes()).hexdigest()
    srv = Server(monkeypatch, {src.url: z}, texts={src.checksum_url: f"SHA1({Path(src.url).name})= {sha1.upper()}\n"})
    msgs: list[str] = []
    upd.update_one(src, Store(), say=msgs.append)
    upd.update_one(src, Store(), say=msgs.append)
    assert len(srv.calls) == 1 and "published SHA-1" in msgs[-1]


def test_cli_force_flag(monkeypatch, tmp_path):
    from analizator.cli import main

    seen = {}
    monkeypatch.setattr(upd, "update", lambda sources, store, sandbox=True, say=None, force=False:
                        seen.setdefault("force", force) and [] or [])
    assert main(["rules", "update", "sigma-core", "--force"]) == 0 and seen["force"] is True


class _Resp(io.BytesIO):
    def __init__(self, data: bytes, headers: dict[str, str]) -> None:
        super().__init__(data)
        self.headers = headers

    def geturl(self):
        return "https://e.org/x"


def test_fetch_conditional(tmp_path, monkeypatch):
    sent = []

    class Op:
        def __init__(self, mode):
            self.mode = mode

        def open(self, req, timeout):
            sent.append(dict(req.header_items()))
            if self.mode == 304:
                raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", {}, io.BytesIO())
            return _Resp(b"abc", {"Content-Length": "3", "ETag": '"t1"', "Last-Modified": "Mon"})

    monkeypatch.setattr(fetch_mod, "_opener", lambda hops=None: Op(304))
    assert fetch_mod.fetch("https://e.org/x", tmp_path / "a", 10, etag='"t1"', last_modified="Mon") is None
    assert sent[-1]["If-none-match"] == '"t1"' and sent[-1]["If-modified-since"] == "Mon"
    assert not (tmp_path / "a").exists()
    monkeypatch.setattr(fetch_mod, "_opener", lambda hops=None: Op(200))
    assert fetch_mod.fetch("https://e.org/x", tmp_path / "b", 10, etag='"t1"') is None  # same ETag on 200
    d = fetch_mod.fetch("https://e.org/x", tmp_path / "c", 10, etag='"old"')
    assert d.etag == '"t1"' and d.last_modified == "Mon" and (tmp_path / "c").read_bytes() == b"abc"
    with pytest.raises(urllib.error.HTTPError):
        monkeypatch.setattr(fetch_mod, "_opener", lambda hops=None: Op(304))
        fetch_mod.fetch("https://e.org/x", tmp_path / "d", 10)  # 304 without validators = error
