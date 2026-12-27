import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from analizator import program_update as pu

GIT = shutil.which("git")


def git(path, *args):
    return subprocess.check_output([GIT, "-C", str(path), *args], text=True, stderr=subprocess.PIPE).strip()


@pytest.fixture
def repo(tmp_path):
    if not GIT:
        pytest.skip("needs Git")
    path = tmp_path / "source with spaces"
    path.mkdir()
    git(path, "init", "--initial-branch=main")
    git(path, "config", "user.name", "Fixture")
    git(path, "config", "user.email", "fixture@example.test")
    git(path, "config", "commit.gpgsign", "false")
    (path / "app.txt").write_text("first")
    git(path, "add", "app.txt")
    git(path, "commit", "-m", "first")
    current = git(path, "rev-parse", "HEAD")
    git(path, "remote", "add", "origin", pu.ORIGIN)
    git(path, "switch", "-c", "upstream-fixture")
    (path / "app.txt").write_text("second")
    git(path, "commit", "-am", "second")
    target = git(path, "rev-parse", "HEAD")
    git(path, "switch", "main")
    return path, current, target


def test_retrieve_does_not_change_checkout_then_updates_exact_approved_commit(repo, monkeypatch):
    path, current, target = repo
    checkout = pu.Checkout(path)
    real_run = checkout.run
    fetched = []

    def fixture_run(*args, **kwargs):
        if args[0] == "fetch":
            fetched.append(args)
            git(path, "update-ref", pu.UPSTREAM, target)
            return ""
        return real_run(*args, **kwargs)

    monkeypatch.setattr(checkout, "run", fixture_run)
    assert checkout.check() == (current, target)
    assert (path / "app.txt").read_text() == "first"
    assert git(path, "rev-parse", "HEAD") == current
    assert pu.ORIGIN in fetched[0] and f"refs/heads/main:{pu.UPSTREAM}" in fetched[0]
    checkout.advance(current, target)
    assert (path / "app.txt").read_text() == "second" and git(path, "rev-parse", "HEAD") == target
    assert checkout.check() == (target, target)


@pytest.mark.parametrize("reason", ["dirty", "untracked", "wrong-origin", "wrong-branch", "hidden-tracked", "diverged"])
def test_checkout_with_local_work_is_not_advanced(repo, reason):
    path, current, target = repo
    git(path, "update-ref", pu.UPSTREAM, target)
    if reason == "dirty":
        (path / "app.txt").write_text("local edits")
    elif reason == "untracked":
        (path / "untracked.txt").write_text("local file")
    elif reason == "wrong-origin":
        git(path, "remote", "set-url", "origin", "https://github.com/example/other.git")
    elif reason == "wrong-branch":
        git(path, "switch", "-c", "local-branch")
    elif reason == "hidden-tracked":
        git(path, "update-index", "--skip-worktree", "app.txt")
    else:
        (path / "app.txt").write_text("local commit")
        git(path, "commit", "-am", "local commit")
        current = git(path, "rev-parse", "HEAD")
    with pytest.raises(ValueError):
        pu.Checkout(path).advance(current, target)
    assert git(path, "rev-parse", "HEAD") == current
    if reason == "dirty":
        assert (path / "app.txt").read_text() == "local edits"


def _installation(tmp_path):
    prefix = tmp_path / "tools" / "analizator"
    prefix.mkdir(parents=True)
    source = tmp_path / "git folder"
    source.mkdir()
    launcher = tmp_path / "bin" / ("analizator.exe" if sys.platform == "win32" else "analizator")
    launcher.parent.mkdir()
    launcher.touch()
    base = tmp_path / "base-python"
    base.touch()
    (prefix / "uv-receipt.toml").write_text(
        f'[tool]\nrequirements = [{{ name = "analizator", extras = ["gui", "yara"], directory = \'{source}\' }}]\n'
        f'entrypoints = [{{ name = "{launcher.name}", install-path = \'{launcher}\', from = "analizator" }}]\n',
        encoding="utf-8",
    )
    return pu.Installation.discover(prefix, base)


def test_uv_tool_receipt_preserves_extras_and_does_not_download_rules(tmp_path, monkeypatch):
    installed = _installation(tmp_path)
    run = Mock()
    monkeypatch.setattr(pu.subprocess, "run", run)
    monkeypatch.setattr(pu, "_which", lambda _name: "/known/uv")
    installed.reinstall()
    argv = run.call_args_list[0].args[0]
    assert argv == ["/known/uv", "tool", "install", "--force", "--python", str(installed.base_python),
                    f"analizator[gui,yara] @ {installed.checkout.as_uri()}"]
    env = run.call_args_list[0].kwargs["env"]
    assert env["UV_TOOL_DIR"] == str(installed.prefix.parent)
    assert env["UV_TOOL_BIN_DIR"] == str(installed.launcher.parent)
    assert run.call_args_list[1].args[0] == [str(installed.launcher), "--version"]
    assert not installed.needs_reinstall("a" * 40)
    installed.record_pending("a" * 40)
    assert installed.needs_reinstall("a" * 40)
    assert not installed.needs_reinstall("b" * 40)


@pytest.mark.parametrize("restart, code", [(True, 0), (False, 0), (True, 4)])
def test_helper_waits_for_quit_and_reopens_only_after_verified_install(tmp_path, monkeypatch, restart, code):
    installed = _installation(tmp_path)
    args = SimpleNamespace(prefix=str(installed.prefix), checkout=str(installed.checkout),
                           current="a" * 40, target="b" * 40, restart=restart,
                           case=str(tmp_path / "case.noindex"), tz="Europe/Warsaw", log_dir=str(tmp_path / "log"))
    run = Mock(return_value=SimpleNamespace(returncode=code))
    launch = Mock()
    stdin = Mock(return_value=b"x")
    monkeypatch.setattr(pu.sys, "stdin", SimpleNamespace(buffer=SimpleNamespace(read=stdin)))
    monkeypatch.setattr(pu.subprocess, "run", run)
    monkeypatch.setattr(pu.subprocess, "Popen", launch)
    monkeypatch.setattr(pu.Installation, "discover", lambda *args: installed)
    assert pu._apply(args) == 1
    run.assert_not_called()
    stdin.return_value = b""
    assert pu._apply(args) == code
    if restart and code == 0:
        assert launch.call_args.args[0] == [os.fspath(installed.launcher), "gui", "--case", args.case,
                                            "--saved-results", "--tz", args.tz]
    else:
        launch.assert_not_called()
    assert f"Update exit code: {code}" in (Path(args.log_dir) / "last-update.log").read_text()
