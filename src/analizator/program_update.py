"""Opt-in program update for the official, local Git checkout installed as a uv tool."""
import argparse
import contextlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from importlib.metadata import distribution
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import url2pathname

ORIGIN = "https://github.com/cr3pt/analizator.git"
ORIGINS = {ORIGIN, ORIGIN.removesuffix(".git"), "git@github.com:cr3pt/analizator.git",
           "ssh://git@github.com/cr3pt/analizator.git"}
UPSTREAM = "refs/analizator/github-main"
SHA = re.compile(r"[0-9a-f]{40}")
EXTRAS = frozenset({"fs", "e01", "apfs", "yara", "gui", "dmg", "dev"})


def _paths() -> str:
    return os.pathsep.join(path for path in os.get_exec_path() if os.path.isabs(path))


def _which(name: str) -> str:
    path = shutil.which(name, path=_paths())
    if not path or not Path(path).is_absolute():
        raise ValueError(f"{name} is not available on PATH")
    return path


def _receipt(prefix: Path) -> tuple[Path, Path, tuple[str, ...]]:
    tool = tomllib.loads((prefix / "uv-receipt.toml").read_text(encoding="utf-8")).get("tool", {})
    reqs = tool.get("requirements", [])
    entries = [item for item in tool.get("entrypoints", []) if item.get("from") == "analizator"
               and item.get("name") in {"analizator", "analizator.exe"}]
    if len(reqs) != 1 or reqs[0].get("name") != "analizator" or len(entries) != 1:
        raise ValueError("this updater requires a local Analizator installation managed by uv tool")
    directory = Path(reqs[0].get("directory", ""))
    launcher = Path(entries[0].get("install-path", ""))
    extras = reqs[0].get("extras", [])
    if (not directory.is_absolute() or not launcher.is_absolute() or not launcher.is_file()
            or launcher.name not in {"analizator", "analizator.exe"} or type(extras) is not list
            or any(type(x) is not str or x not in EXTRAS for x in extras) or "gui" not in extras):
        raise ValueError("the installed uv tool does not have a supported local source and launcher")
    return directory.resolve(strict=True), launcher, tuple(extras)


@dataclass(frozen=True)
class Installation:
    prefix: Path
    base_python: Path
    checkout: Path
    launcher: Path
    extras: tuple[str, ...]

    @classmethod
    def discover(cls, prefix: Path | None = None, base_python: Path | None = None) -> Installation:
        prefix = (prefix or Path(sys.prefix)).resolve(strict=True)
        base = (base_python or Path(sys._base_executable)).resolve(strict=True)
        if prefix == base or base.is_relative_to(prefix) or not base.is_file():
            raise ValueError("cannot find a separate base Python for the updater")
        source, launcher, extras = _receipt(prefix)
        return cls(prefix, base, source, launcher, extras)

    def verify_installed_source(self) -> None:
        # A receipt is not enough: make sure it describes the application actually running.
        direct = json.loads(distribution("analizator").read_text("direct_url.json") or "{}")
        uri = urlsplit(direct.get("url", ""))
        if (uri.scheme != "file" or uri.netloc not in {"", "localhost"}
                or direct.get("dir_info", {}).get("editable")
                or Path(url2pathname(uri.path)).resolve() != self.checkout):
            raise ValueError("the running application was not installed from the uv tool's local checkout")

    @property
    def journal(self) -> Path:
        return self.prefix.parent / ".analizator-update-pending"

    def record_pending(self, target: str) -> None:
        with tempfile.NamedTemporaryFile(dir=self.journal.parent, prefix=".analizator-update-", delete=False) as out:
            out.write(target.encode("ascii"))
        os.replace(out.name, self.journal)

    def needs_reinstall(self, current: str) -> bool:
        try:
            with self.journal.open("rb") as stream:
                return stream.read(41) == current.encode("ascii")
        except FileNotFoundError:
            return False

    def reinstall(self) -> None:
        install = f"analizator[{','.join(self.extras)}] @ {self.checkout.as_uri()}"
        env = {**os.environ, "PATH": _paths(), "UV_TOOL_DIR": str(self.prefix.parent),
               "UV_TOOL_BIN_DIR": str(self.launcher.parent), "UV_NO_PROGRESS": "1"}
        # No install.sh, sudo, environment bootstrap, or rules download during a program update.
        subprocess.run([_which("uv"), "tool", "install", "--force", "--python", str(self.base_python), install],
                       cwd=self.checkout, env=env, check=True, timeout=3600, stdin=subprocess.DEVNULL)
        subprocess.run([str(self.launcher), "--version"], env=env, check=True, timeout=60, stdin=subprocess.DEVNULL)


class Checkout:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.git = _which("git")

    def run(self, *args: str, timeout: int = 30) -> str:
        # Ignore inherited Git selectors and do not prompt or execute checkout hooks.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(PATH=_paths(), GIT_TERMINAL_PROMPT="0", GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_CONFIG_SYSTEM=os.devnull, LC_ALL="C")
        result = subprocess.run(
            [self.git, "-c", f"core.hooksPath={os.devnull}", "-c", "protocol.allow=never",
             "-c", "protocol.https.allow=always", "-c", "http.followRedirects=false",
             "-c", "credential.helper=", "-C", str(self.path), *args],
            env=env, text=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL,
            capture_output=True, timeout=timeout, check=False,
        )
        if result.returncode:
            raise ValueError(f"Git {args[0]} failed: {result.stderr.strip()[:400] or result.returncode}")
        return result.stdout.strip()

    def clean_head(self) -> str:
        if Path(self.run("rev-parse", "--show-toplevel")).resolve() != self.path:
            raise ValueError("the installed source is not the top level of a Git checkout")
        if self.run("remote", "get-url", "--all", "origin") not in ORIGINS:
            raise ValueError("origin is not the official Analizator repository")
        if self.run("ls-remote", "--get-url", ORIGIN) != ORIGIN:
            raise ValueError("Git rewrites the official download URL")
        if self.run("symbolic-ref", "--short", "HEAD") != "main":
            raise ValueError("automatic update requires the main branch")
        for marker in ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-apply", "rebase-merge", "sequencer"):
            path = Path(self.run("rev-parse", "--git-path", marker))
            if (self.path / path).exists():
                raise ValueError("a Git operation is already in progress")
        if any(line.startswith("S ") or (line and line[0].islower())
               for line in self.run("ls-files", "-v").splitlines()):
            raise ValueError("the checkout hides tracked files from Git status")
        if self.run("status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=none"):
            raise ValueError("the checkout has local changes; not updating")
        head = self.run("rev-parse", "--verify", "HEAD")
        if not SHA.fullmatch(head):
            raise ValueError("invalid Git revision")
        return head

    def check(self) -> tuple[str, str]:
        current = self.clean_head()
        self.run("fetch", "--no-tags", "--no-recurse-submodules", "--no-auto-maintenance", ORIGIN,
                 f"refs/heads/main:{UPSTREAM}", timeout=180)
        target = self.run("rev-parse", "--verify", f"{UPSTREAM}^{{commit}}")
        if self.clean_head() != current or not SHA.fullmatch(target):
            raise ValueError("checkout changed during the update check")
        if target != current:
            self.run("merge-base", "--is-ancestor", current, target)
        return current, target

    def advance(self, current: str, target: str) -> None:
        if not SHA.fullmatch(current) or not SHA.fullmatch(target):
            raise ValueError("invalid update selection")
        if self.clean_head() != current:
            raise ValueError("the checkout changed after the update was offered")
        upstream = self.run("rev-parse", "--verify", f"{UPSTREAM}^{{commit}}")
        self.run("merge-base", "--is-ancestor", current, target)
        self.run("merge-base", "--is-ancestor", target, upstream)
        if current != target:
            self.run("merge", "--ff-only", "--no-overwrite-ignore", "--no-edit", target)
        if self.clean_head() != target:
            raise ValueError("the checkout did not advance to the approved revision")


@contextlib.contextmanager
def _lock(path: Path):
    # Stable lock file; OS releases the lock even if an updater is interrupted.
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "r+b") as lock:
        if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
            raise ValueError("invalid updater lock")
        if sys.platform == "win32":
            import msvcrt

            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def _apply(args: argparse.Namespace) -> int:
    # Parent closes stdin at process exit. Never change the installed package while its GUI is alive.
    if sys.stdin.buffer.read(1):
        return 1
    log_dir = Path(args.log_dir)
    log_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    with _lock(Path(args.prefix).parent / ".analizator-update.lock"):
        with tempfile.NamedTemporaryFile(prefix=".update-", dir=log_dir, delete=False) as out:
            code = 1
            phases = []
            try:
                # The launcher and helpers are checked again after the GUI releases the pipe.
                installed = Installation.discover(Path(args.prefix), Path(sys.executable))
                if installed.checkout != Path(args.checkout):
                    raise ValueError("the installed source changed after approval")
                proc = subprocess.run([sys.executable, "-I", str(Path(__file__).absolute()), "perform",
                                       args.prefix, args.checkout, args.current, args.target],
                                      stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                                      check=False, timeout=3800)
                code = proc.returncode
                phases.append(f"Update exit code: {code}")
                if code == 0 and args.restart:
                    launch = [str(installed.launcher), "gui"]
                    if args.case:
                        launch += ["--case", args.case, "--saved-results"]
                    if args.tz:
                        launch += ["--tz", args.tz]
                    detached = ({"creationflags": subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP}
                                if sys.platform == "win32" else {"start_new_session": True})
                    subprocess.Popen(launch, cwd=installed.launcher.parent, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **detached)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                phases.append(f"Update failed: {exc}")
                code = 1
            finally:
                out.write(("\n" + "\n".join(phases) + "\n").encode("utf-8", errors="replace"))
        os.replace(out.name, log_dir / "last-update.log")
        return code


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("op", choices=("check", "apply", "perform"))
    parser.add_argument("prefix", nargs="?")
    parser.add_argument("checkout", nargs="?")
    parser.add_argument("current", nargs="?")
    parser.add_argument("target", nargs="?")
    parser.add_argument("--log-dir")
    parser.add_argument("--restart", action="store_true")
    parser.add_argument("--case")
    parser.add_argument("--tz")
    args = parser.parse_args()
    try:
        if args.op == "check":
            installed = Installation.discover()
            installed.verify_installed_source()
            _which("uv")
            current, target = Checkout(installed.checkout).check()
            ready = current != target or installed.needs_reinstall(current)
            print(json.dumps({"checkout": str(installed.checkout), "current": current if ready else "",
                              "target": target if ready else ""}, ensure_ascii=True))
        elif args.op == "apply":
            return _apply(args)
        else:
            installed = Installation.discover(Path(args.prefix), Path(sys.executable))
            if installed.checkout != Path(args.checkout):
                raise ValueError("the installed source changed after approval")
            checkout = Checkout(installed.checkout)
            if args.current == args.target and not installed.needs_reinstall(args.current):
                raise ValueError("there is no interrupted installation to resume")
            installed.record_pending(args.target)
            checkout.advance(args.current, args.target)
            installed.reinstall()
            installed.journal.unlink(missing_ok=True)
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        print(f"Program update: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
