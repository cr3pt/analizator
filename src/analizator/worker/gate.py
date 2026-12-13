# FILE: src/analizator/worker/gate.py
"""Fail-closed gate for evidence access (SPEC 4.6 p.5): no OS sandbox for workers = no evidence.

Every entry point that reads evidence (open_evidence, acquire, collect) calls
require_worker_sandbox() BEFORE touching the path. Sandboxed hosts: Linux (Landlock+seccomp),
macOS (Seatbelt), Windows (AppContainer+Job, T-012e3d; the worker verifies its token and exits
with a sandbox error otherwise). Any other OS raises, and --unsafe-no-sandbox does NOT lift it.
On Windows --unsafe-no-sandbox is refused by run_worker (no unsandboxed path there).
"""
import sys

from analizator.worker.limits import UnsupportedPlatform


class SandboxUnavailable(UnsupportedPlatform):
    """This host has no worker sandbox, so evidence must not be opened here."""


def has_worker_sandbox(platform: str | None = None) -> bool:
    platform = sys.platform if platform is None else platform
    return platform in ("darwin", "win32") or platform.startswith("linux")


def require_worker_sandbox(platform: str | None = None) -> None:
    platform = sys.platform if platform is None else platform
    if has_worker_sandbox(platform):
        return
    raise SandboxUnavailable(
        f"evidence access refused on {platform}: the parser worker has no OS sandbox on this host; "
        "--unsafe-no-sandbox does not apply here. Analyse on macOS, Linux or Windows.")


def refuse_unsandboxed_windows(sandbox: bool, platform: str | None = None) -> None:
    """Windows: workers always run in the AppContainer (Marcin 2026-12-12: no bypass)."""
    platform = sys.platform if platform is None else platform
    if platform == "win32" and not sandbox:
        raise SandboxUnavailable("--unsafe-no-sandbox is not available on Windows: workers always "
                                 "run in the AppContainer sandbox")
