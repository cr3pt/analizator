# FILE: src/analizator/worker/gate.py
"""Fail-closed gate for evidence access (SPEC 4.6 p.5): no OS sandbox for workers = no evidence.

Every entry point that reads evidence (open_evidence, acquire, collect) calls
require_worker_sandbox() BEFORE touching the path. On a host without an implemented worker
sandbox (Windows until T-012e3, any other non-Linux/non-macOS OS) it raises, and
--unsafe-no-sandbox does NOT lift it: that flag only exists where a sandbox exists to disable.
"""
import sys

from analizator.worker.limits import UnsupportedPlatform


class SandboxUnavailable(UnsupportedPlatform):
    """This host has no worker sandbox, so evidence must not be opened here."""


def has_worker_sandbox(platform: str | None = None) -> bool:
    platform = sys.platform if platform is None else platform
    return platform == "darwin" or platform.startswith("linux")


def require_worker_sandbox(platform: str | None = None) -> None:
    platform = sys.platform if platform is None else platform
    if has_worker_sandbox(platform):
        return
    what = "Windows" if platform == "win32" else platform
    raise SandboxUnavailable(
        f"evidence access refused on {what}: the parser worker has no OS sandbox on this host yet "
        "(PLAN T-012e3); --unsafe-no-sandbox does not apply here. Analyse on macOS or Linux.")
