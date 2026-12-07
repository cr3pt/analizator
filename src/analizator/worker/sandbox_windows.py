"""DEFERRED (T-012e3, 2026-12-07): NOT used by bootstrap. Hard-coded 512 MiB job limit.

Windows sandbox for the parser worker (T-012e3).

AppContainer (no network, no privileged SIDs) + Job Object (memory limit, kill-on-close).
The worker process must be started with the AppContainer token by the supervisor; this module
applies the Job Object to the *current* process and marks the AppContainer profile.
"""
import os
import sys

import win32api
import win32job


def apply_sandbox(tmpdir: str) -> None:
    """Apply Job Object limits to the current process.

    AppContainer token is applied by the supervisor at process creation
    (PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES). Here we only enforce the Job.
    """
    if not sys.platform.startswith("win"):
        raise RuntimeError("sandbox_windows is Windows-only")
    job = win32job.CreateJobObject(None, "analizator-worker")
    info = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
    basic = info["BasicLimitInformation"]
    basic["LimitFlags"] = (
        win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | win32job.JOB_OBJECT_LIMIT_JOB_MEMORY
    )
    basic["JobMemoryLimit"] = 512 * 1024 * 1024
    info["BasicLimitInformation"] = basic
    win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, info)
    handle = win32api.GetCurrentProcess()
    win32job.AssignProcessToJobObject(job, handle)
    os.environ["ANALIZATOR_JOB_HANDLE"] = str(int(job))
