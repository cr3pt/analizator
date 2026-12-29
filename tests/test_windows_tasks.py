"""Read-only Task Scheduler evidence from synthetic Windows image entries."""

from datetime import UTC, datetime

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.registry import BY_NAME
from analizator.plugins.standard import windows_tasks
from analizator.plugins.standard.windows_activity import scan_activity
from analizator.worker.tasks.fs_scan import scan_artifacts

TASK_DIR = "/Windows/System32/Tasks"
TASK = r'''<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <URI>\Company\Inventory</URI><Author>IT Ops</Author><Date>2026-03-20T08:30:00+01:00</Date>
  </RegistrationInfo>
  <Principals>
    <Principal id="backup"><UserId>S-1-5-21-5678</UserId></Principal>
    <Principal id="owner"><UserId>S-1-5-21-1234</UserId><RunLevel>LeastPrivilege</RunLevel></Principal>
  </Principals>
  <Settings><Hidden>false</Hidden></Settings>
  <Triggers><BootTrigger><Enabled>false</Enabled></BootTrigger><LogonTrigger /></Triggers>
  <Actions Context="owner">
    <Exec><Command>C:\Windows\System32\notepad.exe</Command><Arguments>readme.txt</Arguments></Exec>
    <ComHandler><ClassId>{aabbccdd-1111-2222-3333-0123456789ab}</ClassId></ComHandler>
  </Actions>
</Task>'''


class Evidence:
    def __init__(self, data):
        self.data = data
        self.read_calls = []

    def read(self, path, offset, length):
        self.read_calls.append((path, offset, length))
        return self.data[path][offset:offset + length]


def test_standard_winactivity_reads_scheduled_tasks_directly_from_evidence():
    path = f"{TASK_DIR}/Company/Inventory"
    other = "/Desktop/Inventory"
    old = f"{TASK_DIR}/Deleted"
    raw = TASK.encode("utf-16")
    fs = Evidence({path: raw})
    errors = []
    assert BY_NAME["winactivity"].entrypoints == ("scan_activity",)
    hits = list(scan_activity(fs, [
        FileEntry(path, 1, "file", len(raw)),
        FileEntry(old, 2, "file", len(raw), allocated=False),
        FileEntry(other, 3, "file", len(raw)),
    ], errors))
    assert not errors
    assert fs.read_calls == [(path, 0, len(raw))]
    hit, = hits
    assert (hit.module, hit.kind, hit.source_path) == ("windows.activity", "scheduled_task", path)
    assert hit.timestamp_ns == int(datetime(2026, 3, 20, 7, 30, tzinfo=UTC).timestamp()) * 1_000_000_000
    assert hit.data["time_basis"] == "task_xml_registration_date"
    assert hit.data["definition_only"] is True
    assert hit.data["principal"]["user_id"] == "S-1-5-21-1234"
    assert hit.data["severity"] == "info"
    assert hit.data["actions"][0]["arguments"] == "readme.txt"
    assert hit.data["actions"][1]["class_id"] == "{aabbccdd-1111-2222-3333-0123456789ab}"
    assert hit.data["triggers"] == [
        {"type": "BootTrigger", "enabled": False, "start_boundary": ""},
        {"type": "LogonTrigger", "enabled": True, "start_boundary": ""},
    ]


@pytest.mark.parametrize(("command", "indicator"), [
    (r"%LOCALAPPDATA%\Company\notepad.exe", "user_or_temp_command"),
    (r"\\fileserver\Company\notepad.exe", "unc_command"),
])
def test_location_indicators_are_heuristics_and_local_time_is_not_assumed(command, indicator):
    doc = (TASK.replace("UTF-16", "UTF-8")
           .replace("+01:00", "")
           .replace(r"C:\Windows\System32\notepad.exe", command))
    hit = windows_tasks.task_definition("/Windows/System32/Tasks/Inventory", doc.encode())
    assert hit.timestamp_ns is None
    assert hit.data["severity"] == "medium"
    assert hit.data["indicators"] == [indicator]
    archived = windows_tasks.task_definition("/Windows.old/Windows/System32/Tasks/Job", doc.encode())
    assert archived.data["archived_installation"] is True
    assert archived.data["severity"] == "info"
    disabled = doc.replace("<Settings>", "<Settings><Enabled>false</Enabled>")
    assert windows_tasks.task_definition("Inventory", disabled.encode()).data["severity"] == "info"


def test_invalid_oversized_and_unsafe_inputs_do_not_block_later_tasks():
    names = [f"{TASK_DIR}/{name}" for name in ("Malformed", "Large", "DTD", "Good", "Partial")]
    plain = TASK.replace("UTF-16", "UTF-8").encode()
    dtd = TASK.replace("<Task ", "<!DOCTYPE Task>\n<Task ").encode("utf-16")
    large = plain.replace(b"readme.txt", b"X" * (2 << 20) + b"tail")
    sizes = [4, len(large), len(dtd), len(plain), len(plain) + 1]
    fs = Evidence(dict(zip(names, (b"<Tas", large, dtd, plain, plain), strict=True)))
    entries = [FileEntry(path, i, "file", size) for i, (path, size) in enumerate(zip(names, sizes, strict=True))]
    errors = []
    hits = list(scan_activity(fs, entries, errors))
    assert [a.source_path for a in hits] == [names[1], names[3]]
    assert hits[0].data["actions"][0]["arguments"].endswith("tail")
    assert len(errors) == 3
    assert max(n for _, _, n in fs.read_calls) <= 1 << 20
    assert any("unsupported DTD" in error for error in errors)
    assert any("short read" in error for error in errors)


def test_task_date_outside_sqlite_integer_does_not_break_case_write():
    doc = TASK.replace("2026-03-20", "9999-12-01")
    hit = windows_tasks.task_definition("/Windows/System32/Tasks/Job", doc.encode("utf-16"))
    assert hit.timestamp_ns is None
    assert hit.data["registration_date"].startswith("9999-12-01")


def test_worker_dispatch_emits_task_from_winactivity_stage():
    path = f"{TASK_DIR}/Company/Inventory"
    raw = TASK.encode("utf-16")

    class TaskFS(Evidence):
        def walk(self, path="/"):
            yield FileEntry(f"{TASK_DIR}/Company/Inventory", 1, "file", len(raw))

    fs = TaskFS({path: raw})
    errors = []
    hits = list(scan_artifacts(fs, {"detectors": ["winactivity"], "scan_no_precount": True}, errors))
    assert [(a.kind, a.source_path) for a in hits] == [("scheduled_task", path)]
    assert not errors
