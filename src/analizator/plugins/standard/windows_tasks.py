"""Read allocated Windows Task Scheduler XML definitions; never execute task actions."""

import re
from datetime import UTC, datetime
from xml.etree import ElementTree as ET

from analizator.contracts.types import Artifact

MAX_XML = 256 << 10
NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
_TASK_PATH = re.compile(r"^/(?:windows\.old/)?windows/system32/tasks/[^:]+$", re.IGNORECASE)
_USER_PATH = re.compile(
    r"^(?:[a-z]:|%systemdrive%)\\(?:users\\|windows\\temp(?:\\|$))", re.IGNORECASE
)
_USER_ENV = re.compile(r"^%(?:temp|tmp|userprofile|appdata|localappdata|public)%(?:\\|$)", re.IGNORECASE)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def is_task_path(path: str) -> bool:
    return _TASK_PATH.fullmatch(path.replace("\\", "/")) is not None


def _text(node: ET.Element, *steps: str, limit: int = 1024) -> str:
    return (node.findtext("/".join(NS + s for s in steps)) or "").strip()[:limit]


def _boolean(text: str) -> bool | None:
    if text in ("true", "1"):
        return True
    if text in ("false", "0"):
        return False
    return None


def _date(value: str) -> int | None:
    # Do not infer the original Windows time zone for a local timestamp.
    if "T" not in value:
        return None
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is not None:
            delta = dt - _EPOCH
            stamp = ((delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds) * 1000
            return stamp if -(1 << 63) <= stamp < (1 << 63) else None
    except (ValueError, OverflowError):
        pass
    return None


def _root(data: bytes) -> ET.Element:
    if len(data) > MAX_XML:
        raise ValueError("scheduled task XML byte limit")
    try:
        if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
            raise ValueError("unsupported UTF-32 scheduled task XML")
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = data.decode("utf-16")
        elif data.startswith(b"<\x00"):
            text = data.decode("utf-16-le")
        elif data.startswith(b"\x00<"):
            text = data.decode("utf-16-be")
        else:
            text = data.decode("utf-8-sig")
        # Inspect the decoded text, including UTF-16, before invoking Expat.
        if "\x00" in text or "<!DOCTYPE" in text or "<!ENTITY" in text:
            raise ValueError("unsupported DTD/entity declaration or XML encoding")
        root = ET.fromstring(text)
    except (UnicodeDecodeError, ET.ParseError) as exc:
        raise ValueError("invalid scheduled task XML") from exc
    if root.tag != NS + "Task" or root.find(NS + "Actions") is None:
        raise ValueError("not a Task Scheduler definition")
    return root


def _path_indicator(command: str) -> str:
    # This is static string classification, not Windows path resolution.
    path = command.strip('"').replace("/", "\\")
    if path.startswith("\\\\") and not path.startswith(("\\\\?\\", "\\\\.\\")):
        return "unc_command"
    if _USER_PATH.match(path) or _USER_ENV.match(path):
        return "user_or_temp_command"
    return ""


def task_definition(path: str, data: bytes) -> Artifact:
    root = _root(data)
    task_actions = root.find(NS + "Actions")
    assert task_actions is not None  # _root validated the required section.
    date = _text(root, "RegistrationInfo", "Date", limit=64)
    stamp = _date(date)
    actions: list[dict[str, str]] = []
    indicators = set()
    for element in task_actions:
        if not element.tag.startswith(NS):
            continue
        if len(actions) == 32:
            raise ValueError("scheduled task action limit")
        kind = element.tag.removeprefix(NS)
        if kind not in {"Exec", "ComHandler", "ShowMessage", "SendEmail"}:
            continue
        action = {"type": kind}
        if kind == "Exec":
            action.update(
                command=_text(element, "Command"),
                arguments=_text(element, "Arguments", limit=2048),
                working_directory=_text(element, "WorkingDirectory"),
            )
            if location := _path_indicator(action["command"]):
                indicators.add(location)
        elif kind == "ComHandler":
            action["class_id"] = _text(element, "ClassId", limit=64)
        actions.append(action)
    trigger_section = root.find(NS + "Triggers")
    triggers = []
    if trigger_section is not None:
        for element in trigger_section:
            if not element.tag.startswith(NS):
                continue
            if len(triggers) == 48:
                raise ValueError("scheduled task trigger limit")
            enabled = _text(element, "Enabled", limit=8)
            triggers.append({
                "type": element.tag.removeprefix(NS)[:64],
                "enabled": _boolean(enabled) if enabled else True,
                "start_boundary": _text(element, "StartBoundary", limit=64),
            })
    context = task_actions.attrib.get("Context", "")[:128]
    principals = root.findall(f"{NS}Principals/{NS}Principal")
    principal = next((p for p in principals if p.attrib.get("id") == context), None) if context else None
    if principal is None and not context and len(principals) == 1:
        principal = principals[0]
    enabled = _text(root, "Settings", "Enabled", limit=8)
    task_enabled = _boolean(enabled) if enabled else True
    archived = path.replace("\\", "/").casefold().startswith("/windows.old/")
    details = {
        "severity": "medium" if indicators and task_enabled is not False and not archived else "info",
        "archived_installation": archived,
        "uri": _text(root, "RegistrationInfo", "URI"),
        "author": _text(root, "RegistrationInfo", "Author"),
        "registration_date": date,
        "time_basis": "task_xml_registration_date" if stamp is not None else "unknown",
        "actions_context": context,
        "principal": ({
            "user_id": _text(principal, "UserId", limit=256),
            "group_id": _text(principal, "GroupId", limit=256),
            "run_level": _text(principal, "RunLevel", limit=64),
            "logon_type": _text(principal, "LogonType", limit=64),
        } if principal is not None else None),
        "enabled": task_enabled,
        "hidden": _boolean(_text(root, "Settings", "Hidden", limit=8)),
        "triggers": triggers,
        "actions": actions,
        "indicators": sorted(indicators),
        "definition_only": True,
    }
    return Artifact("windows.activity", "scheduled_task", path, stamp, details)
