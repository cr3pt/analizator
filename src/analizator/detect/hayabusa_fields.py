"""Resolve Hayabusa aliases on the original event, before rendering details."""
import csv
import re
from pathlib import Path
from typing import Any

from analizator.detect.chainsaw_rules import SYSTEM
from analizator.detect.sigma_rule import Event, Unsupported

_USER = {
    "LogFileCleared": "Channel SubjectUserName",
    "EventInfo": "AuthType BytesReceived BytesTransfered ConnectionProtocol ErrorCode IpAddress Resource SessionDuration Username",
    "EventXML": "Address Param1 Param2 Param3 SessionID User",
    "Operation_EssStarted": "NamespaceName PossibleCause Processid Provider Query User",
    "Operation_StartedOperational": "Code HostProcess ProcessID ProviderName ProviderPath",
    "Operation_TemporaryEssStarted": "NamespaceName Processid Query User",
    "Operation_ESStoConsumerBinding": "CONSUMER ESS Namespace PossibleCause",
    "InstallDeviceID": "DeviceInstanceID DriverDescription DriverProvider InstallStatus",
    "UMDFHostDeviceRequest": "InstanceId",
    "UMDFHostDeviceArrivalBegin": "InstanceId",
}
_PREFIX = {"LogFileCleared": "LogFileCleared", "EventInfo": "RdsGtw", "Operation_EssStarted": "OperationEssStarted",
           "InstallDeviceID": ""}
_SPECIAL = {
    "Operation_TemporaryEssStarted.User": "WMI-UserDataUser",
    "Operation_ESStoConsumerBinding.CONSUMER": "UserDataConsumer",
    "UMDFHostDeviceRequest.InstanceId": "DvrFmwkInstanceId",
    "UMDFHostDeviceArrivalBegin.InstanceId": "DvrFmwk2003InstanceId",
}
_TOKEN = re.compile(r"%([\w.-]+)(?:\[([1-9][0-9]{0,5})\])?%")


def defaults() -> dict[str, str]:
    result = {"InstanceID": "Event.UserData.UMDFHostDeviceArrivalBegin.InstanceId"}
    for group, names in _USER.items():
        for key in names.split():
            path = group + "." + key
            alias = _SPECIAL.get(path, _PREFIX.get(group, "UserData") + key)
            result[alias] = "Event.UserData." + path
    return result


DEFAULTS = defaults()


def read_aliases(path: Path) -> dict[str, str]:
    if not path.is_file() or path.is_symlink() or path.parent.is_symlink():
        return {}
    if path.stat().st_size > 1 << 20:
        raise Unsupported("alias table too large")
    result = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for i, row in enumerate(csv.reader(stream, strict=True), 1):
            if not row or row[0].startswith("#") or row == ["Alias", "EventKey"]:
                continue
            if len(row) != 2 or i > 4096:
                raise Unsupported(f"invalid alias row {i}")
            alias, source = (v.strip() for v in row)
            if not re.fullmatch(r"[\w.-]{1,128}", alias) or alias in result:
                raise Unsupported(f"invalid or duplicate alias at row {i}")
            if not re.fullmatch(r"Event\.(?:System|UserData|EventData)(?:\.[\w# .-]{1,256})?", source):
                raise Unsupported(f"invalid alias path at row {i}")
            if source.startswith("Event.System.") and source[13:] not in SYSTEM:
                raise Unsupported(f"unknown system field at row {i}")
            if alias in ("Channel", "Computer", "EventID") and source != "Event.System." + alias:
                raise Unsupported(f"reserved system alias at row {i}")
            result[alias] = source
    return result


def view(data: Event, fields: Event, aliases: dict[str, str]) -> Event:
    result = dict(fields)
    raw = data.get("fields") or {}
    paths = data.get("user_paths")
    for alias, source in aliases.items():
        if source.startswith("Event.UserData."):
            if not data.get("user_data"):
                continue
            if paths is None:
                continue
            path = source[15:]
            values: list[Any] = []
            for name, index in paths.get(path, ()):
                item = raw.get(name)
                if isinstance(item, list):
                    if 0 <= index < len(item):
                        values.append(item[index])
                elif index == 0 and item is not None:
                    values.append(item)
            result.pop(alias, None)
            if values:
                result[alias] = values[0] if len(values) == 1 else values
        elif source.startswith("Event.System."):
            attr = source[13:]
            value = (data.get("tau_system") or {}).get(attr, fields.get(SYSTEM[attr]))
            if value is not None:
                result[alias] = value
        elif not data.get("user_data"):
            name = source[16:] if source != "Event.EventData" else "Data"
            if name in raw:
                result[alias] = raw[name]
    return result


def native_view(data: Event, fields: Event, system_aliases: dict[str, str] | None = None) -> Event:
    """Hide placeholder strings for absent System fields only in Hayabusa."""
    empty = data.get("empty_system_fields", ())
    attrs = data.get("tau_system") or {}
    missing: set[str] = set()
    if data.get("channel") == "" and "Channel" not in empty:
        missing.add("Channel")
    if data.get("computer") == "" and "Computer" not in empty:
        missing.update(("Computer", "ComputerName"))
    if data.get("provider") == "" and "Provider" not in empty:
        missing.update(("Provider_Name", "ProviderName"))
    for source, key in (("Security_attributes.UserID", "SecurityUserID"),
                        ("Execution_attributes.ProcessID", "ExecutionProcessID"),
                        ("Execution_attributes.ThreadID", "ExecutionThreadID")):
        if fields.get(key) == "" and source not in attrs:
            missing.add(key)
    raw = data.get("fields") or {}
    has_data = not data.get("user_data") and "Data" in raw
    if not missing and not has_data and "EventData" not in fields:
        return fields
    result = dict(fields)
    for key in missing:
        result.pop(key, None)
    if missing and system_aliases:
        for alias, source in system_aliases.items():
            if SYSTEM[source[13:]] in missing:
                result.pop(alias, None)
    if has_data:
        result["EventData"] = raw["Data"]
    else:
        result.pop("EventData", None)
    return result


def render(template: str, fields: Event) -> str:
    """Hayabusa detail indexes start at one. Never expand placeholders inside values."""
    remaining = 8192

    def replace(token: re.Match[str]) -> str:
        nonlocal remaining
        if remaining <= 0:
            return ""
        value = fields.get(token[1])
        if token[2]:
            index = int(token[2]) - 1
            items = value if isinstance(value, list) else [value]
            value = items[index] if index < len(items) else None
        if isinstance(value, list):
            value = ", ".join(map(str, value))
        text = ("n/a" if value is None else str(value))[:remaining]
        remaining -= len(text)
        return text

    return _TOKEN.sub(replace, template[:8192])[:8192]
