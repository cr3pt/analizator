"""Static reader for selected, header-declared on-premises Exchange logs."""
import csv
import re
from collections.abc import Iterable, Iterator
from ipaddress import ip_address

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.log_lines import iter_lines
from analizator.timeutil import parse_rfc3339_ns

MODULE = "server.exchange"
_MAX_FIELDS = 192
_MAX_RECIPIENTS = 32
_NAME = r"[^/]+"
_INSTALL = r"(?:^|/)exchange server/v1[45]"
_ROTATION = r"(?:\.\d{1,4})?(?:\.(?:gz|bz2))?\Z"
_TRACKING = re.compile(
    _INSTALL + r"/transportroles/logs/messagetracking/"
    r"msgtrk(?:ma|md|ms)?\d{8}-\d+\.log" + _ROTATION
)
_SMTP = re.compile(
    _INSTALL + r"/transportroles/logs/"
    r"(?:(?:frontend|hub|mailbox|edge)/)?protocollog/smtp(send|receive)/"
    r"(?:(?:delivery|submission)/)?(?:send|recv)\d{10}-\d+\.log" + _ROTATION
)
_HTTP = re.compile(
    _INSTALL + rf"/logging/httpproxy/({_NAME})/"
    r"httpproxy_\d{10}-\d+\.log" + _ROTATION
)
_PROXY_ROUTES = {
    "autodiscover", "ecp", "eas", "ews", "mapi", "oab", "owa", "owacal", "powershell",
    "rpc", "rpchttp", "microsoft-server-activesync", "rest",
}
_HTTP_METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"}
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,47}")
_HEX_ID = re.compile(r"[a-fA-F0-9]{16}|[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}")
_EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}")
_FIELDS = {
    "exchange_message_tracking": frozenset({"date-time", "source", "event-id"}),
    "exchange_smtp": frozenset({"date-time", "session-id", "sequence-number", "event"}),
    "exchange_http_proxy": frozenset({"datetime", "requestid", "urlstem", "httpstatus"}),
}


def _layout(entry: FileEntry) -> tuple[str, str] | None:
    if entry.kind != "file" or not entry.allocated or entry.size <= 0:
        return None
    path = entry.path.replace("\\", "/").casefold()
    if _TRACKING.search(path):
        return "exchange_message_tracking", ""
    if match := _SMTP.search(path):
        return "exchange_smtp", match[1]
    if match := _HTTP.search(path):
        return "exchange_http_proxy", match[1] if match[1] in _PROXY_ROUTES else "other"
    return None


def is_exchange_log(entry: FileEntry) -> bool:
    """Select documented native log locations without opening the image."""
    return _layout(entry) is not None


def _csv(line: str) -> list[str]:
    return next(csv.reader((line,), strict=True))


def _number(value: str, digits: int = 12) -> int | None:
    if 0 < len(value) <= digits and value.isascii() and value.isdecimal():
        return int(value)
    return None


def _status(value: str) -> int | None:
    status = _number(value, 3)
    return status if status is not None and 100 <= status <= 599 else None


def _ip(value: str) -> str | None:
    if not value or len(value) > 45 or "%" in value:
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _endpoint(value: str) -> str | None:
    address, separator, raw_port = value.rpartition(":")
    if not separator:
        return None
    if address.startswith("[") and address.endswith("]"):
        address = address[1:-1]
    ip = _ip(address)
    port = _number(raw_port, 5)
    if ip is None or port is None or not 0 <= port <= 65535:
        return None
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _mailbox(value: str) -> str | None:
    return value if len(value) <= 254 and _EMAIL.fullmatch(value) else None


def _tracking(row: dict[str, str]) -> dict[str, object] | None:
    event = row["event-id"]
    source = row["source"]
    if not _TOKEN.fullmatch(event) or not _TOKEN.fullmatch(source):
        return None
    data: dict[str, object] = {"event_id": event.upper(), "event_source": source.upper()}
    for key in ("internal-message-id", "recipient-count", "total-bytes"):
        if (number := _number(row.get(key, ""), 20)) is not None:
            data[key.replace("-", "_")] = number
    if _HEX_ID.fullmatch(network_id := row.get("network-message-id", "")):
        data["network_message_id"] = network_id.lower()
    for key in ("client-ip", "server-ip", "original-client-ip", "original-server-ip"):
        if (ip := _ip(row.get(key, ""))) is not None:
            data[key.replace("-", "_")] = ip
    if (sender := _mailbox(row.get("sender-address", ""))) is not None:
        data["sender"] = sender
    recipients = row.get("recipient-address", "").split(";", _MAX_RECIPIENTS)
    if len(recipients) > _MAX_RECIPIENTS:
        data["recipients_truncated"] = True
    listed = [mailbox for value in recipients[:_MAX_RECIPIENTS]
              if (mailbox := _mailbox(value)) is not None]
    if listed:
        data["recipients"] = listed
    return data


def _smtp(row: dict[str, str], direction: str) -> dict[str, object] | None:
    # Never inspect data/context: even the first word of an auth continuation or message
    # fragment can contain secret or message material.
    event = row["event"]
    session_id = row["session-id"]
    sequence = _number(row["sequence-number"])
    if event not in {"+", "-", ">", "<", "*"} or sequence is None or not _HEX_ID.fullmatch(session_id):
        return None
    data: dict[str, object] = {
        "direction": direction,
        "event": event,
        "session_id": session_id.lower(),
        "sequence_number": sequence,
    }
    for key in ("local-endpoint", "remote-endpoint"):
        if (endpoint := _endpoint(row.get(key, ""))) is not None:
            data[key.replace("-", "_")] = endpoint
    return data


def _http(row: dict[str, str], protocol: str) -> dict[str, object] | None:
    request_id = row["requestid"]
    status = _status(row["httpstatus"])
    if not _HEX_ID.fullmatch(request_id) or status is None:
        return None
    data: dict[str, object] = {
        "request_id": request_id.lower(), "http_status": status, "proxy_protocol": protocol,
    }
    if (backend := _status(row.get("backendstatus", ""))) is not None:
        data["backend_status"] = backend
    if (method := row.get("method", "").upper()) in _HTTP_METHODS:
        data["method"] = method
    if (ip := _ip(row.get("clientipaddress", ""))) is not None:
        data["client_ip"] = ip
    if (auth := row.get("isauthenticated", "").casefold()) in {"true", "false"}:
        data["is_authenticated"] = auth == "true"
    for field in ("requestbytes", "responsebytes"):
        if (amount := _number(row.get(field, ""))) is not None:
            data["request_bytes" if field == "requestbytes" else "response_bytes"] = amount
    # Only retain a known endpoint family. Paths can carry secrets or opaque tokens even
    # when UrlQuery is a standalone field; do not emit the original path, query or cookie.
    stem = row["urlstem"]
    if stem.startswith("/") and not stem.startswith("//"):
        family = re.split(r"[/;?#]", stem[1:], maxsplit=1)[0].casefold()
        if family in _PROXY_ROUTES:
            data["url_family"] = family
    return data


def _scan_file(
    fs: FileSystem, entry: FileEntry, errors: list[str], layout: tuple[str, str],
) -> Iterator[Artifact]:
    kind, context = layout
    fields: list[str] | None = None
    bad_headers = bad_rows = 0
    recognized = False
    for lineno, line in iter_lines(fs, entry, errors):
        if not (line := line.strip()):
            continue
        header = line[:8].casefold() == "#fields:"
        if line.startswith("#") and not header:
            continue
        try:
            values = _csv(line[8:].strip() if header else line)
        except (csv.Error, StopIteration):
            if header:
                fields = None
                bad_headers += 1
            else:
                bad_rows += 1
            continue
        if header or (kind == "exchange_http_proxy" and fields is None
                      and any(value.strip().casefold() == "datetime" for value in values)):
            declared = [value.strip().casefold() for value in values]
            if (len(declared) <= _MAX_FIELDS and len(set(declared)) == len(declared)
                    and all(declared) and _FIELDS[kind].issubset(declared)):
                fields = declared
                recognized = True
            else:
                fields = None
                bad_headers += 1
            continue
        if fields is None or len(values) != len(fields):
            bad_rows += 1
            continue
        row = dict(zip(fields, (value.strip() for value in values), strict=True))
        source_time = row["datetime" if kind == "exchange_http_proxy" else "date-time"]
        ts = parse_rfc3339_ns(source_time)
        if ts is None or not -(1 << 63) <= ts < (1 << 63):
            bad_rows += 1
            continue
        if kind == "exchange_message_tracking":
            data = _tracking(row)
        elif kind == "exchange_smtp":
            data = _smtp(row, context)
        else:
            data = _http(row, context)
        if data is None:
            bad_rows += 1
            continue
        yield Artifact(MODULE, kind, entry.path, ts, {"line": lineno, "source_time": source_time, **data})
    if not recognized:
        errors.append(f"{entry.path[:400]}: unsupported or missing Exchange log fields")
    if bad_headers or bad_rows:
        errors.append(f"{entry.path[:400]}: skipped Exchange headers: {bad_headers}; rows: {bad_rows}")


def scan(
    fs: FileSystem, entries: Iterable[FileEntry], errors: list[str],
) -> Iterator[Artifact]:
    for entry in entries:
        if layout := _layout(entry):
            yield from _scan_file(fs, entry, errors, layout)
