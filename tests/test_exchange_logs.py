import gzip
from dataclasses import replace
from typing import cast

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import FileEntry
from analizator.plugins.standard import exchange_logs

_ROOT = "/Program Files/Microsoft/Exchange Server/V15"
_TRACK = f"{_ROOT}/TransportRoles/Logs/MessageTracking/MSGTRKMD20261228-1.LOG"
_SMTP = f"{_ROOT}/TransportRoles/Logs/FrontEnd/ProtocolLog/SmtpReceive/RECV2026122813-1.LOG"
_PROXY = f"{_ROOT}/Logging/HttpProxy/Owa/HttpProxy_2026122813-1.LOG"
_TIME = "2026-12-28T13:04:05.321012345Z"
_ID = "e2667f05-a777-4dfb-919f-58656275955f"


class _Image:
    def __init__(self, path: str, data: bytes) -> None:
        self.path = path
        self.content = data
        self.calls = 0

    def read(self, path: str, offset: int, size: int) -> bytes:
        assert path == self.path
        self.calls += 1
        return self.content[offset : offset + size]


def _scan(path: str, text: str):
    data = text.encode("utf-8")
    if path.endswith(".gz"):
        data = gzip.compress(data)
    image = _Image(path, data)
    entry = FileEntry(path, 1, "file", len(data))
    errors: list[str] = []
    result = list(exchange_logs.scan(cast(FileSystem, image), [entry], errors))
    return result, errors, image.calls


def test_tracking_reordered_fields_crlf_quoted_commas_and_rotation():
    records, errors, _ = _scan(
        _TRACK + ".3.gz",
        "\ufeff#Software: Microsoft Exchange Server\r\n"
        "#Fields: event-id,date-time,message-subject,source,client-ip,sender-address,"
        "recipient-address,recipient-count,network-message-id,custom-data\r\n"
        f'RECEIVE,{_TIME},"hidden, subject",SMTP,192.0.2.10,alice@example.test,'
        f'bob@example.test;carol@example.test,2,{_ID},private-custom-value\r\n',
    )
    assert not errors
    item, = records
    assert item.module == "server.exchange"
    assert item.kind == "exchange_message_tracking"
    assert item.source_path == _TRACK + ".3.gz"
    assert item.timestamp_ns == 1798463045321012345
    assert item.data == {
        "source_time": _TIME, "line": 3, "event_id": "RECEIVE", "event_source": "SMTP",
        "client_ip": "192.0.2.10", "sender": "alice@example.test",
        "recipients": ["bob@example.test", "carol@example.test"], "recipient_count": 2,
        "network_message_id": _ID,
    }


def test_smtp_only_session_metadata_never_raw_content():
    records, errors, _ = _scan(
        _SMTP,
        "#Log-Type: SMTP Receive Protocol Log\n"
        "#Fields: date-time,connector-id,session-id,sequence-number,local-endpoint,"
        "remote-endpoint,event,data,context\n"
        f'{_TIME},EX1,08Da00012FF789AD,17,[2001:db8::1]:25,192.0.2.12:10000,>,'
        '"AUTH LOGIN synthetic-secret","context, with secret"\n',
    )
    assert not errors
    item, = records
    assert item.kind == "exchange_smtp"
    assert item.data == {
        "source_time": _TIME, "line": 3, "direction": "receive", "event": ">",
        "sequence_number": 17, "session_id": "08da00012ff789ad",
        "local_endpoint": "[2001:db8::1]:25", "remote_endpoint": "192.0.2.12:10000",
    }


def test_http_proxy_accepts_bare_header_and_redacts_auth_and_url():
    records, errors, _ = _scan(
        _PROXY,
        "DateTime,RequestId,UrlStem,HttpStatus,BackEndStatus,Method,ClientIpAddress,"
        "IsAuthenticated,AuthenticatedUser,UrlQuery,BackEndCookie,GenericInfo,UserAgent\n"
        f'{_TIME},{_ID},/owa/secret-fragment?code=secret,503,500,POST,::1,True,'
        'hidden-user,another=token,private-cookie,"diagnostic, secret",private-agent\n',
    )
    assert not errors
    assert records[0].kind == "exchange_http_proxy"
    assert records[0].data == {
        "source_time": _TIME, "line": 2, "request_id": _ID, "http_status": 503,
        "proxy_protocol": "owa", "backend_status": 500, "method": "POST",
        "client_ip": "::1", "is_authenticated": True, "url_family": "owa",
    }


def test_duplicate_header_invalidates_layout_until_valid_redeclaration():
    records, errors, _ = _scan(
        _TRACK,
        "#Fields: date-time,event-id,event-id,source\n"
        f"{_TIME},SEND,RECEIVE,SMTP\n"
        "#Fields: date-time,event-id,source\n"
        f'{_TIME},SEND,"unterminated secret\n'
        "invalid-time,SEND,SMTP\n"
        f"{_TIME},SEND,SMTP,extra secret\n"
        f"{_TIME},SEND,SMTP\n",
    )
    assert [record.data["line"] for record in records] == [7]
    assert len(errors) == 1
    assert "headers: 1; rows: 4" in errors[0]
    assert "secret" not in repr(errors)


def test_select_only_allocated_regular_files_at_supported_locations():
    template = FileEntry(_TRACK, 1, "file", 123)
    assert exchange_logs.is_exchange_log(template)
    assert not exchange_logs.is_exchange_log(replace(template, allocated=False))
    assert not exchange_logs.is_exchange_log(replace(template, kind="symlink"))
    assert not exchange_logs.is_exchange_log(replace(template, size=0))
    assert not exchange_logs.is_exchange_log(replace(template, path=_TRACK + ".exe"))
    assert _scan("/Users/test/MSGTRK20261228-1.log", "content") == ([], [], 0)


def test_reports_unrecognized_layout_without_copying_input():
    records, errors, _ = _scan(_PROXY, "#Fields: Unknown,RawDump\nprivate,-\n")
    assert not records
    assert "unsupported or missing Exchange log fields" in errors[0]
    assert "private" not in repr(errors)


def test_long_exchange_data_is_parsed_but_not_disclosed():
    records, errors, _ = _scan(
        _SMTP,
        "#Fields: date-time,connector-id,session-id,sequence-number,local-endpoint,"
        "remote-endpoint,event,data,context\n"
        f"{_TIME},EX1,08Da00012FF789AD,17,[2001:db8::1]:25,192.0.2.12:10000,>,"
        + "private" * 25_000 + ",context\n",
    )
    assert not errors and len(records) == 1
    assert "private" not in repr(records)
