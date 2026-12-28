"""Find literal network indicators in PowerShell source without interpreting it."""
import re
from urllib.parse import urlsplit

LIMIT = 256 << 10
MAX_HITS = 8
SPAN = 2048

# Track source positions while hiding comments and strings from command matching.
# Strings stay visible in a second view solely to read literals following a command.
TOKEN = re.compile(
    r"""(?ms)(?P<comment><\#.*?(?:\#>|\Z)|\#[^\n]*)"""
    r"""|(?P<here>@'\n.*?(?:^'@|\Z)|@"\n.*?(?:^"@|\Z))"""
    r"""|(?P<string>'(?:''|[^'])*(?:'|\Z)|"(?:`.|[^"`]|\x60(?=\Z))*(?:"|\Z))"""
    r"""|(?P<continuation>`\n)"""
)
CALL = re.compile(
    r"""(?im)(?:^|[;=|&({])[ \t]*(?:(?:Microsoft\.PowerShell\.(?:Utility|Management)|BitsTransfer)\\)?"""
    r"""(?P<cmd>Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|iwr|irm|curl(?:\.exe)?|wget(?:\.exe)?)"""
    r"""(?![\w.-])|\.(?P<method>Download(?:String|File|Data)(?:Async|TaskAsync)?|Get(?:String|ByteArray|Stream)Async)"""
    r"""[ \t]*\("""
)
SOURCE = re.compile(r"""(?i)(?:['"])?((?:https?|ftp)://[^\s'"`<>;|(),]{1,2048})""")
NAMED_URI = re.compile(r"(?i)(?:^|\s)-Uri(?:[ \t]+|:[ \t]*)")
NAMED_SOURCE = re.compile(r"(?i)(?:^|\s)-Source(?:[ \t]+|:[ \t]*)")
END = re.compile(r"[\n;|]")
INLINE = re.compile(r"(?:^|\s)-(?:Command|c)\s+(.+)$", re.I)


def _redacted_address(value):
    """Only keep scheme, host, port and path; never copy URL credentials, query or fragment."""
    try:
        parts = urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not host or not re.fullmatch(r"[a-z0-9._:%-]+", host, flags=re.I | re.ASCII) or "$" in parts.netloc:
        return None
    if ":" in host:
        host = f"[{host}]"
    suffix = f":{port}" if port is not None else ""
    address = f"{parts.scheme}://{host}{suffix}{parts.path}"
    return address if len(address) <= 75 else address[:72] + "..."


def _views(body):
    code, literal, last = [], [], 0
    for hit in TOKEN.finditer(body):
        before = body[last:hit.start()]
        code.append(before)
        literal.append(before)
        raw = hit[0]
        if hit.lastgroup == "continuation":
            code.append("  ")
            literal.append("  ")
        else:
            blank = "".join("\n" if c == "\n" else " " for c in raw)
            code.append(blank)
            literal.append(raw if hit.lastgroup == "string" else blank)
        last = hit.end()
    return "".join(code) + body[last:], "".join(literal) + body[last:]


def network_indicators(source):
    limited = len(source) > LIMIT
    body = source[:LIMIT].replace("\r\n", "\n").replace("\r", "\n")
    code, literal = _views(body)
    hits = []
    for call in CALL.finditer(code):
        if len(hits) == MAX_HITS:
            limited = True
            break
        name = call["cmd"] or call["method"]
        line = body.count("\n", 0, call.start("cmd" if call["cmd"] else "method")) + 1
        after = call.end()
        cap = min(len(code), after + SPAN)
        stop = END.search(code, after, cap)
        end = stop.start() if stop else cap
        arguments = literal[after:end]
        if call["cmd"]:
            switch = NAMED_SOURCE if name.casefold() == "start-bitstransfer" else NAMED_URI
            named = switch.search(code, after, end)
            if named:
                arguments = literal[named.start():end].lstrip()
                # Whitespace in the code view can include a masked string; take the
                # literal after the switch, not the end of its masked whitespace.
                arguments = re.split(r"[:\s]", arguments, maxsplit=1)[-1]
        match = SOURCE.match(arguments.lstrip())
        source_address = _redacted_address(match[1]) if match else None
        detail = f"line {line}: PowerShell network request/download ({name})"
        hits.append(f"{detail}: {source_address or 'source address not resolved'}")
    return hits, limited


def inline_network(command_line):
    """Inspect an explicit -Command body only. Do not follow -File or decode arguments."""
    match = INLINE.search(command_line)
    if not match:
        return [], False
    body = match[1].strip()
    if len(body) >= 2 and body.startswith('"') and body.endswith('"'):
        body = body[1:-1]
    return network_indicators(body)
