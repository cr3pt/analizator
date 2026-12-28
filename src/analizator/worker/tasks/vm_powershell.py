"""Find literal launcher and network indicators without interpreting PowerShell."""
import ntpath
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

START = re.compile(r"(?m)(?P<separator>^|[;=|&({])")
SPACE = re.compile(r"[ \t]*")
ARGUMENT = re.compile(r"""[ \t]*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s;|&(){}<>'"]+))(?![^\s;|&(){}<>])""")
LAUNCHERS = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
COMMAND_FLAGS = frozenset({"-command", "-c", "-commandwithargs", "-cwa"})
STOP_FLAGS = COMMAND_FLAGS | {"-file", "-f", "-encodedcommand", "-ec", "-e", "--", "--%"}
VALUE_FLAGS = frozenset({"-executionpolicy", "-windowstyle", "-inputformat", "-outputformat",
                         "-version", "-configurationname", "-workingdirectory", "-settingsfile"})
SWITCHES = frozenset({"-nologo", "-noprofile", "-noexit", "-noninteractive", "-sta", "-mta"})
POLICY_CLUE = "PowerShell launcher requests execution-policy bypass"
HIDDEN_COMMAND_CLUE = "PowerShell launcher requests execution-policy bypass and a hidden inline command"


def _argument(text, offset, end=None):
    match = ARGUMENT.match(text, offset, len(text) if end is None else end)
    if match is None:
        return None
    return next(value for value in match.groups() if value is not None), match.end()


def launcher_indicator(arguments):
    """Recognize known literal launcher options, stopping before any script or command body."""
    options = {}
    position = 0
    boundary = ""
    for _ in range(64):
        token = _argument(arguments, position)
        if token is None:
            break
        value, position = token
        flag = value.casefold()
        if flag in STOP_FLAGS:
            boundary = flag
            break
        if flag in SWITCHES:
            continue
        if flag not in VALUE_FLAGS:
            break
        token = _argument(arguments, position)
        if token is None or token[0].startswith("-"):
            break
        option, position = token
        options[flag] = option.casefold()
    if options.get("-executionpolicy") == "bypass":
        if options.get("-windowstyle") == "hidden" and boundary in COMMAND_FLAGS:
            return HIDDEN_COMMAND_CLUE
        return POLICY_CLUE
    return None


def policy_indicators(source):
    limited = len(source) > LIMIT
    body = source[:LIMIT].replace("\r\n", "\n").replace("\r", "\n")
    code, literal = _views(body)
    hits = []
    for start in START.finditer(code):
        # Match the launcher against the literal view at a *code* boundary.
        # A quoted executable is a call only after the actual call operator.
        offset = start.end("separator")
        end = min(len(body), offset + SPAN)
        whitespace = SPACE.match(literal, offset, end)
        assert whitespace is not None
        beginning = whitespace.end()
        if beginning == end:
            continue
        if literal[beginning] in "'\"":
            if start["separator"] != "&":
                continue
        elif code[beginning].isspace():
            continue  # An interior line of a multiline quoted string is not code.
        token = _argument(literal, beginning, end)
        if token is None:
            continue
        command, after = token
        if any(c in command for c in "$`*?") or ntpath.basename(command).casefold() not in LAUNCHERS:
            continue
        if detail := launcher_indicator(literal[after:end]):
            if len(hits) == MAX_HITS:
                limited = True
                break
            hits.append(f"line {body.count(chr(10), 0, offset) + 1}: {detail}")
    return hits, limited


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
