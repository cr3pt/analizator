"""Case-local event projection. All writes participate in the caller's checkpoint."""
import json
import re
from dataclasses import dataclass

from analizator.cli_output import printable
from analizator.native_core import kernel
from analizator.timeline import artifact_clock
from analizator.timeutil import parse_rfc3339_ns

_macb_rows = kernel("macb_rows")

SCHEMA = (
    "CREATE TABLE IF NOT EXISTS tl_sources(sid INTEGER PRIMARY KEY, source TEXT UNIQUE, origin TEXT)",
    "CREATE TABLE IF NOT EXISTS tl_files(fid INTEGER PRIMARY KEY, sid INTEGER, identity BLOB, path TEXT,"
    " normalized TEXT, inode TEXT, allocated INTEGER, UNIQUE(sid,identity))",
    "CREATE INDEX IF NOT EXISTS tl_paths ON tl_files(sid,normalized)",
    "CREATE TABLE IF NOT EXISTS tl_events(eid INTEGER PRIMARY KEY AUTOINCREMENT, sid INTEGER NOT NULL,"
    " ns INTEGER, fid INTEGER, macb TEXT, aid INTEGER, label TEXT, warning TEXT)",
    "CREATE INDEX IF NOT EXISTS tl_times ON tl_events(sid,ns,eid)",
    "CREATE INDEX IF NOT EXISTS tl_scope_art ON tl_events(sid,aid) WHERE aid IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS tl_art ON tl_events(aid) WHERE aid IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS tl_file ON tl_events(fid) WHERE fid IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS tl_warn ON tl_events(sid,ns) WHERE warning IS NOT NULL",
    "CREATE TABLE IF NOT EXISTS tl_links(sid INTEGER, kind TEXT, value TEXT, eid INTEGER,"
    " PRIMARY KEY(sid,kind,value,eid)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS tl_reverse ON tl_links(eid)",
    "CREATE TABLE IF NOT EXISTS tl_log(sid INTEGER,stream TEXT,number INTEGER,ns INTEGER,eid INTEGER PRIMARY KEY)",
    "CREATE INDEX IF NOT EXISTS tl_stream ON tl_log(sid,stream,number)",
    "CREATE TABLE IF NOT EXISTS tl_marks(mark INTEGER PRIMARY KEY,sid INTEGER,lo INTEGER,hi INTEGER,"
    " event INTEGER,body TEXT,created_ns INTEGER)",
)
MIN, MAX = -(2**63), 2**63 - 1
PAGE = 300


def prepare(db, source, origin):
    for sql in SCHEMA:
        db.execute(sql)
    db.execute("INSERT OR IGNORE INTO tl_sources(source,origin) VALUES(?,?)", (source, origin))
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='artifacts'").fetchone():
        return
    db.execute("""CREATE TRIGGER IF NOT EXISTS tl_delete AFTER DELETE ON artifacts BEGIN
        DELETE FROM tl_links WHERE eid IN (SELECT eid FROM tl_events WHERE aid=OLD.id);
        DELETE FROM tl_log WHERE eid IN (SELECT eid FROM tl_events WHERE aid=OLD.id);
        DELETE FROM tl_events WHERE aid=OLD.id;
        END""")
    # Backfill attributed artifacts once, including results saved before the upgrade.
    last = db.execute('SELECT max(aid) FROM tl_events WHERE sid=? AND aid IS NOT NULL', (sid(db, source),)).fetchone()[0]
    project(db, source, last or 0)


def sid(db, source):
    return db.execute("SELECT sid FROM tl_sources WHERE source=?", (source,)).fetchone()[0]


def norm(value):
    value = value.replace("\\", "/").removeprefix("//?/")
    return re.sub("^[a-zA-Z]:/", "/", value).casefold()


def text(value):
    return printable(value) if isinstance(value, str) else ""


def _python_macb(files):
    for fid, times in files:
        stamps = {}
        for i, stamp in enumerate(times):
            if type(stamp) is int and MIN <= stamp <= MAX:
                stamps.setdefault(stamp, list("...."))[i] = "MACB"[i]
        for ns, flags in stamps.items():
            yield fid, ns, "".join(flags)


def index_files(db, scope, batch):
    files = []
    for identity, entry in batch.items():
        path = text(entry.path)
        cursor = db.execute("INSERT OR IGNORE INTO tl_files(sid,identity,path,normalized,inode,allocated) "
                            "VALUES(?,?,?,?,?,?)", (scope, identity, path, norm(path), str(entry.inode), entry.allocated))
        if not cursor.rowcount:
            continue
        files.append((cursor.lastrowid, (entry.mtime_ns, entry.atime_ns, entry.ctime_ns, entry.btime_ns)))
    if files:
        rows = (_macb_rows or _python_macb)(files)
        db.executemany("INSERT INTO tl_events(sid,fid,ns,macb) VALUES(?,?,?,?)",
                       ((scope, fid, ns, flags) for fid, ns, flags in rows))


def describe(module, kind, path, ns, data):
    from analizator.plugins.standard.windows_evtx import sysmon_context

    links = set()
    warnings = []
    def add(key, value):
        if isinstance(value, str) and value.strip() not in ("", "-"):
            links.add((key, norm(value) if key == "path" else value.casefold()))

    label = kind
    target = path
    if module == "windows.evtx":
        fields = data.get("fields")
        fields = fields if isinstance(fields, dict) else {}
        host = text(data.get("computer")).casefold()
        code = data.get("event_id")
        code = code if type(code) is int else 0
        context = sysmon_context(data)
        label = f"{host} · {code}"
        if context:
            label += " · " + str(context["event"])
            for name, key in (("process_guid", "process"), ("parent_process_guid", "parent")):
                guid = context.get(name)
                if host and isinstance(guid, str) and guid.replace("-", "").strip("0"):
                    add(key, host + "|" + guid)
            if code == 1:
                add("exec", fields.get("Image"))
            if code == 11:
                add("writer", norm(text(fields.get("TargetFilename"))))
            if code == 2:
                warnings.append("Sysmon 2 · zmiana czasu utworzenia")
            target = text(fields.get("TargetFilename")) or text(fields.get("Image")) or path
            add("path", fields.get("Image"))
            add("path", fields.get("ParentImage"))
        elif code == 4688 and text(data.get("channel")).lower() == "security":
            target = text(fields.get("NewProcessName")) or path
            label += " · start"
        for field in ("User", "TargetUserSid", "SubjectUserSid", "TargetUserName", "SubjectUserName"):
            if host and text(fields.get(field)):
                add("user", host + "|" + text(fields[field]))
        for field in ("LogonId", "TargetLogonId", "SubjectLogonId"):
            if host and text(fields.get(field)) not in ("", "-", "0x0"):
                add("session", host + "|" + text(fields[field]))
        for field in ("QueryName", "DestinationIp", "DestinationHostname", "SourceIp", "IpAddress"):
            add("network", fields.get(field))
        for field in ("Image", "DestinationIp", "DestinationPort", "QueryName", "User", "TargetUserName"):
            if text(fields.get(field)):
                label += " · " + text(fields[field])
        if code == 4616 and text(data.get("channel")).lower() == "security":
            warnings.append("4616 · zmiana zegara systemowego")
        if code == 1102 and text(data.get("channel")).lower() == "security":
            warnings.append("1102 · sprawdź wyczyszczenie dziennika")
    elif kind.startswith("browser_download") or kind == "browser_visit":
        target = text(data.get("target_path")) or path
        urls = data.get("urls")
        for value in [data.get("url"), data.get("referrer"), data.get("tab_url"), *(urls if isinstance(urls, list) else [])]:
            add("url", value)
            if text(value):
                label += " · " + text(value)
    elif kind.startswith(("mft_", "usn_")):
        record = data.get("file_record", data.get("record"))
        seq = data.get("file_sequence", data.get("sequence"))
        if type(record) is int and type(seq) is int:
            add("ntfs", f"{record}:{seq}")
        reasons = data.get("reasons")
        if isinstance(reasons, list):
            label += " · " + ", ".join(text(x) for x in reasons)
        si, fn = data.get("si_b_ns"), data.get("fn_b_ns")
        if kind == "mft_timestomp" or (type(si) is int and type(fn) is int and si < fn):
            warnings.append("MFT · możliwy timestomping SI/FN")
    raw = data.get("source_time")
    original = parse_rfc3339_ns(raw) if isinstance(raw, str) else None
    if original is not None and ns is not None and abs(original - ns) > 10**9:
        warnings.append("Rozbieżność zegarów > 1 s")
    if target and (module != "windows.evtx" or target != path):
        add("path", target)
    return target, label, links, " · ".join(warnings) or None


def project(db, source, after):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='tl_sources'").fetchone():
        return
    row = db.execute("SELECT sid FROM tl_sources WHERE source=?", (source,)).fetchone()
    if not row:
        return
    scope = row[0]
    for aid, module, kind, path, stamp, raw in db.execute(
            "SELECT id,module,kind,source_path,timestamp_ns,data FROM artifacts WHERE id>? ORDER BY id", (after,)):
        if source not in raw:
            continue
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if not isinstance(data, dict) or data.get("scan_source") != source:
            continue
        ns, _ = artifact_clock(module, stamp, data)
        target, label, links, warning = describe(module, kind, path, ns, data)
        eid = db.execute("INSERT INTO tl_events(sid,ns,aid,label,warning) VALUES(?,?,?,?,?)",
                         (scope, ns, aid, label, warning)).lastrowid
        db.executemany("INSERT INTO tl_links VALUES(?,?,?,?)", ((scope, k, v, eid) for k, v in links))
        number = data.get("record_id")
        if (module == "windows.evtx" and type(number) is int and 0 < number <= MAX and ns is not None
                and text(data.get("computer")) and text(data.get("channel")) and not data.get("recovered")):
            stream = json.dumps([data["computer"], data["channel"], path])
            db.execute("INSERT INTO tl_log VALUES(?,?,?,?,?)", (scope, stream, number, ns, eid))
        if kind == "usn_record" and "file_create" in label and ns is not None:
            compare_birth(db, scope, norm(target), eid, ns)
        if target != path:
            db.execute("INSERT INTO tl_links VALUES(?,?,?,?)", (scope, "display", target, eid))


def compare_birth(db, scope, path, eid, ns):
    birth = db.execute("""SELECT min(e.ns) FROM tl_files f JOIN tl_events e ON e.fid=f.fid
        WHERE f.sid=? AND f.normalized=? AND e.macb LIKE '%B'""", (scope, path)).fetchone()[0]
    if birth is not None and birth < ns - 2_000_000_000:
        db.execute("UPDATE tl_events SET warning=coalesce(warning||' · ','')||? WHERE eid=?",
                   ("B wcześniejsze niż USN CREATE · sprawdź ponowne użycie ścieżki", eid))


@dataclass(frozen=True)
class Query:
    sid: int
    lo: int = MIN
    hi: int = MAX
    mode: str = ""
    value: str = ""
    anchor: int = 0
    reverse: bool = False
    cursor: tuple[int, int] | None = None


def criteria(q):
    sql = "e.sid=? AND e.ns BETWEEN ? AND ?"
    args = [q.sid, q.lo, q.hi]
    if q.mode == "warnings":
        sql += """ AND (e.warning IS NOT NULL OR e.eid IN (
            SELECT eid FROM (SELECT eid,ns,number,lag(number) OVER stream_order prev,
                lag(ns) OVER stream_order prev_ns FROM tl_log WHERE sid=?
                WINDOW stream_order AS (PARTITION BY stream ORDER BY number,eid))
            WHERE number>prev+1 OR (number>prev AND ns<prev_ns-1000000000)))"""
        args.append(q.sid)
    elif q.mode == "marks":
        sql += " AND EXISTS(SELECT 1 FROM tl_marks m WHERE m.sid=e.sid AND e.ns BETWEEN m.lo AND m.hi)"
    elif q.mode == "writer":
        sql += " AND e.eid IN (SELECT eid FROM tl_links WHERE sid=? AND kind='writer' AND value=?)"
        args.extend([q.sid, norm(q.value)])
    elif q.mode in ("file", "download"):
        path = norm(q.value)
        sql += """ AND (e.fid IN (SELECT fid FROM tl_files WHERE sid=? AND normalized=?)
            OR e.eid IN (SELECT eid FROM tl_links WHERE sid=? AND kind='path' AND value=?)
            OR e.eid IN (SELECT b.eid FROM tl_links a JOIN tl_links b
                ON a.kind=b.kind AND a.sid=b.sid AND a.value=b.value WHERE a.sid=? AND a.kind='ntfs'
                AND a.eid IN (SELECT eid FROM tl_links WHERE sid=? AND kind='path' AND value=?)))"""
        args.extend([q.sid, path, q.sid, path, q.sid, q.sid, path])
        if q.mode == "download":
            sql += " AND e.label LIKE 'browser_download%'"
    elif q.mode in ("before", "after"):
        # UNION prevents cycles. Only traverse explicit host + GUID edges recursively.
        src, dst = ("process", "parent") if q.mode == "before" else ("parent", "process")
        sql += """ AND (e.eid IN (
          WITH RECURSIVE lineage(value) AS (
            SELECT value FROM tl_links WHERE sid=? AND eid=? AND kind='process'
            UNION
            SELECT b.value FROM lineage x JOIN tl_links a ON a.value=x.value AND a.kind=? AND a.sid=?
            JOIN tl_links b ON b.eid=a.eid AND b.kind=? AND b.sid=?
          )
          SELECT eid FROM tl_links WHERE sid=? AND kind='process' AND value IN lineage
          UNION SELECT b.eid FROM tl_links a JOIN tl_links b ON b.sid=a.sid AND b.kind=a.kind AND b.value=a.value
            WHERE a.sid=? AND a.eid=? AND a.kind IN ('path','ntfs','url','session')
          UNION SELECT eid FROM tl_links WHERE sid=? AND kind='path' AND value=?
        ) OR e.fid IN (SELECT fid FROM tl_files WHERE sid=? AND normalized=?))"""
        args.extend([q.sid, q.anchor, src, q.sid, dst, q.sid, q.sid, q.sid, q.anchor,
                     q.sid, norm(q.value), q.sid, norm(q.value)])
    elif q.mode in ("process", "user", "network", "url"):
        keys = {"process": ("process",), "user": ("user", "session"),
                "network": ("network", "process"), "url": ("url",)}[q.mode]
        marks = ",".join("?" for _ in keys)
        sql += f""" AND e.eid IN (SELECT b.eid FROM tl_links a JOIN tl_links b
            ON b.sid=a.sid AND b.kind=a.kind AND b.value=a.value
            WHERE (a.eid=? OR (? AND a.eid IN (SELECT eid FROM tl_links WHERE sid=? AND kind='path' AND value=?)))
              AND a.sid=? AND a.kind IN ({marks}))"""
        args.extend([q.anchor, not q.anchor, q.sid, norm(q.value), q.sid, *keys])
        if q.mode == "network":
            sql += " AND EXISTS(SELECT 1 FROM tl_links l WHERE l.eid=e.eid AND l.kind='network')"
    elif q.mode == "search":
        sql += """ AND (instr(lower(e.label),?) OR e.fid IN
            (SELECT fid FROM tl_files WHERE sid=? AND instr(normalized,?)) OR e.eid IN
            (SELECT eid FROM tl_links WHERE sid=? AND instr(value,?)))"""
        term = q.value.casefold()
        args.extend([term, q.sid, term, q.sid, term])
    return sql, args


def page(db, q):
    where, args = criteria(q)
    order = "DESC" if q.reverse else "ASC"
    if q.cursor:
        where += " AND (e.ns,e.eid) " + ("<" if q.reverse else ">") + " (?,?)"
        args.extend(q.cursor)
    rows = db.execute(f"""SELECT e.*, f.inode, f.allocated, a.module, a.kind,
        coalesce(f.path,(SELECT value FROM tl_links WHERE eid=e.eid AND kind='display'),a.source_path) AS path
        FROM tl_events e LEFT JOIN tl_files f ON f.fid=e.fid LEFT JOIN artifacts a ON a.id=e.aid
        WHERE {where} ORDER BY e.ns {order},e.eid {order} LIMIT ?""", (*args, PAGE + 1)).fetchall()
    result = [dict(row) for row in rows[:PAGE]]
    if q.mode == "warnings":
        for row in result:
            if row["warning"] is None:
                row["warning"] = "EVTX · przerwa w numeracji lub cofnięcie czasu > 1 s"
    return result, len(rows) > PAGE


def histogram(db, q, buckets=32):
    where, args = criteria(q)
    lo, hi = db.execute(f"SELECT min(ns),max(ns) FROM tl_events e WHERE {where}", args).fetchone()
    if lo is None:
        return []
    width = (hi - lo) // buckets + 1
    counts = dict(db.execute(f"""SELECT cast((ns-?)/? AS INTEGER),count(*) FROM tl_events e
                                    WHERE {where} GROUP BY 1""", (lo, width, *args)))
    return [(lo+i*width, min(hi, lo+(i+1)*width-1), counts.get(i, 0)) for i in range((hi-lo)//width+1)]


def sources(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='tl_sources'").fetchone():
        return []
    return [dict(row) for row in db.execute("""SELECT s.*,r.status,r.started_ns,r.run_id
        FROM tl_sources s JOIN file_history_runs r ON r.run_id=(
        SELECT run_id FROM file_history_runs WHERE source_id=s.source ORDER BY started_ns DESC LIMIT 1)
        ORDER BY r.started_ns DESC""")]
