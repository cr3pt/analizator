"""Exact result identity for repeated disk scans of the same evidence scope."""
import hashlib
import json
import sqlite3

# Only coordinator metadata is removed. Offsets, event IDs, detector evidence and other
# discriminators in data remain part of the identity, even when path and time coincide.
_COORDINATOR = ("scan_source", "scan_origin")


def finding_key(module: str, kind: str, path: str, stamp: int | None, data: dict,
                attack: list | tuple) -> bytes | None:
    if not path or path == "/":
        return None
    if module == "detect.signature":
        if kind not in {"disguised_executable_name", "shortcut_named_like_folder", "extension_mismatch"}:
            return None
    elif (module, kind) == ("detect.yara", "yara_match"):
        if not (isinstance(data.get("rule"), str) and data["rule"]
                and isinstance(data.get("namespace"), str)):
            return None
    elif (module, kind) == ("detect.clamav", "clamav_match"):
        if not isinstance(data.get("signature"), str) or not data["signature"]:
            return None
    elif (module, kind) == ("windows.minidump", "minidump"):
        # A minidump parser emits one record for an allocated file in the scope.
        pass
    elif module == "scan.integrity" and kind in ("file_digest_integrity", "file_digest_unreadable"):
        if type(data.get("source_inode")) is not int or data.get("reason") not in ("missing", "invalid", "read"):
            return None
    elif (module, kind) == ("windows.evtx", "evtx_event"):
        if (type(data.get("record_offset")) is not int or data["record_offset"] < 0
                or type(data.get("source_inode")) is not int):
            return None
    else:
        # Without a known stable location/identity, two equal rows can be separate evidence.
        return None
    omitted = _COORDINATOR
    if module == "windows.evtx":
        omitted += ("sysmon",)  # Derived display fields are not a second Windows event.
        if data.get("discovery") in ("deep_signature", "standard_header"):
            # The same immutable record may be discovered by a different pass.
            omitted += ("discovery",)
    payload = (module, kind, path, stamp, {k: v for k, v in data.items() if k not in omitted}, attack)
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).digest()


def prepare(db: sqlite3.Connection, scope: str) -> None:
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS scan_finding_scopes (scope TEXT PRIMARY KEY) WITHOUT ROWID")
        db.execute("CREATE TABLE IF NOT EXISTS scan_finding_keys (scope TEXT NOT NULL, key BLOB NOT NULL, "
                   "PRIMARY KEY(scope,key)) WITHOUT ROWID")
        db.execute("CREATE TRIGGER IF NOT EXISTS invalidate_scan_findings_after_delete "
                   "AFTER DELETE ON artifacts BEGIN DELETE FROM scan_finding_scopes; END")
        # A previous release may already have published attributed findings for this source.
        # Do not change their IDs, deduplicate history, or guess provenance for older rows.
        versioned = f"v3:{scope}"
        if not db.execute("INSERT OR IGNORE INTO scan_finding_scopes VALUES (?)", (versioned,)).rowcount:
            return
        db.execute("DELETE FROM scan_finding_scopes WHERE scope IN (?,?)", (scope, f"v2:{scope}"))
        db.execute("DELETE FROM scan_finding_keys WHERE scope=?", (scope,))

        def existing():
            for module, kind, path, stamp, data, attack in db.execute(
                "SELECT module,kind,source_path,timestamp_ns,data,attack FROM artifacts "
                "WHERE module IN ('detect.signature','detect.yara','detect.clamav','windows.evtx','windows.minidump',"
                "'scan.integrity') "
                "AND CASE WHEN json_valid(data) THEN json_extract(data, '$.scan_source') END = ?", (scope,)
            ):
                try:
                    key = finding_key(module, kind, path, stamp, json.loads(data), json.loads(attack))
                    if key is not None:
                        yield scope, key
                except (ValueError, RecursionError):
                    continue

        db.executemany("INSERT OR IGNORE INTO scan_finding_keys VALUES (?,?)", existing())
