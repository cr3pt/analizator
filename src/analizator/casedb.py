"""Case database (SQLite): metadata, evidence, notes, tags, bookmarks, artifacts (SPEC 5)."""
import hashlib
import json
import sqlite3
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from analizator.private_output import private_file

if TYPE_CHECKING:
    from analizator.contracts.types import Artifact, ImageInfo
    from analizator.detect.external import ImportPlan, ParsedExport
    from analizator.hashing import Digests
    from analizator.isolated_ad1 import LogicalItem

MIGRATIONS = [
    """
    CREATE TABLE case_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE evidence (
        id INTEGER PRIMARY KEY, path TEXT NOT NULL, format TEXT NOT NULL,
        size INTEGER NOT NULL, md5 TEXT, sha1 TEXT, sha256 TEXT, added_ns INTEGER NOT NULL);
    CREATE TABLE notes (
        id INTEGER PRIMARY KEY, target_type TEXT NOT NULL, target TEXT NOT NULL,
        body TEXT NOT NULL, author TEXT NOT NULL, created_ns INTEGER NOT NULL);
    CREATE TABLE tags (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
    CREATE TABLE tag_links (
        tag_id INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
        target_type TEXT NOT NULL, target TEXT NOT NULL,
        PRIMARY KEY (tag_id, target_type, target));
    CREATE TABLE bookmarks (
        id INTEGER PRIMARY KEY, evidence_id INTEGER NOT NULL REFERENCES evidence(id),
        path TEXT NOT NULL, comment TEXT NOT NULL, created_ns INTEGER NOT NULL);
    CREATE TABLE artifacts (
        id INTEGER PRIMARY KEY, module TEXT NOT NULL, kind TEXT NOT NULL,
        source_path TEXT NOT NULL, timestamp_ns INTEGER, data TEXT NOT NULL, attack TEXT NOT NULL);
    CREATE INDEX idx_artifacts_kind ON artifacts(kind);
    CREATE INDEX idx_artifacts_ts ON artifacts(timestamp_ns);
    """,
    # v2 (T-045c): LLM assistant answers, kept whole (prompt and reply) for review (SPEC §7.7).
    """
    CREATE TABLE llm_answers (
        id INTEGER PRIMARY KEY, created_ns INTEGER NOT NULL, task TEXT NOT NULL,
        question TEXT, artifact_id INTEGER, provider TEXT NOT NULL, endpoint TEXT NOT NULL,
        model TEXT NOT NULL, prompt TEXT NOT NULL, prompt_sha256 TEXT NOT NULL,
        reply TEXT NOT NULL, reply_sha256 TEXT NOT NULL, answer_json TEXT NOT NULL,
        context_refs TEXT NOT NULL, selection TEXT NOT NULL, examiner TEXT NOT NULL);
    """,
    # v3: files whose hash a known-good list (NSRL) holds, per evidence scope (analizator.known).
    """
    CREATE TABLE known_files (
        image TEXT NOT NULL, partition INTEGER NOT NULL, volume INTEGER NOT NULL, snapshot TEXT NOT NULL,
        path TEXT NOT NULL, sha256 TEXT NOT NULL, lists TEXT NOT NULL,
        PRIMARY KEY (image, partition, volume, snapshot, path));
    """,
    # v4: explicit examiner conclusions. NULL is an ordinary note, including every legacy note.
    "ALTER TABLE notes ADD COLUMN limitations TEXT;",
    # v5: exact handoff from the live GUI preview to a committed artifact.
    """
    ALTER TABLE artifacts ADD COLUMN review_key TEXT;
    CREATE UNIQUE INDEX idx_artifacts_review ON artifacts(review_key) WHERE review_key IS NOT NULL;
    """,
]


class CaseDB:
    def __init__(self, path: str, *, readonly: bool = False) -> None:
        if readonly:
            self._open_readonly(Path(path))
            return
        if path and path != ":memory:":
            private_file(Path(path))
        # In legacy mode executescript commits any pending transaction before running.
        self._db = sqlite3.connect(path, autocommit=True)
        try:
            self._db.row_factory = sqlite3.Row
            self._db.execute("PRAGMA foreign_keys = ON")
            self._migrate()
            # Normal case writes rely on implicit transactions and connection contexts.
            self._db.autocommit = sqlite3.LEGACY_TRANSACTION_CONTROL
        except BaseException:
            self._db.close()  # SQLite rolls back any uncommitted schema changes.
            raise

    def _open_readonly(self, path: Path) -> None:
        # Even a read-only SQLite connection may create WAL sidecars. Cases use rollback journals.
        with path.open("rb") as file:
            header = file.read(20)
        if not header.startswith(b"SQLite format 3\0") or len(header) != 20:
            raise ValueError("not an existing SQLite case database")
        if header[18:20] != b"\x01\x01":
            raise ValueError("read-only case access requires a rollback-journal database (not WAL)")
        self._db = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, autocommit=True)
        try:
            self._db.row_factory = sqlite3.Row
            self._db.execute("PRAGMA trusted_schema = OFF")
            self._db.execute("PRAGMA query_only = ON")
            self._db.execute("BEGIN")
            self._migration_start()  # Check version without migrating; establishes the read snapshot.
        except BaseException:
            self._db.close()
            raise

    def _migration_start(self) -> int:
        version = self.schema_version()
        if version < 0:
            raise ValueError(f"invalid case db schema version {version}")
        if version > len(MIGRATIONS):
            raise ValueError(f"case db schema v{version} is newer than supported")
        return version

    def _migrate(self) -> None:
        if self._migration_start() == len(MIGRATIONS):
            return
        self._db.execute("BEGIN IMMEDIATE")
        # A concurrent opener may have upgraded the case while we waited.
        for script in MIGRATIONS[self._migration_start():]:
            self._db.executescript(script)
        self._db.execute(f"PRAGMA user_version = {len(MIGRATIONS)}")
        self._db.execute("COMMIT")

    def schema_version(self) -> int:
        return self._db.execute("PRAGMA user_version").fetchone()[0]

    def set_meta(self, key: str, value: str) -> None:
        with self._db:
            self._db.execute("INSERT OR REPLACE INTO case_meta VALUES (?, ?)", (key, value))

    def get_meta(self, key: str) -> str | None:
        row = self._db.execute("SELECT value FROM case_meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def add_evidence(self, info: ImageInfo, digests: Digests | None = None) -> int:
        d = digests
        with self._db:
            cur = self._db.execute(
                "INSERT INTO evidence (path, format, size, md5, sha1, sha256, added_ns)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (info.path, info.format, info.size, d and d.md5, d and d.sha1,
                 d and d.sha256, time.time_ns()),
            )
        return int(cur.lastrowid or 0)

    def store_ad1(self, path: str, container: Digests, items: Iterable[LogicalItem],
                  streams: dict[int, Digests]) -> tuple[int, bool]:
        """Commit the evidence and its entire logical tree together, once per path and SHA-256."""
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            existing = self._db.execute(
                "SELECT id FROM evidence WHERE format='ad1' AND path=? AND sha256=?",
                (path, container.sha256),
            ).fetchone()
            if existing:
                return int(existing[0]), False
            cur = self._db.execute(
                "INSERT INTO evidence (path, format, size, md5, sha1, sha256, added_ns)"
                " VALUES (?, 'ad1', ?, ?, ?, ?, ?)",
                (path, container.size, container.md5, container.sha1, container.sha256, time.time_ns()),
            )
            eid = int(cur.lastrowid or 0)
            remaining = set(streams)
            seen: set[int] = set()
            for item in items:
                if item.key in seen or (item.parent and item.parent not in seen):
                    raise ValueError("invalid AD1 tree")
                seen.add(item.key)
                data: dict[str, object] = {
                    "evidence_id": eid, "item_id": item.key, "parent_id": item.parent,
                    "name": item.name, "item_type": item.kind, "size": item.size,
                }
                kind = "ad1_folder"
                if item.kind != 5:
                    d = streams.get(item.key)
                    if d is None or d.size != item.size:
                        raise ValueError("incomplete AD1 stream hashes")
                    remaining.remove(item.key)
                    data.update(md5=d.md5, sha1=d.sha1, sha256=d.sha256)
                    kind = "ad1_stream"
                self._db.execute(
                    "INSERT INTO artifacts (module,kind,source_path,data,attack)"
                    " VALUES ('imageio.ad1',?,?,?,'[]')",
                    (kind, f"ad1://{eid}/{item.key}", json.dumps(data, sort_keys=True)),
                )
            if remaining or not seen:
                raise ValueError("inconsistent AD1 scan")
            return eid, True

    def ad1_streams(self, eid: int) -> Iterator[dict[str, Any]]:
        rows = self._db.execute(
            "SELECT data, source_path FROM artifacts WHERE module='imageio.ad1' AND kind='ad1_stream'"
            " AND source_path GLOB ? ORDER BY id", (f"ad1://{eid}/*",))
        for row in rows:
            data = json.loads(row[0])
            if not isinstance(data, dict) or row[1] != f"ad1://{eid}/{data.get('item_id')}":
                raise ValueError("inconsistent AD1 source")
            yield data

    def append_ad1_hits(self, eid: int, hits: Iterable[dict[str, Any]]) -> int:
        """Serialize concurrent comparisons and retain previously annotated findings."""
        added = 0
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            seen = {row[0] for row in self._db.execute(
                "SELECT data FROM artifacts WHERE module='detect.hashlist' AND kind='ad1_hash_match'"
                " AND source_path GLOB ?", (f"ad1://{eid}/*",))}
            for hit in hits:
                data = json.dumps(hit, sort_keys=True)
                if data in seen:
                    continue
                self._db.execute(
                    "INSERT INTO artifacts (module,kind,source_path,data,attack)"
                    " VALUES ('detect.hashlist','ad1_hash_match',?,?,'[]')",
                    (f"ad1://{eid}/{hit['item_id']}", data))
                seen.add(data)
                added += 1
        return added

    def list_evidence(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._db.execute("SELECT * FROM evidence ORDER BY id")]

    def add_note(self, target_type: str, target: str, body: str, author: str, *,
                 limitations: str | None = None) -> int:
        if limitations is not None and (target_type not in ("artifact", "evidence") or not limitations.strip()):
            raise ValueError("a conclusion needs an artifact or evidence source and non-empty limitations")
        with self._db:
            cur = self._db.execute(
                "INSERT INTO notes (target_type, target, body, author, created_ns, limitations)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (target_type, target, body, author, time.time_ns(), limitations),
            )
        return int(cur.lastrowid or 0)

    def notes_for(self, target_type: str, target: str) -> list[dict[str, Any]]:
        q = "SELECT * FROM notes WHERE target_type = ? AND target = ? ORDER BY id"
        return [dict(r) for r in self._db.execute(q, (target_type, target))]

    def report_preview(self) -> dict[str, Any]:
        """Counts and small display samples, excluding prompts, raw payloads and audit targets."""
        schema = self.schema_version()
        labels = ("evidence", "artifacts", "notes", "bookmarks", "tag_links")
        counts = {name: self._db.execute(f"SELECT count(*) FROM {name}").fetchone()[0] for name in labels}
        counts["llm"] = self._db.execute("SELECT count(*) FROM llm_answers").fetchone()[0] if schema >= 2 else 0
        counts["conclusions"] = (self._db.execute(
            "SELECT count(*) FROM notes WHERE limitations IS NOT NULL").fetchone()[0] if schema >= 4 else 0)
        statements = {
            "evidence": "SELECT id, substr(path,1,300) AS path FROM evidence ORDER BY id LIMIT 3",
            "artifacts": ("SELECT id, substr(source_path,1,300) AS path FROM artifacts "
                          "ORDER BY timestamp_ns NULLS LAST, id LIMIT 3"),
            "notes": ("SELECT id, substr(author,1,120) AS author, substr(body,1,300) AS body, "
                      + ("substr(limitations,1,300)" if schema >= 4 else "NULL") + " AS limitations "
                      "FROM notes ORDER BY created_ns, id LIMIT 3"),
        }
        return {"counts": counts, **{
            section: [dict(row) for row in self._db.execute(sql)] for section, sql in statements.items()
        }}

    def all_notes(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._db.execute("SELECT * FROM notes ORDER BY id")]

    def tag(self, target_type: str, target: str, name: str) -> None:
        with self._db:
            self._db.execute("INSERT OR IGNORE INTO tags (name) VALUES (?)", (name,))
            tag_id = self._db.execute("SELECT id FROM tags WHERE name = ?", (name,)).fetchone()[0]
            self._db.execute(
                "INSERT OR IGNORE INTO tag_links VALUES (?, ?, ?)", (tag_id, target_type, target)
            )

    def untag(self, target_type: str, target: str, name: str) -> None:
        with self._db:
            self._db.execute(
                "DELETE FROM tag_links WHERE target_type = ? AND target = ? AND tag_id ="
                " (SELECT id FROM tags WHERE name = ?)",
                (target_type, target, name),
            )

    def tags_for(self, target_type: str, target: str) -> list[str]:
        q = (
            "SELECT t.name FROM tags t JOIN tag_links l ON l.tag_id = t.id"
            " WHERE l.target_type = ? AND l.target = ? ORDER BY t.name"
        )
        return [r[0] for r in self._db.execute(q, (target_type, target))]

    def all_tags(self) -> list[dict[str, Any]]:
        q = ("SELECT t.name, l.target_type, l.target FROM tags t JOIN tag_links l ON l.tag_id = t.id"
             " ORDER BY t.name, l.target_type, l.target")
        return [dict(r) for r in self._db.execute(q)]

    def artifact(self, artifact_id: int) -> dict[str, Any] | None:
        r = self._db.execute("SELECT id,module,kind,source_path,timestamp_ns,data,attack FROM artifacts WHERE id = ?", (artifact_id,)).fetchone()
        return {**dict(r), "data": json.loads(r["data"]), "attack": json.loads(r["attack"])} if r else None

    def add_bookmark(self, evidence_id: int, path: str, comment: str = "") -> int:
        with self._db:
            cur = self._db.execute(
                "INSERT INTO bookmarks (evidence_id, path, comment, created_ns)"
                " VALUES (?, ?, ?, ?)",
                (evidence_id, path, comment, time.time_ns()),
            )
        return int(cur.lastrowid or 0)

    def list_bookmarks(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._db.execute("SELECT * FROM bookmarks ORDER BY id")]

    def _insert_artifact(self, a: Artifact) -> int:
        """Insert using the caller's transaction; do not commit here."""
        a = a.normalized_time()
        cur = self._db.execute(
            "INSERT INTO artifacts (module, kind, source_path, timestamp_ns, data, attack)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (a.module, a.kind, a.source_path, a.timestamp_ns,
             json.dumps(a.data, sort_keys=True), json.dumps(list(a.attack))),
        )
        return int(cur.lastrowid or 0)

    def add_artifact(self, a: Artifact) -> int:
        with self._db:
            return self._insert_artifact(a)

    def append_external_results(self, parsed: ParsedExport, *, actor: str, target: str) -> ImportPlan:
        """Commit findings and the pending audit record in the same writer transaction."""
        from analizator.detect import external

        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            plan = external.plan_import(parsed.provenance["engine"], parsed.artifacts, self.artifacts(external.KIND))
            for artifact in plan.new:
                self._insert_artifact(artifact)
            details = external.import_summary(parsed, plan, stored=len(plan.new), audit_ok=True)
            self._queue_detection_audit("import_detections", actor, target, parsed.provenance["sha256"], details)
        return plan

    def append_external_links(self, actor: str) -> dict[str, int]:
        from analizator.detect import external

        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            links, counts = external.rematch(
                self.artifacts(external.KIND), self.artifacts(external.LINK_KIND), self.iter_evtx(),
            )
            for link in links:
                self._insert_artifact(link)
            self._queue_detection_audit("rematch_detections", actor, "windows.evtx", None, counts)
        return counts

    def _queue_detection_audit(self, action: str, actor: str, target: str, sha256: str | None,
                               details: dict[str, Any]) -> None:
        receipt = {"action": action, "actor": actor, "target": target, "sha256": sha256, "details": details}
        self._db.execute("INSERT INTO case_meta VALUES (?, ?)",
                         (f"import-audit:{uuid4().hex}", json.dumps(receipt)))

    def pending_import_audit(self) -> list[tuple[str, dict[str, Any]]]:
        rows = self._db.execute("SELECT key,value FROM case_meta WHERE key GLOB 'import-audit:*' ORDER BY rowid")
        return [(row["key"].removeprefix("import-audit:"), json.loads(row["value"])) for row in rows]

    def acknowledge_import_audit(self, import_id: str) -> None:
        with self._db:
            self._db.execute("DELETE FROM case_meta WHERE key=?", (f"import-audit:{import_id}",))

    def append_logon_results(self, results: Iterable[Artifact]) -> tuple[int, int]:
        """Serialize concurrent runs, keeping existing findings and their annotations intact."""
        alerts = sessions = 0
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            keys = {json.loads(r[0]).get("key") for r in self._db.execute(
                "SELECT data FROM artifacts WHERE module='detect.logons' "
                "AND kind IN ('logon_alert', 'logon_session')"
            )}
            for a in results:
                key = a.data["key"]
                if key in keys:
                    continue
                if a.module != "detect.logons" or a.kind not in ("logon_alert", "logon_session"):
                    raise ValueError("unexpected logon result")
                keys.add(key)
                self._db.execute(
                    "INSERT INTO artifacts (module, kind, source_path, timestamp_ns, data, attack)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (a.module, a.kind, a.source_path, a.timestamp_ns,
                     json.dumps(a.data, sort_keys=True), json.dumps(list(a.attack))),
                )
                if a.kind == "logon_alert":
                    alerts += 1
                else:
                    sessions += 1
        return alerts, sessions

    def store_evtx_rules(self, matches: Iterable[Artifact], *,
                         on_hit: Callable[[Artifact], Artifact] | None = None) -> Counter[str]:
        counts: Counter[str] = Counter()
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            seen = {json.loads(r[0]).get("key") for r in self._db.execute(
                "SELECT data FROM artifacts WHERE kind='evtx_rule_match' AND module='detect.evtx_rules'"
            )}
            for a in matches:
                if a.data["key"] in seen:
                    continue
                seen.add(a.data["key"])
                if on_hit is not None:
                    a = on_hit(a)
                self._db.execute(
                    "INSERT INTO artifacts (module,kind,source_path,timestamp_ns,data,attack,review_key)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (a.module, a.kind, a.source_path, a.timestamp_ns,
                     json.dumps(a.data, sort_keys=True), json.dumps(list(a.attack)), getattr(a, "review_key", None)),
                )
                counts[str(a.data["severity"])] += 1
        return counts

    def iter_evtx(self) -> Iterator[dict[str, Any]]:
        """Keep the first artifact per identical, located event across repeated disk scans."""
        seen: set[bytes] = set()
        timestamp = None
        for r in self._db.execute(
            "SELECT id, source_path, timestamp_ns, data FROM artifacts "
            "WHERE module='windows.evtx' AND kind='evtx_event' ORDER BY timestamp_ns, id"
        ):
            # Equal times are contiguous. Never infer identity from EventRecordID alone.
            if timestamp != r["timestamp_ns"]:
                seen.clear()
                timestamp = r["timestamp_ns"]
            data = json.loads(r["data"])
            if (data.get("scan_source") and type(data.get("record_offset")) is int
                    and data["record_offset"] >= 0 and type(data.get("source_inode")) is int):
                # The stored canonical JSON includes source, inode, offset and recovery state.
                # Display-only annotations added after the original deduplication contract.
                metadata = ("timestamp_basis", "scan_origin")
                canonical = (json.dumps({k: v for k, v in data.items() if k not in metadata}, sort_keys=True)
                             if any(k in data for k in metadata) else r["data"])
                key = hashlib.sha256((r["source_path"] + "\0" + canonical).encode()).digest()
                if key in seen:
                    continue
                seen.add(key)
            yield {**dict(r), "data": data}

    def artifacts(self, kind: str | None = None) -> list[dict[str, Any]]:
        q, args = "SELECT id,module,kind,source_path,timestamp_ns,data,attack FROM artifacts", tuple[str, ...]()
        if kind is not None:
            q, args = q + " WHERE kind = ?", (kind,)
        rows = self._db.execute(q + " ORDER BY timestamp_ns, id", args)
        return [{**dict(r), "data": json.loads(r["data"]), "attack": json.loads(r["attack"])}
                for r in rows]

    def add_llm_answer(self, row: dict[str, Any]) -> int:
        cols = ("created_ns", "task", "question", "artifact_id", "provider", "endpoint", "model",
                "prompt", "prompt_sha256", "reply", "reply_sha256", "answer_json",
                "context_refs", "selection", "examiner")
        with self._db:
            cur = self._db.execute(
                f"INSERT INTO llm_answers ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                tuple(row[c] for c in cols),
            )
        return int(cur.lastrowid or 0)

    def llm_answers(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._db.execute("SELECT * FROM llm_answers ORDER BY id")]

    def clear_known(self, scope: tuple[str, int, int, str]) -> None:
        with self._db:
            self._db.execute("DELETE FROM known_files WHERE image = ? AND partition = ? AND volume = ?"
                             " AND snapshot = ?", scope)

    def add_known(self, scope: tuple[str, int, int, str], rows: list[tuple[str, str, list[str]]]) -> None:
        """rows: (path, sha256, list names); one transaction per batch."""
        with self._db:
            self._db.executemany("INSERT OR REPLACE INTO known_files VALUES (?, ?, ?, ?, ?, ?, ?)",
                                 [(*scope, p, h, json.dumps(sorted(lists))) for p, h, lists in rows])

    def close(self) -> None:
        self._db.close()
