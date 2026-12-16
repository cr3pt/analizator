"""Export complete records from one dump, independently of GUI filters."""
import hashlib
import json
from pathlib import Path
from typing import Any

MODULES = ("memory", "memory.yara", "memory.correlate", "volatility")


def export_findings(case: Any, dump: str, out: str) -> int:
    marks = ",".join("?" for _ in MODULES)
    rows = case.db._db.execute("SELECT * FROM artifacts WHERE source_path=? "
                               f"AND module IN ({marks}) ORDER BY id", (dump, *MODULES))
    sha = next((e["sha256"] for e in reversed(case.db.list_evidence()) if e["path"] == dump), None)
    count = 0
    digest = hashlib.sha256()
    with open(out, "xb") as stream:
        def write(text: str) -> None:
            data = text.encode("utf-8")
            stream.write(data)
            digest.update(data)

        try:
            write('{"dump":' + json.dumps(dump) + ',"sha256":' + json.dumps(sha) + ',"artifacts":[\n')
            for row in rows:
                item = {**dict(row), "data": json.loads(row["data"]), "attack": json.loads(row["attack"])}
                write((",\n" if count else "") + json.dumps(item, ensure_ascii=False))
                count += 1
            if not count:
                raise ValueError("No memory artifacts for this dump")
            write('\n],"count":' + str(count) + "}\n")
            stream.flush()
        except BaseException:
            stream.close()
            Path(out).unlink(missing_ok=True)
            raise
    case.audit.append(case.examiner, "memory_export", dump, sha256=digest.hexdigest(),
                      details={"path": str(Path(out).absolute()), "count": count})
    return count


def export_match(case: Any, ident: int, dump: str, out: str) -> None:
    """Only literal/regex matches have an exact contiguous range. Verify the source before publishing."""
    row = case.db.artifact(ident)
    if not row or (row["module"], row["kind"], row["source_path"]) != ("memory", "memory_hit", dump):
        raise ValueError("Select an exact memory search hit")
    offset, size = row["data"].get("file_offset"), row["data"].get("length")
    if type(offset) is not int or type(size) is not int or offset < 0 or size <= 0:
        raise ValueError("Invalid memory range")
    hashes = {e["sha256"] for e in case.db.list_evidence() if e["path"] == dump and e["sha256"]}
    if len(hashes) != 1 or not Path(dump).is_file() or offset + size > Path(dump).stat().st_size:
        raise ValueError("Missing or ambiguous source or invalid range")
    source_hash, match_hash = hashlib.sha256(), hashlib.sha256()
    pos = 0
    with open(dump, "rb") as src, open(out, "xb") as dst:
        try:
            while chunk := src.read(1 << 20):
                source_hash.update(chunk)
                lo, hi = max(0, offset - pos), min(len(chunk), offset + size - pos)
                if lo < hi:
                    dst.write(chunk[lo:hi])
                    match_hash.update(chunk[lo:hi])
                pos += len(chunk)
            if source_hash.hexdigest() not in hashes or dst.tell() != size:
                raise ValueError("Dump SHA-256 or size mismatch")
            dst.flush()
        except BaseException:
            dst.close()
            Path(out).unlink(missing_ok=True)
            raise
    case.audit.append(case.examiner, "memory_match_export", str(ident), sha256=match_hash.hexdigest(),
                      details={"path": str(Path(out).absolute()), "offset": offset, "length": size})
