#!/usr/bin/env bash
# Build and install a wheel in a fresh venv, then verify only the bundled public fixture.
# Usage: bash scripts/smoke_install.sh [python] [extras]  (defaults: python3.15, fs)
set -euo pipefail
unset PYTHONPATH PYTHONHOME  # verify the installed package, not the checkout
PY="${1:-python3.15}"
EXTRAS="${2:-fs}"
SRC="$(cd "$(dirname "$0")/.." && pwd -P)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/analizator-smoke.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

OS="$(uname -s)"
case "$OS" in
  Darwin) EXPECTED_SANDBOX=seatbelt ;;
  Linux) EXPECTED_SANDBOX=landlock+seccomp ;;
  *) printf 'Unsupported host for this smoke: %s\n' "$OS" >&2; exit 1 ;;
esac
uname -smr
"$PY" --version
uv build --quiet --out-dir "$WORK/dist" "$SRC"
set -- "$WORK"/dist/analizator-*.whl
[ "$#" -eq 1 ] && [ -f "$1" ] || { printf 'Expected one Analizator wheel\n' >&2; exit 1; }
WHEEL="$1"
uv venv --quiet --python "$PY" "$WORK/venv"
uv pip install --quiet --python "$WORK/venv/bin/python" "${WHEEL}[${EXTRAS}]"
BIN="$WORK/venv/bin/analizator"
VPY="$WORK/venv/bin/python"

cd "$WORK"
"$BIN" --version
"$VPY" -I - "$SRC/tests/data/ext2.qcow2.gz" <<'PY'
import gzip, hashlib, sys
from pathlib import Path
src = Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(src).hexdigest() == "62567726a0cbbec135132cc75853461e7236c5cf53ea4901be58c2b7c592bc6f"
media = gzip.decompress(src)
assert len(media) < 8 * 1024 * 1024
Path("image.qcow2").write_bytes(media)
Path("image.sha256").write_text(hashlib.sha256(media).hexdigest(), encoding="ascii")
PY

"$BIN" ls image.qcow2 --json > ls.jsonl
"$BIN" scan image.qcow2 --case case.noindex --json --fail-on-partial > scan.json
"$BIN" export image.qcow2 --case case.noindex --path /passwords.txt --max-size 1048576 --max-total 1048576 --json > export.json
"$BIN" report --case case.noindex --out case.noindex/report.json
"$BIN" audit-verify case.noindex/audit.jsonl --json > audit.json
"$VPY" -I - "$EXPECTED_SANDBOX" <<'PY'
import hashlib, json, stat, sys
from pathlib import Path

def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

listed = [json.loads(line) for line in Path("ls.jsonl").read_text().splitlines()]
assert any(r["path"] == "/passwords.txt" and r["size"] == 116 and r["allocated"] for r in listed)
scan = read("scan.json")
assert scan["fs_type"] == "ext2" and scan["status"] == "complete" and scan["errors"] == 0, scan
export = read("export.json")
assert export["errors"] == 0
record, = export["files"]
assert record["path"] == "/passwords.txt" and record["size"] == 116 and record["error"] is None, record
path = Path("case.noindex") / export["out"] / record["file"]
expected = "02a2a6af2f1ecf4720d7d49d640f0d0a269a7ec733e41973bdd34f09dad0e252"
assert digest(path) == record["sha256"] == expected
assert stat.S_IMODE(path.stat().st_mode) == 0o400
manifest = Path("case.noindex") / export["out"] / "manifest.json"
report = read("case.noindex/report.json")
assert report["schema"] == "analizator.case-report" and report["audit_integrity"]["status"] == "ok"
audit = [json.loads(line)["event"] for line in Path("case.noindex/audit.jsonl").read_text().splitlines()]
assert read("audit.json")["ok"]
starts = {e["action"]: e["details"] for e in audit if e["action"] in ("scan_start", "export_start")}
assert starts.keys() == {"scan_start", "export_start"} and starts["scan_start"]["parser_process"] == "worker"
assert all(d["sandbox"] == sys.argv[1] for d in starts.values()), starts
assert any(e["action"] == "export_done" and e["sha256"] == digest(manifest) for e in audit)
assert digest("image.qcow2") == Path("image.sha256").read_text()
print(f"Verified worker ({sys.argv[1]}), local export, audit, report and unchanged fixture.")
PY
echo "smoke install OK: $(basename "$WHEEL")"
