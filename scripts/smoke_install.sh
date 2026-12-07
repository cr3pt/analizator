#!/usr/bin/env bash
# FILE: scripts/smoke_install.sh
# T-021a: build sdist+wheel, install the wheel into a fresh venv (as pipx would) and run the CLI
# from outside the source tree: --version, ls and a scan in the sandboxed worker on a small ext4.
# Usage: scripts/smoke_install.sh [python] [extras]   (default: python3.15, "fs")
# Needs: uv, mke2fs (e2fsprogs). Leaves everything in a temp dir that is removed on exit.
set -euo pipefail
PY="${1:-python3.15}"
EXTRAS="${2:-fs}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/analizator-smoke.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

uv build --quiet --out-dir "$WORK/dist" "$SRC"
WHEEL="$(ls "$WORK"/dist/analizator-*.whl)"
uv venv --quiet --python "$PY" "$WORK/venv"
uv pip install --quiet --python "$WORK/venv/bin/python" "${WHEEL}[${EXTRAS}]"
BIN="$WORK/venv/bin/analizator"

cd "$WORK"  # never import from the source tree
"$BIN" --version
mkdir -p tree/etc tree/Users/a && printf 'root:x:0:0::/root:/bin/sh\n' > tree/etc/passwd
printf '%%PDF-1.7\n%%\n' > tree/Users/a/photo.jpg   # extension/signature mismatch
mke2fs -q -t ext4 -F -d tree img.ext4 8M
"$BIN" ls img.ext4 -r | grep -q '/etc/passwd'
"$BIN" scan img.ext4 --case case.noindex --json > scan.json
"$WORK/venv/bin/python" - "$WORK/scan.json" <<'PY'
import json, sys
out = json.load(open(sys.argv[1]))
assert out["fs_type"] == "ext4" and out["errors"] == 0 and out["artifacts"].get("signatures", 0) >= 1, out
print("scan ok:", out["artifacts"])
PY
echo "smoke install OK: $(basename "$WHEEL")"
