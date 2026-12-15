#!/usr/bin/env bash
# FILE: scripts/appimage/smoke.sh
# T-021d acceptance: the AppImage runs `scan` on a small ext4 in the sandboxed worker, outside any source tree.
# Usage: scripts/appimage/smoke.sh path/to/analizator.AppImage   (needs mke2fs; FUSE or APPIMAGE_EXTRACT_AND_RUN=1)
set -euo pipefail
APP="$(readlink -f "$1")"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/analizator-appimage-smoke.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"
mkdir -p tree/etc tree/Users/a
printf 'root:x:0:0::/root:/bin/sh\n' > tree/etc/passwd
printf '%%PDF-1.7\n%%\n' > tree/Users/a/photo.jpg  # extension/signature mismatch
mke2fs -q -t ext4 -F -d tree img.ext4 8M
"$APP" --version
"$APP" scan img.ext4 --case case.noindex --json > scan.json
grep -q '"fs_type": "ext4"' scan.json && grep -q '"signatures": 1' scan.json && grep -q '"errors": 0' scan.json
grep -q '"sandbox": "landlock+seccomp"' case.noindex/audit.jsonl
echo "AppImage smoke OK"
