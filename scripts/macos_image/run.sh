#!/usr/bin/env bash
# FILE: scripts/macos_image/run.sh
# One command (macOS/Linux, needs Docker): build the SYNTHETIC macOS test image in a container, then load
# the E01 into analizator (new case + scan of partition 2) and open it in the GUI.
#   scripts/macos_image/run.sh [--out DIR] [--no-scan] [--no-gui] [-- build.py options]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
OUT="$REPO/out/macos_image-$(date +%Y%m%d-%H%M%S)"
SCAN=1 GUI=1 NAME=macos_synthetic
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --no-scan) SCAN=0 GUI=0; shift ;;
    --no-gui) GUI=0; shift ;;
    --) shift; break ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
for arg in "$@"; do [ "$arg" != "--name" ] || { echo "--name is not supported here" >&2; exit 2; }; done

command -v docker >/dev/null || { echo "Docker not found (Docker Desktop, OrbStack or colima)" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker daemon is not running: start Docker Desktop / OrbStack / colima" >&2; exit 1; }

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
echo "== 1/3 builder image (first run: a few minutes)"
docker build --platform linux/amd64 -t analizator-macos-image "$HERE"
echo "== 2/3 synthetic image -> $OUT"
docker run --rm --platform linux/amd64 -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" -v "$OUT:/out" \
  analizator-macos-image "$@"
E01="$OUT/$NAME.E01"
[ "$SCAN" = 1 ] || { echo "Done: $E01"; exit 0; }

if command -v analizator >/dev/null; then AN=(analizator)
elif command -v uv >/dev/null; then AN=(uv run --project "$REPO" --python 3.15 --extra all analizator)
else echo "analizator not found (run ./install.sh); image is in $OUT" >&2; exit 1; fi
CASE="$OUT/sprawa"
echo "== 3/3 analizator: scan of partition 2 -> case $CASE"
"${AN[@]}" scan --case "$CASE" --partition 2 "$E01"
echo "Image: $E01"
echo "Case:  $CASE"
[ "$GUI" = 1 ] && exec "${AN[@]}" gui --case "$CASE" "$E01"
