#!/bin/sh
# FILE: scripts/chrome_storage_fixture/build.sh
# Rebuilds tests/data/leveldb/chrome_storage.tar.gz (T-054): real Chromium (Playwright) writes Local Storage,
# Session Storage and IndexedDB for http://localhost:8765 from index.html. Needs node + playwright + python3.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../../tests/data/leveldb/chrome_storage.tar.gz}
work=$(mktemp -d)
(cd "$here" && exec python3 -m http.server 8765 --bind 127.0.0.1) >/dev/null 2>&1 &
srv=$!
trap 'kill $srv; rm -rf "$work"' EXIT
sleep 1
NODE_PATH=$(npm root -g) node "$here/gen.js" "$work/profile"
NODE_PATH=$(npm root -g) node "$here/gen.js" "$work/profile"
cd "$work/profile/Default"
tar --sort=name --owner=0 --group=0 --mtime=@1767323045 -czf "$out" --exclude=LOCK \
  "Local Storage" "Session Storage" "IndexedDB/http_localhost_8765.indexeddb.leveldb"
