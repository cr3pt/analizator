#!/bin/sh
# FILE: scripts/make_apfs_fixture.sh
# macOS only: build a SYNTHETIC APFS test image (GPT + APFS container) as a raw .cdr file.
# Usage: sh scripts/make_apfs_fixture.sh /tmp/apfs-fixture   ->  /tmp/apfs-fixture/apfs.cdr
# Then: ANALIZATOR_TEST_APFS=/tmp/apfs-fixture/apfs.cdr pytest -m integration tests/test_apfs_real.py -v
set -eu
out="${1:?output directory}"
mkdir -p "$out/src/docs"
printf 'hello apfs\n' > "$out/src/hello.txt"
printf 'unicode name' > "$out/src/docs/zolw-żółw.txt"
xattr -w com.apple.quarantine '0081;6553f100;Safari;' "$out/src/hello.txt"
hdiutil create -quiet -srcfolder "$out/src" -fs APFS -volname ANALIZATOR -layout GPTSPUD \
  -format UDRW -ov "$out/apfs.dmg"
hdiutil convert -quiet "$out/apfs.dmg" -format UDTO -ov -o "$out/apfs"
echo "$out/apfs.cdr"
