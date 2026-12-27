#!/bin/sh
# Compile and sign into a private, pre-created candidate, never the active VM.
set -eu
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] && [ "$(id -u)" != 0 ] || {
    echo 'Build requires an unprivileged user on Apple-silicon macOS.' >&2; exit 2
}
[ "$#" -eq 1 ] && [ -d "$1" ] && [ ! -L "$1" ] || {
    echo 'Use tools/vm/setup-macos.sh to build and activate the runtime.' >&2; exit 2
}
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
umask 077
candidate="$1/analizator-vm-runner"
/usr/bin/xcrun swiftc -target arm64-apple-macos13.0 -parse-as-library -O -framework Virtualization \
    "$here/Runner.swift" -o "$candidate"
/usr/bin/codesign --force --sign - --entitlements "$here/virtualization.entitlements" "$candidate"
/usr/bin/codesign --verify --strict "$candidate"
