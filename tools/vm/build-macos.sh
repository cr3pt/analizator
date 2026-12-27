#!/bin/sh
# Install only the trusted local helper; guest images are provisioned separately.
set -eu
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] && [ "$(id -u)" != 0 ] || {
    echo 'Build requires an unprivileged user on Apple-silicon macOS.' >&2
    exit 2
}
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root="$HOME/Library/Application Support/analizator/vm-runtime"
umask 077
mkdir -p "$root"
[ ! -L "$root" ] || exit 2
tmp=$(mktemp -d "$root/.build.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
/usr/bin/xcrun swiftc -target arm64-apple-macos13.0 -parse-as-library -O -framework Virtualization "$here/Runner.swift" -o "$tmp/helper"
/usr/bin/codesign --force --sign - --entitlements "$here/virtualization.entitlements" "$tmp/helper"
/usr/bin/codesign --verify --strict "$tmp/helper"
mv -f "$tmp/helper" "$root/analizator-vm-runner"
printf '%s\n' "Helper installed at $root; also provision vmlinuz, initrd.img and root.raw."
