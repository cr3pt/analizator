#!/bin/sh
# Compatibility entry point for the original macOS VM setup.
set -eu
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] && [ "$(id -u)" != 0 ] || {
    echo 'VM setup requires an unprivileged user on Apple-silicon macOS.' >&2; exit 1
}
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$here/setup-native.sh" "$@"
