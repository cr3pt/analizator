#!/bin/sh
set -eu
[ "$(id -u)" != 0 ] || { echo 'Run VM setup as an ordinary user.' >&2; exit 1; }
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec uv run --no-project --python 3.15.3 python -I "$here/setup-native.py" "$@"
