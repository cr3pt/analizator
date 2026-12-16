#!/bin/sh
# FILE: scripts/fetch_vss_samples.sh
# Real NTFS volume with two Volume Shadow Copies for tests/test_vss.py (T-066), kept OUT of the
# repository: dfvfs test_data/vss.raw (Apache-2.0, 79 MiB). Expected copies: sha256 in the test,
# taken from libvshadow's vshadowmount.
# Usage: scripts/fetch_vss_samples.sh DIR && ANALIZATOR_VSS_IMAGES=DIR pytest tests/test_vss.py
set -eu
dir=${1:?usage: $0 DIR}
mkdir -p "$dir"
curl -fsSL -o "$dir/vss.raw" https://raw.githubusercontent.com/log2timeline/dfvfs/main/test_data/vss.raw
ls -l "$dir/vss.raw"
