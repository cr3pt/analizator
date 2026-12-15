#!/bin/sh
# FILE: scripts/fetch_bitlocker_samples.sh
# Real BitLocker volumes for tests/test_bitlocker.py (T-058), kept OUT of the repository:
#  - cryptsetup's tests/bitlk-images.tar.xz (GPL-2.0+ project; 21 volumes made on Windows 10/11 and
#    Windows 7 To Go, keys in images.conf, two .BEK startup keys)
#  - dfvfs test_data/bdetogo.raw (Apache-2.0; Windows 7 To Go, password bde-TEST)
# Usage: scripts/fetch_bitlocker_samples.sh DIR && ANALIZATOR_BITLK_IMAGES=DIR pytest tests/test_bitlocker.py
set -eu
dir=${1:?usage: $0 DIR}
mkdir -p "$dir"
curl -fsSL -o "$dir/bitlk-images.tar.xz" https://gitlab.com/cryptsetup/cryptsetup/-/raw/main/tests/bitlk-images.tar.xz
tar -xJf "$dir/bitlk-images.tar.xz" -C "$dir"
curl -fsSL -o "$dir/bdetogo.raw" https://raw.githubusercontent.com/log2timeline/dfvfs/main/test_data/bdetogo.raw
ls "$dir/bitlk-images/images.conf" "$dir/bdetogo.raw"
