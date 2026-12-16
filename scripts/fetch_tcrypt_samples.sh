#!/bin/sh
# FILE: scripts/fetch_tcrypt_samples.sh
# Real VeraCrypt/TrueCrypt volumes for tests/test_luks_veracrypt.py (T-071), kept OUT of the
# repository: cryptsetup's tests/tcrypt-images.tar.xz (GPL-2.0+ project; passwords in its
# tests/tcrypt-compat-test, FAT serial DEAD-BABE, hidden volumes CAFE-BABE).
# Usage: scripts/fetch_tcrypt_samples.sh DIR && ANALIZATOR_TCRYPT_IMAGES=DIR pytest tests/test_luks_veracrypt.py
set -eu
dir=${1:?usage: $0 DIR}
mkdir -p "$dir"
curl -fsSL -o "$dir/tcrypt-images.tar.xz" https://gitlab.com/cryptsetup/cryptsetup/-/raw/main/tests/tcrypt-images.tar.xz
tar -xJf "$dir/tcrypt-images.tar.xz" -C "$dir"
ls "$dir/tcrypt-images/vc_1-sha512-xts-aes"
