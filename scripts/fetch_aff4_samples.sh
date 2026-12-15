#!/bin/sh
# FILE: scripts/fetch_aff4_samples.sh
# AFF4 Standard v1.0 reference images (Evimetry) for tests/test_aff4.py (T-067), kept OUT of the
# repository: github.com/aff4/ReferenceImages, AFF4Std (linear, all hashes, striped pair).
# Usage: scripts/fetch_aff4_samples.sh DIR && ANALIZATOR_AFF4_IMAGES=DIR pytest tests/test_aff4.py
set -eu
dir=${1:?usage: $0 DIR}
mkdir -p "$dir"
base=https://raw.githubusercontent.com/aff4/ReferenceImages/master/AFF4Std
for f in Base-Linear.aff4 Base-Linear-AllHashes.aff4 Base-Allocated.aff4 Base-Linear-ReadError.aff4 \
         Striped/Base-Linear_1.aff4 Striped/Base-Linear_2.aff4; do
  curl -fsSL -o "$dir/$(basename "$f")" "$base/$f"
done
ls -l "$dir"
