#!/bin/sh
# FILE: scripts/macos_image/docker_entry.sh
# Container entry point: build the image into /out (a host bind mount), then hand the files to HOST_UID.
set -e
K=$(cat /opt/kver)
python3 /src/build.py /out --kernel "/boot/vmlinuz-$K" --apfs-module /opt/apfs.ko "$@"
if [ -n "$HOST_UID" ]; then chown -R "$HOST_UID:${HOST_GID:-$HOST_UID}" /out; fi
