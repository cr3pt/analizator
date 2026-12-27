#!/bin/sh
# Trusted build context only: committed source, lockfile, vm build recipes.
# Docker is used just to build the appliance; samples never go to Docker.
set -eu
umask 077
die() { echo "$*" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] && [ "$(id -u)" != 0 ] ||
    die 'VM setup requires an unprivileged user on Apple-silicon macOS.'
[ "$#" -eq 0 ] || die 'Usage: tools/vm/setup-macos.sh'
for tool in git docker uv; do
    command -v "$tool" >/dev/null 2>&1 || die "Missing prerequisite: $tool"
done
/usr/bin/xcrun --find swiftc >/dev/null 2>&1 ||
    die 'Install the Apple Command Line Tools first: xcode-select --install'
# Avoid sending our source or receiving a runtime from a remote Docker context.
[ -z "${DOCKER_HOST-}" ] && [ -z "${BUILDX_BUILDER-}" ] ||
    die 'VM setup requires the selected local Docker engine, without external overrides.'
context=$(docker context show)
endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}' "$context")
case "$endpoint" in
    "unix://$HOME/.docker/run/docker.sock"|"unix://$HOME/.colima/default/docker.sock"|unix:///var/run/docker.sock) ;;
    *) die 'Select a local Docker Desktop or default Colima context first.' ;;
esac
docker --context "$context" info --format '{{.OSType}}' | grep -qx linux ||
    die 'Start the local Linux Docker engine first.'
docker buildx version >/dev/null 2>&1 || die 'Install Docker Buildx first.'
driver=$(docker --context "$context" buildx inspect "$context" | awk '$1 == "Driver:" { print $2; exit }')
[ "$driver" = docker ] || die 'Select the local docker builder (docker driver, not a remote BuildKit).'

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
commit=$(git -C "$repo" rev-parse HEAD)
base="$HOME/Library/Application Support/analizator/vm-runtime"
mkdir -p "$base"
[ ! -L "$base" ] && [ -O "$base" ] || die 'Expected a private runtime directory owned by this user.'
chmod 0700 "$base"
free_kib=$(df -Pk "$base" | awk 'NR == 2 { print $4 }')
[ "${free_kib:-0}" -ge 12582912 ] || die 'VM setup needs at least 12 GiB free for the build.'
work=$(mktemp -d "$base/.build.XXXXXX")
candidate=''
active=0
cleanup() {
    rm -rf "$work"
    if [ "$active" = 0 ] && [ -n "$candidate" ]; then rm -rf "$candidate"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
mkdir "$work/context"
# Only explicitly named files from HEAD. No .git, untracked data, local credentials or evidence.
git -C "$repo" archive "$commit" uv.lock src/analizator tools/vm >"$work/context.tar"
tar -xf "$work/context.tar" -C "$work/context"
generation="vm-$(/usr/bin/openssl rand -hex 12)"
printf '%s\n' 'Building the offline Linux ARM64 appliance (this may take a few minutes)...'
# The local engine is explicit. No network entitlement, extra host mounts or privileged build.
docker --context "$context" buildx build --builder "$context" --platform linux/arm64 --target appliance \
    --build-arg "SOURCE_COMMIT=$commit" --build-arg "BUILD_NONCE=$generation" \
    --output "type=local,dest=$work/artifacts" \
    --file "$work/context/tools/vm/guest.Dockerfile" "$work/context"
candidate="$base/$generation"
[ ! -e "$candidate" ] && [ ! -L "$candidate" ] || die 'VM generation already exists.'
# Move within the same private directory. No previous generation is deleted.
mv "$work/artifacts" "$candidate"
chmod 0700 "$candidate"
PYTHONPATH="$work/context/src" uv run --no-project --python 3.15.3 python \
    "$work/context/tools/vm/verify-guest.py" verify "$candidate" "$commit"
chmod 0400 "$candidate"/vmlinuz "$candidate"/initrd.img "$candidate"/root.raw \
    "$candidate"/SHA256SUMS "$candidate"/source-commit "$candidate"/debian-packages "$candidate"/python-packages
"$work/context/tools/vm/build-macos.sh" "$candidate"
chmod 0500 "$candidate/analizator-vm-runner"
# Native smoke test starts a clean VM and requires all three real engines.
PYTHONPATH="$work/context/src" uv run --no-project --python 3.15.3 python \
    "$work/context/tools/vm/verify-guest.py" smoke "$candidate" "$commit"
printf '%s\n' "$generation" >"$work/current"
# Do not remove a generation after committing its pointer, even on an interrupt.
active=1
uv run --no-project --python 3.15.3 python -I -c     'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$work/current" "$base/current"
printf '%s\n' "VM ready: $generation"
