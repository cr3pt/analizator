# Official Python 3.15.3 slim-trixie, immutable linux/arm64 manifest.
ARG BASE_IMAGE=docker.io/library/python:3.15.3-slim-trixie@sha256:51cb33aca369fafe021071cb6e9d6f0ca0c5d3aa2eb26bf67cf5a21e6a6d535b
FROM ${BASE_IMAGE} AS guest
ARG GUEST_ARCH=arm64
ARG DEBIAN_FRONTEND=noninteractive
RUN test "$(dpkg --print-architecture)" = "$GUEST_ARCH" \
    && printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d \
    && chmod 0755 /usr/sbin/policy-rc.d \
    && apt-get update \
    && apt-get install -y --no-install-recommends "linux-image-$GUEST_ARCH" initramfs-tools busybox kmod e2fsprogs \
       util-linux libarchive13t64 clamav clamav-freshclam ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
# Force the necessary paravirtual storage and console drivers into the initramfs when modular.
RUN set -eu; version=$(ls /lib/modules); test "$(printf '%s\n' "$version" | wc -l)" -eq 1; \
    for mod in virtio_mmio virtio_pci virtio_blk virtio_console ext4; do \
        if modinfo -k "$version" "$mod" >/dev/null 2>&1; then echo "$mod" >>/etc/initramfs-tools/modules; fi; \
    done; \
    update-initramfs -u -k "$version"; \
    test -s "/boot/initrd.img-$version"; test -s "/boot/vmlinuz-$version"
COPY uv.lock /build/uv.lock
COPY src/analizator /opt/analizator-src/analizator
COPY tools/vm/locked-guest-deps.py tools/vm/prepare-kernel.py tools/vm/guest-init.sh /build/
RUN python3 /build/locked-guest-deps.py /build/uv.lock "$GUEST_ARCH" >/build/requirements.txt \
    && python3 -m pip --isolated --disable-pip-version-check install --index-url https://pypi.org/simple \
        --no-cache-dir --no-deps --only-binary=:all: \
        --require-hashes -r /build/requirements.txt \
    && site=$(python3 -c 'import sysconfig; print(sysconfig.get_path("purelib"))') \
    && printf '/opt/analizator-src\n' >"$site/analizator-vm.pth" \
    && groupadd -g 17203 analizator-vm \
    && useradd --no-log-init -u 17203 -g 17203 -d /var/lib/analizator-vm -m -s /usr/sbin/nologin analizator-vm \
    && install -m 0755 /build/guest-init.sh /usr/local/sbin/analizator-vm-init \
    && mkdir -p /opt/analizator-vm-rules \
    && ldconfig -p | awk '/libclamav\.so\.[0-9]/ {print $NF; exit}' >/opt/analizator-vm-rules/libclamav-path \
    && test -f "$(cat /opt/analizator-vm-rules/libclamav-path)"
RUN set -eu; curl -fL --retry 2 --max-time 120 \
      https://github.com/YARAHQ/yara-forge/releases/download/20261227/yara-forge-rules-core.zip -o /build/yara.zip \
    && echo '9c94e3ef2c8308a09574737f51d1a8bb372d52424cb8b9f34a97f57a02b6b72c  /build/yara.zip' | sha256sum -c - \
    && chmod 0755 /build || exit 1; \
    mkdir /build/yara; chown 17203:17203 /build/yara; \
    setpriv --reuid=17203 --regid=17203 --clear-groups --no-new-privs python3 -I -c \
      'from zipfile import ZipFile; from pathlib import Path; from analizator.plugins.standard.yara_scan import compile_rules; p=Path("/build/yara/core.yar"); z=ZipFile("/build/yara.zip"); i=z.getinfo("packages/core/yara-rules-core.yar"); assert i.file_size<10_000_000; p.write_bytes(z.read(i)); p.with_suffix(".yarac").write_bytes(compile_rules(str(p))[0])'; \
    install -m 0444 /build/yara/core.yarac /opt/analizator-vm-rules/core.yarac
ARG SOURCE_COMMIT
ARG BUILD_NONCE
RUN set -eu; test -n "$SOURCE_COMMIT"; test -n "$BUILD_NONCE"; freshclam --stdout; \
    for db in main daily bytecode; do \
        test -s "/var/lib/clamav/$db.cvd" || test -s "/var/lib/clamav/$db.cld"; \
    done; \
    printf '%s\n' "$SOURCE_COMMIT" >/opt/analizator-vm-rules/source-commit; \
    dpkg-query -W >/opt/analizator-vm-rules/debian-packages; \
    python3 -m pip freeze >/opt/analizator-vm-rules/python-packages
# mke2fs -d populates an image without loop devices, mounting or privileged Docker.
RUN set -eu; mkdir -p /out /rootfs; \
    version=$(ls /lib/modules); \
    python3 /build/prepare-kernel.py "/boot/vmlinuz-$version" /out/vmlinuz "$GUEST_ARCH"; cp "/boot/initrd.img-$version" /out/initrd.img; \
    tar -C / --one-file-system --exclude='./rootfs' --exclude='./out' --exclude='./build' \
        --exclude='./proc' --exclude='./sys' --exclude='./dev' --exclude='./run' --exclude='./tmp' \
        --exclude='./boot' --exclude='./etc/hostname' --exclude='./etc/hosts' --exclude='./etc/resolv.conf' \
        --exclude='./.dockerenv' --exclude='./var/log/*' -cf /build/fs.tar .; \
    tar -C /rootfs -xf /build/fs.tar; \
    mkdir -p /rootfs/proc /rootfs/sys /rootfs/dev /rootfs/run /rootfs/tmp /rootfs/boot; \
    chmod 1777 /rootfs/tmp; \
    size=$(du -sk /rootfs | cut -f1); truncate -s "$(( (size * 2 + 524288) * 1024 ))" /out/root.raw; \
    mke2fs -q -t ext4 -m 0 -F -d /rootfs /out/root.raw; \
    cp /opt/analizator-vm-rules/source-commit /out/source-commit; printf '%s\n' "$GUEST_ARCH" >/out/guest-arch; \
    cp /opt/analizator-vm-rules/*-packages /out/; \
    (cd /out && sha256sum vmlinuz initrd.img root.raw source-commit guest-arch debian-packages python-packages >SHA256SUMS)
FROM scratch AS appliance
COPY --from=guest /out/ /
