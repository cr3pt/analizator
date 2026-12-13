# FILE: scripts/macos_image/Dockerfile
# Builder for the SYNTHETIC macOS test image (build.py) on any Docker host (macOS, Windows, Linux).
# Always linux/amd64: the throwaway VM boots an x86_64 Ubuntu kernel under qemu (TCG, no KVM needed).
# apfs.ko (linux-apfs-rw, pinned) is built here and loaded only inside that VM, never on the host.
FROM ubuntu:24.04
ARG APFS_RW_COMMIT=756ccb79a71c7de1dfbf9e074dda788c6a5ebe71
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 qemu-system-x86 busybox-static apfsprogs hfsprogs gdisk dosfstools ewf-tools zstd cpio \
        gcc make libc6-dev git ca-certificates \
    && K=$(apt-cache depends linux-image-generic | sed -n 's/.*Depends: linux-image-\(.*-generic\)$/\1/p' | head -1) \
    && apt-get install -y --no-install-recommends linux-image-$K linux-modules-$K linux-modules-extra-$K linux-headers-$K \
    && echo "$K" > /opt/kver \
    && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/linux-apfs/linux-apfs-rw.git /opt/linux-apfs-rw \
    && git -C /opt/linux-apfs-rw checkout -q "$APFS_RW_COMMIT" \
    && K=$(cat /opt/kver) \
    && make -C /opt/linux-apfs-rw KERNELRELEASE=$K KERNEL_DIR=/lib/modules/$K/build \
    && cp /opt/linux-apfs-rw/apfs.ko /opt/apfs.ko
COPY *.py *.sh *.c /src/
ENTRYPOINT ["/bin/sh", "/src/docker_entry.sh"]
