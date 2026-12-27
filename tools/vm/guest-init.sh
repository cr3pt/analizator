#!/bin/sh
# PID 1 in the offline guest only. A trusted root image starts one non-root job.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
mountpoint -q /proc || mount -n -t proc -o nosuid,nodev,noexec proc /proc
mountpoint -q /sys || mount -n -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
mountpoint -q /dev || mount -n -t devtmpfs -o nosuid devtmpfs /dev
# Refuse to start if the root volume is not mounted read-only.
findmnt -rn -o OPTIONS / | grep -Eq '(^|,)ro(,|$)'
mkdir -p /dev/shm
mount -n -t tmpfs -o mode=1777,nosuid,nodev,noexec,size=2G tmpfs /dev/shm
mount -n -t tmpfs -o mode=1777,nosuid,nodev,noexec,size=512M tmpfs /tmp
mount -n -t tmpfs -o mode=0755,nosuid,nodev,noexec,size=64M tmpfs /run
i=0
while [ ! -c /dev/hvc0 ] && [ "$i" -lt 50 ]; do
    sleep 0.1
    i=$((i + 1))
done
[ -c /dev/hvc0 ]
chown 17203:17203 /dev/hvc0
chmod 0600 /dev/hvc0
ANALIZATOR_LIBCLAMAV=$(cat /opt/analizator-vm-rules/libclamav-path)
export ANALIZATOR_LIBCLAMAV
export HOME=/var/lib/analizator-vm ANALIZATOR_VM_PACKAGED=1
cd /
# The broker opens only the private Virtio port. Its parser children use pipes.
setpriv --reuid=17203 --regid=17203 --clear-groups --no-new-privs \
    /usr/local/bin/python3 -I -m analizator.vm.guest /dev/hvc0 </dev/null >/dev/null 2>&1 || true
# A normal analysis reply is drained by the host, which then discards the VM.
exec sleep 300
