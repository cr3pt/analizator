#!/bin/busybox sh
# FILE: scripts/macos_image/guest_init.sh
# /init of the throwaway build VM: mount /dev/vda read-write (FSTYPE/MOPTS from /fs.env),
# run /actions.sh, unmount, power off. The VM has no network and sees only its two disks.
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
. /fs.env
for m in /lib/mod/*.ko; do insmod "$m" || echo "GUEST-FAIL insmod $m"; done
mkdir -p /mnt
if mount -t "$FSTYPE" -o "$MOPTS" /dev/vda /mnt; then
    if sh -e /actions.sh; then echo "GUEST-OK actions"; else echo "GUEST-FAIL actions"; fi
    sync
    if umount /mnt; then echo "GUEST-OK umount"; else echo "GUEST-FAIL umount"; fi
else
    echo "GUEST-FAIL mount"
fi
sync
poweroff -f
