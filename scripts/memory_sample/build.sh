#!/bin/sh
# FILE: scripts/memory_sample/build.sh
# Real Linux memory dump for T-059 tests: boots Ubuntu's generic kernel with a busybox initramfs in
# QEMU (TCG, no KVM needed), plants markers, and dumps guest RAM as an ELF core (dump-guest-memory).
# Also writes LiME and RAW copies made with readelf + dd logic (independent of analizator's parser).
# Needs (Ubuntu/Debian): apt-get install qemu-system-x86 busybox-static cpio binutils python3
# Usage: scripts/memory_sample/build.sh OUT_DIR   -> OUT_DIR/guest.{elf,lime,raw}
# KVER picks the kernel; KDEB=path/to/linux-image-KVER_*.deb uses a downloaded package (e.g. an older one from
# archive.ubuntu.com/ubuntu/pool/main/l/linux-signed/ that has a Volatility ISF: 6.8.0-149-generic, T-059e).
set -eu
OUT=${1:?usage: build.sh OUT_DIR}
KVER=${KVER:-6.8.0-155-generic}
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd); W=$(mktemp -d)
trap 'pkill -f "qemu-system-x86_64.*$W" 2>/dev/null || true; rm -rf "$W"' EXIT
cd "$W"
if [ -n "${KDEB:-}" ]; then cp "$KDEB" .; else apt-get download -q "linux-image-$KVER" >/dev/null; fi
dpkg-deb -x linux-image-"$KVER"_*.deb k
mkdir -p rd/bin rd/proc rd/sys rd/dev rd/tmp
cp "$(command -v busybox)" rd/bin/busybox
for c in sh sleep mount echo cat nc; do ln -s busybox "rd/bin/$c"; done
cat > rd/init <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
export SECRET_MARKER="ANALIZATOR_MEMORY_MARKER_7f3a"
echo "http://evil.example.com/payload.bin" > /tmp/url.txt
sleep 3600 &
nc -l -p 4444 &
echo "GUEST READY"
while true; do sleep 1; done
INIT
chmod +x rd/init
(cd rd && find . | cpio -o -H newc 2>/dev/null | gzip) > initrd.gz
qemu-system-x86_64 -m 96 -nographic -no-reboot -kernel "k/boot/vmlinuz-$KVER" -initrd initrd.gz \
  -append "console=ttyS0 quiet panic=-1" -monitor "unix:$W/mon.sock,server,nowait" -serial "file:$W/con.log" \
  >/dev/null 2>&1 &
i=0; until grep -q "GUEST READY" con.log 2>/dev/null; do i=$((i+1)); [ $i -lt 200 ] || exit 1; sleep 3; done
sleep 3
python3 - "$W/mon.sock" "$OUT/guest.elf" <<'PY'
import os, socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.5); s.recv(65536)
s.send(f"dump-guest-memory {sys.argv[2]}\n".encode())
for _ in range(120):
    time.sleep(1)
    if os.path.exists(sys.argv[2]) and os.path.getsize(sys.argv[2]) > 90 << 20:
        time.sleep(2); break
PY
python3 - "$OUT" <<'PY'
import struct, subprocess, sys
out = sys.argv[1]
segs = [(int(f[1], 16), int(f[3], 16), int(f[4], 16)) for f in
        (l.split() for l in subprocess.run(["readelf", "-lW", f"{out}/guest.elf"], capture_output=True,
                                           text=True, check=True).stdout.splitlines()) if f and f[0] == "LOAD"]
with open(f"{out}/guest.elf", "rb") as src, open(f"{out}/guest.lime", "wb") as lime, open(f"{out}/guest.raw", "wb") as raw:
    for off, pa, n in segs:
        src.seek(off); data = src.read(n)
        lime.write(struct.pack("<4sIQQ8s", b"EMiL", 1, pa, pa + n - 1, b"\0" * 8) + data)
        if pa < 0x6000000:
            raw.seek(pa); raw.write(data)
    raw.truncate(0x6000000)
PY
sha256sum "$OUT"/guest.*
