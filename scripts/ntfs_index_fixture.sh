#!/bin/sh
# FILE: scripts/ntfs_index_fixture.sh
# Rebuilds tests/data/ntfs_idx.raw.gz (T-052g): needs Linux, root, mkntfs + ntfs-3g (FUSE) + attr.
set -eu
out=${1:-tests/data/ntfs_idx.raw.gz}
work=$(mktemp -d)
img=$work/i.raw
truncate -s 8M "$img"
mkntfs -q -F -f -s 512 -c 4096 -L idx_test "$img"
mkdir "$work/m"
ntfs-3g -o permissions "$img" "$work/m"
py() { python3 -c "$1" "$2"; }
V1='import sys,uuid;i=int(sys.argv[1]);t=(1767323045+i)*10**7+0x01B21DD213814000
print("0x"+uuid.UUID(fields=(t&0xffffffff,t>>32&0xffff,t>>48&0xfff|0x1000,0x80,i,0x001122334455)).bytes_le.hex())'
RP='import sys,struct
k=sys.argv[1]
def mp(tag,s,p,extra):
    s=s.encode("utf-16-le");p=p.encode("utf-16-le")
    b=struct.pack("<HHHH",0,len(s),len(s)+2,len(p))+extra+s+b"\0\0"+p+b"\0\0"
    return struct.pack("<IHH",tag,len(b),0)+b
if k=="j": b=mp(0xA0000003,r"\??\C:\Users\Public",r"C:\Users\Public",b"")
elif k=="s": b=mp(0xA000000C,r"\??\C:\Windows\System32\cmd.exe",r"C:\Windows\System32\cmd.exe",struct.pack("<I",1))
else:
    s="\0".join(["Microsoft.DesktopAppInstaller_8wekyb3d8bbwe","Microsoft.DesktopAppInstaller_8wekyb3d8bbwe!winget",
                 r"C:\Program Files\WindowsApps\winget.exe","0",""]).encode("utf-16-le")
    b=struct.pack("<IHH",0x8000001B,len(s)+4,0)+struct.pack("<I",3)+s
print("0x"+b.hex())'
cd "$work/m"
mkdir d
for i in $(seq 1 40); do echo "$i" > "d/f$i"; chown $((1000 + i)):$((2000 + i % 5)) "d/f$i"; done
for i in $(seq 1 30); do setfattr -n system.ntfs_object_id -v "$(py "$V1" "$i")" "d/f$i"; done
mkdir j1; touch s1 a1
setfattr -n system.ntfs_reparse_data -v "$(py "$RP" j)" j1
setfattr -n system.ntfs_reparse_data -v "$(py "$RP" s)" s1
setfattr -n system.ntfs_reparse_data -v "$(py "$RP" a)" a1
rm d/f29 d/f30
cd /
umount "$work/m"
gzip -9 -n -c "$img" > "$out"
rm -rf "$work"
