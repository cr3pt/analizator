# Test data from third parties

- `login.keychain`: from libyal/dtformats `test_data/login.keychain` (Apache-2.0, Joachim Metz).
  A macOS keychain with two generic and two internet password items (the same file plaso uses in its tests).
- `apfs.raw.gz`, `hfsplus.raw.gz`, `apfs_encrypted.dmg.gz` (made on macOS 12, January 2022), `fat12.raw.gz`,
  `ntfs.raw.gz`, `ext2.E01`: from log2timeline/dfvfs `test_data/` (Apache-2.0), gzip-compressed here.
  Every image holds the same `passwords.txt` (116 bytes), `a_directory/a_file` (53 bytes, xattr `myxattr`
  on APFS/HFS+), `a_directory/another_file` (22 bytes) and, on APFS/HFS+, `a_directory/a_resourcefork`
  and `.fseventsd` written by macOS itself.
- `spotlight_store.db.gz`: derived from libyal/dtformats `test_data/store.db` (Apache-2.0; OS X 10.10 build
  14F27 boot volume). Header, map, all property tables (167 types, 11745 values) and 3 of its 507 record
  pages are kept, the rest zeroed (566 items, incl. a download with kMDItemWhereFroms). The full file
  (193,192 items) parsed with no errors during development.
- `image.vhd.gz` (dynamic VHD written by qemu, ext2 inside; its header checksums are wrong, as published)
  and `hfsplus.sparseimage.gz` (HFS+ in GPT): from log2timeline/dfvfs `test_data/` (Apache-2.0), gzip-compressed.
- `ext2.vmdk.gz`: dfvfs `test_data/ext2.vmdk` (monolithicSparse, Apache-2.0). `ext2_stream.vmdk.gz`: the same
  disk converted here with `qemu-img convert -O vmdk -o subformat=streamOptimized` (deflate grains).
- `ext2.qcow2.gz`: dfvfs `test_data/ext2.qcow2` (Apache-2.0). `ext2_zstd.qcow2.gz` (`qemu-img convert -c -O qcow2
  -o compression_type=zstd`) and `ext2_v2.qcow2.gz` (`-o compat=0.10,cluster_size=4096`) made here from the same disk.
- `ext2.vhdx.gz`: the dfvfs ext2 disk converted here with `qemu-img convert -O vhdx -o block_size=1M,log_size=1M`
  (no public Hyper-V sample with a known layout yet).
- `ext4.raw.gz`: dfvfs `test_data/ext4.raw` (Apache-2.0); xattrs inside the inodes (ext2.vmdk keeps them in a block).
