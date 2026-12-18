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

- `ese/SRUDB.dat.gz`, `ese/WebCacheV01.dat.gz`, `ese/Catalog1.edb.gz`: log2timeline/plaso `test_data/` (Apache-2.0),
  gzip-compressed. ESE databases from Windows test machines: SRUM (4 KiB pages), Internet Explorer/Edge WebCache
  (32 KiB pages, long values) and File History Catalog1.edb. Expected numbers in tests come from libesedb 20260704.

# Samples made for this project (macOS 27.2.1, build 26B131, December 2026; synthetic data only)

Each holds `a.txt` ("test\n"), a copy of `/bin/ls` as `ls.bin` (252,512 bytes) and, in the sparse image,
10,000,000 random bytes as `losowe.bin`. File data of `ls.bin` and `losowe.bin` is zeroed here (Apple binary,
incompressible noise); file system metadata is untouched.
- `apfs_bands.sparseimage.gz`: `hdiutil create -size 64m -type SPARSE -imagekey sparse-band-size=8 -fs APFS`.
  4 KiB bands, 3,254 of them in use: the main header plus three chained index headers (more than 1008 bands).
  Before zeroing, `losowe.bin` read through the parser had the SHA-256 recorded on the Mac
  (4a425792c9508a8ca78bf4f9d82a0bba26a007c79030d9b46de856288feeb604).
- `exfat_macos.raw.gz`: `hdiutil create -size 64m -fs ExFAT -format UDRW -srcfolder` (MBR, exFAT), including a
  deleted temporary entry (`.BC.T_…`) left by the copy.
- `spot_macos27.raw.gz`: `hdiutil create -size 64m -fs APFS -format UDRW -srcfolder`, attached without `-nobrowse`,
  `sudo mdutil -i on` and `-E`: `.Spotlight-V100/Store-V2/<uuid>` with `store.db`/`.store.db` whose tables are in
  `dbStr-1..5.map.*` (macOS 10.15+ layout). Data blocks of `ls.bin` zeroed.
- `enc128_macos27.dmg.gz`, `enc256_macos27.dmg.gz`: `printf 'test-haslo' | hdiutil create -size 20m -fs HFS+|APFS
  -encryption AES-128|AES-256 -stdinpass -srcfolder` (encrcdsa v2, key wrapped with AES-192). Header, key record, the
  first and the last two encrypted blocks kept, the rest zeroed. Before trimming, both decrypted with the password to
  UDIF images whose `a.txt`/`ls.bin` matched the other samples (checked during development).
- `poi/*.doc`, `poi/*.xls`, `poi/quick.msg`: unchanged copies from Apache POI `test-data/` (document/, spreadsheet/,
  hsmf/; Apache License 2.0, https://github.com/apache/poi) for the OLE2 preview (T-044f): Word text, VBA macros
  (SimpleMacro.doc/.xls), BIFF8 sheets, an Outlook message.
- `javalibpst/dist-list.pst.gz`, `javalibpst/example-2013.ost.gz`: gzip of unchanged `src/test/resources/` files from
  java-libpst (https://github.com/rjohnsondev/java-libpst, Apache License 2.0 per its pom.xml) for the PST/OST
  preview (T-044h).

# NTFS with pagefile.sys (made here, December 2026; synthetic data only)
- `ntfs_pf.raw.gz`: 8 MiB `mkntfs -F -f -L PFTEST -c 4096` with a 1 MiB synthetic `pagefile.sys` copied in by
  `ntfscp` (zero and random pages, an encoded PowerShell command, a UTF-16LE URL/path/IPv4/e-mail page, a
  page-aligned PE header, a Run key). Generator: tests/test_pagefile.py `synthetic_pagefile()`.
- `evtx/security.evtx.gz`, `evtx/system.evtx.gz`: Windows Event Logs from python-evtx's test data
  (https://github.com/williballenthin/python-evtx, tests/data, Apache-2.0); used by tests/test_evtx.py (T-056).
- `breakpad_minidump2.dmp`: Windows XP x86 process minidump from Google Breakpad's test data
  (https://github.com/google/breakpad, src/processor/testdata/minidump2.dmp, BSD-3-Clause); expected values
  from minidump2.stackwalk.out in the same folder; used by tests/test_memory_minidump.py (T-059g).
- `mysql/mysql8.tar.gz`, `mysql/mariadb.tar.gz`: database directory `shop` written by MySQL 8.0.46 and MariaDB
  10.11.14 (Ubuntu 24.04 packages) running scripts/mysql_fixture/fixture.sql, slow shutdown; rebuild with
  scripts/mysql_fixture/build.sh; used by tests/test_preview_mysql.py (T-061).

### MySQL and MariaDB binary logs (T-061d)

`mysql/mysql8-bin.000001` and `mysql/mariadb-bin.000001` contain synthetic ledger changes from
`scripts/mysql_fixture/binlog.sql`. Run `bash scripts/mysql_fixture/binlogs.sh` with Docker
(MySQL 8.0 and MariaDB 10.11, isolated containers, ROW/FULL, CRC32, server ID 17).
Timestamps and server UUIDs vary. The tests compare the decoded events and row values.
