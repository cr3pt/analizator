# Test data from third parties

- `login.keychain`: from libyal/dtformats `test_data/login.keychain` (Apache-2.0, Joachim Metz).
  A macOS keychain with two generic and two internet password items (the same file plaso uses in its tests).
- `apfs.raw.gz`, `hfsplus.raw.gz`, `apfs_encrypted.dmg.gz` (made on macOS 12, January 2022), `fat12.raw.gz`,
  `ntfs.raw.gz`, `ext2.E01`: from log2timeline/dfvfs `test_data/` (Apache-2.0), gzip-compressed here.
  Every image holds the same `passwords.txt` (116 bytes), `a_directory/a_file` (53 bytes, xattr `myxattr`
  on APFS/HFS+), `a_directory/another_file` (22 bytes) and, on APFS/HFS+, `a_directory/a_resourcefork`
  and `.fseventsd` written by macOS itself.
