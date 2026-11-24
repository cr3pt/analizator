# INTERFACES (kontrakty: src/analizator/contracts)
Czasy: int ns od epoki Unix, UTC.

## Typy (types.py, frozen dataclass)
ImageInfo(path, size, format, sector_size=512)
Partition(index, offset, length, scheme, type_id, label=None)
FileEntry(path, inode, kind: file|dir|symlink|other, size, allocated=True, mtime_ns, atime_ns, ctime_ns, btime_ns)
Artifact(module, kind, source_path, timestamp_ns=None, data={}, attack=())
AuditEvent(ts_ns, actor, action, target, prev_hash, sha256=None, details={})

## Protocols (protocols.py, runtime_checkable)
ImageSource: info() -> ImageInfo; read_at(offset, size) -> bytes; close()
FileSystem: fs_type; walk(path="/") -> Iterator[FileEntry]; stat(path) -> FileEntry; read(path, offset, size) -> bytes; xattrs(path) -> dict[str, bytes]
Volume: partition; open_filesystem() -> FileSystem
IngestModule: name; version; run(fs, emit: Callable[[Artifact], None])
AuditSink: record(event: AuditEvent)
