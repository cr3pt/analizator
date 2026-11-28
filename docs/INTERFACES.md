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

## IPC (src/analizator/ipc, T-012b, protokol v1; SPEC 4.5)
Ramka: 4 bajty dlugosci (big-endian, 1..MAX_FRAME=4 MiB) + UTF-8 JSON (jeden obiekt). Odrzucane: dlugosc 0 lub > limitu (przed czytaniem tresci), ucieta ramka, zly UTF-8/JSON, NaN/Infinity, zduplikowane klucze, glebokie zagniezdzenie, wartosc nie-obiekt. Czysty EOF na granicy ramki = None.
frames.py: read_frame(stream, max_frame=MAX_FRAME) -> dict | None; write_frame(stream, obj, max_frame=MAX_FRAME); FrameError(ValueError) = zamknij polaczenie
Wiadomosc: {"v": 1, "type": ..., pola}. Dokladny zbior pol (brak = blad, nadmiar = blad), liczby calkowite scisle (bool/float odrzucone), id/offset 0..2^53-1, length 0..MAX_READ=1 MiB, lancuchy <= 4096 znakow, data = base64 (validate=True) <= MAX_READ.
messages.py: Hello(module, version) | ReadRequest(id, offset, length) | ReadResult(id, data: bytes) | ErrorMsg(id|None, message) | ArtifactMsg(artifact: Artifact) | Done(count)
encode(msg) -> dict; decode(obj, allowed: frozenset[str]) -> Message; ProtocolError(ValueError) = zamknij polaczenie
Kierunek: WORKER_TO_PARENT = {hello, read, error, artifact, done}; PARENT_TO_WORKER = {read_result, error}. Rodzic dekoduje z WORKER_TO_PARENT, worker z PARENT_TO_WORKER (podrobiony read_result od workera = blad).
Typy JSON: hello/read/read_result/error/artifact/done (nazwy `type`); artifact: module, kind, source_path, timestamp_ns (int | null), data (obiekt), attack (lista lancuchow).
