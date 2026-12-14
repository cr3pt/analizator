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
messages.py: Hello(module, version) | ReadRequest(id, offset, length) | ReadResult(id, data: bytes) | ErrorMsg(id|None, message) | ArtifactMsg(artifact: Artifact) | EntryMsg(entry: FileEntry) | Done(count)
encode(msg) -> dict; decode(obj, allowed: frozenset[str]) -> Message; ProtocolError(ValueError) = zamknij polaczenie
Kierunek: WORKER_TO_PARENT = {hello, read, error, artifact, entry, done}; PARENT_TO_WORKER = {read_result, error}. Rodzic dekoduje z WORKER_TO_PARENT, worker z PARENT_TO_WORKER (podrobiony read_result od workera = blad).
Typy JSON: hello/read/read_result/error/artifact/entry/done (nazwy `type`); entry: path, inode (0..2^64-1), kind (file|dir|symlink|other), size, allocated (bool), mtime_ns/atime_ns/ctime_ns/btime_ns (int | null); artifact: module, kind, source_path, timestamp_ns (int | null), data (obiekt), attack (lista lancuchow).

## Worker (src/analizator/worker, T-012c; SPEC 4.5)
Modul workera: plik .py z `main(inp: BinaryIO, out: BinaryIO) -> int` (inp/out = kopie potokow IPC; fd 0 = /dev/null, fd 1 = stderr). Uruchamiany WYLACZNIE przez bootstrap: `python -X utf8 -s -B -P -m analizator.worker.bootstrap <limits-json> <modul>` (nazwa modulu: kropkowane identyfikatory), cwd = tmpdir. Kolejnosc: rlimity, sandbox (Linux), dopiero potem import modulu. Wyjscie 3 + "sandbox error" na stderr = blad sandboxa (status `sandbox`).
bootstrap.py: TMP_ENV = "ANALIZATOR_WORKER_TMP" (katalog zapisu tego uruchomienia, tworzy i usuwa nadzorca), SANDBOX_EXIT = 3.
limits.py: Limits(memory_bytes=1GiB, cpu_seconds=60, wall_seconds=120.0, max_open_files=64, max_artifacts=100000, max_stderr=65536, address_space_limit=True, rss_poll_seconds=0.1) (frozen, scisla walidacja; to_json()/from_json()); rlimit_plan(limits, platform) -> [(nazwa, soft, hard)]; apply_rlimits(limits) -> [nazwy]; UnsupportedPlatform(RuntimeError) (Windows = twardy blad do T-012e3)
gate.py (T-012e3a): has_worker_sandbox(platform=None) -> bool; require_worker_sandbox(platform=None) (SandboxUnavailable(UnsupportedPlatform) poza Linux/macOS); wolane w open_evidence, acquire, collect, run_worker, bootstrap._sandbox
worker/win (T-012e3b, tylko win32): launch.container() -> Container(sid, folder, granted); launch.run_dir(c); launch.start(c, args, tmpdir, memory_bytes, cpu_seconds, extra_env=None) -> SandboxedProcess(pid, stdin, stdout, stderr, poll, wait, kill=TerminateJobObject, close); verify.check_sandboxed() (AppContainer bez capabilities + Job) -> WindowsSandboxError; appcontainer.PROFILE = "analizator.worker" (staly SID; jednorazowe ACE odczytu na katalogach Pythona)
Plan rlimit (POSIX): CORE=0, FSIZE=0, NOFILE=n, CPU=(s, s+1), NPROC=0; Linux dodatkowo AS=memory_bytes (jesli address_space_limit). macOS: AS/DATA nie sa egzekwowane przez jadro - limit pamieci tylko przez watchdog RSS rodzica.
rss.py: rss_bytes(pid) -> int | None (Linux /proc/PID/statm, inaczej `/bin/ps -o rss= -p PID`); rss_from_ps(pid, ps="/bin/ps")
supervisor.py: ReadHandler = Callable[[ReadRequest], bytes]; run_worker(module, limits, on_read, *, extra_pythonpath=(), python=None, params: dict | None = None, on_artifact=None, on_entry=None) -> WorkerResult (bez sandboxa hosta: gate.SandboxUnavailable, tez przy sandbox=False). params = argv JSON (<= 64 KiB) -> main(inp, out, params). on_artifact/on_entry: strumieniowanie (artefakty nie trafiaja do WorkerResult); entry bez on_entry = status protocol. sandbox_mode(platform) -> str (do audytu). WorkerResult(status, artifacts, errors, returncode, signal, stderr_tail, elapsed_s, hello, detail)
status: ok | failed | timeout | memory | artifacts | protocol | sandbox | crashed (pierwsza przyczyna zabicia wygrywa; failed = hello+bledy+done i kod 1: zadanie zglosilo, czemu dowod sie nie nadaje, to nie awaria). Worker dziala w nowej sesji/grupie procesow; zabicie = SIGKILL calej grupy. stderr_tail to tekst z dowodu/workera: przed wyswietleniem przez printable().

## Evidence (src/analizator/worker/evidence.py, T-012d; SPEC 4.5)
Worker nie dostaje sciezki ani deskryptora dowodu: wysyla ReadRequest(id, offset, length), rodzic odpowiada z handlera podanego jako `on_read` do run_worker.
EvidenceReadHandler(size, read: Callable[[offset, length], bytes], max_read=MAX_READ): __call__(ReadRequest) -> bytes; liczniki `requests`, `bytes_served`; `size`. Odrzuca (EvidenceReadError(ValueError), supervisor zamienia na ErrorMsg "read failed: EvidenceReadError" bez tresci wyjatku): ujemny offset/length, length > max_read, offset+length > size, zrodlo zwracajace inna liczbe bajtow niz zadano. length == 0 zwraca b"" (takze offset == size). max_read musi byc w 1..MAX_READ.
image_handler(source: ImageSource, *, offset=0, length=None, max_read=MAX_READ) -> EvidenceReadHandler: okno [offset, offset+length) obrazu (np. jedna partycja), offsety workera liczone od 0; ValueError gdy okno poza obrazem.
file_handler(fs: FileSystem, path, *, max_read=MAX_READ) -> EvidenceReadHandler: tresc jednego zwyklego pliku (kind == "file", inaczej EvidenceReadError); rozmiar ustalany przy tworzeniu.
UWAGA: handler NIE zapobiega otwarciu obrazu przez worker, ktory pozna sciezke inna droga - to zadanie sandboxa (T-012e, e2, e3).

## Sandbox Linux (src/analizator/worker/sandbox_linux.py, T-012e2/e5; SPEC 4.5)
apply_sandbox(tmpdir, extra_read=()) -> str ("landlock-abiN+seccomp"); nieodwracalne, LandlockError(RuntimeError) = twardy blad.
landlock_abi() -> int; handled_fs(abi) -> int; ruleset_attr(abi) -> bytes; python_read_paths() -> tuple[str, ...] (prefiksy + sys.path, bez cwd i sciezek wzglednych); landlock_restrict(tmpdir, read_paths) -> abi.
seccomp_program(machine: "x86_64" | "aarch64") -> bytes (BPF: zla arch -> KILL, x32 -> KILL, ARCHES[machine] -> KILL, reszta ALLOW); apply_seccomp(machine=None).
SYSTEM_READ_PATHS = /usr/lib, /usr/lib64, /lib, /lib64, /usr/share/zoneinfo. Po sandboxie worker jest jednowatkowy (clone zabija proces).

## Zadania workera i backend FS (T-012f1)
worker/client.py (po stronie workera): Channel(inp, out): hello(module, version), read(offset, length) -> bytes (RemoteReadError), artifact(a), entry(e) (sciezka > MAX_STR = error), error(msg) (max 1000), done(). RemoteImage(channel, size, sector_size=512, window=256 KiB, cache_windows=128) = ImageSource przez IPC; odczyty < window z LRU wyrownanych okien, wieksze dzielone na <= MAX_READ.
worker/tasks/fs.py: main(inp, out, params); params {op: walk|scan|digests|stat|read, offset, length (<= 1 MiB), size, path="/", recursive=True, detectors subset {signatures, launchd}, max_size}; validate(params) (TaskParamsError). Pierwszy artefakt: module "worker.fs", kind "fs_info", data {fs_type} (metadane, nie zapisywane). digests -> artefakty kind "file_digest" {size, md5, sha1, sha256}; dopasowanie do HashDB robi rodzic (detect.hashlist.match_digests). children(fs, path), scan_artifacts, digest_artifacts.
fsbackend.py: WorkerFs(img, part, limits=FS_LIMITS) i InProcessFs(fs) z tym samym API: fs_type; walk(path, recursive, sink) / scan(detectors, sink) / digests(max_size, sink) -> list[str] bledow; WorkerFailed(RuntimeError) (awaria/limit/sandbox); EvidenceError(RuntimeError) dla statusu failed (np. "cannot open filesystem: ..."). Worker widzi tylko okno jednej partycji (image_handler). commands_fs.USE_WORKER (domyslnie True; testy z FakeFs = False); commands_fs.digests_from(artifact) waliduje dane z workera.
detect/hashlist.py: file_chunks(fs, e), digest_files(fs, entries, errors, max_size) -> (FileEntry, Digests), match_digests(db, path, ts, digests, include_good) -> Artifact; scan_hashes = oba.

## APFS (src/analizator/fs/apfs.py, T-010b)
ApfsFileSystem(src: ImageSource, offset, length, volume=0, password=None, lib=None): FileSystem (fs_type "apfs") + volume_name, added_time_ns(path). ApfsOpenError (brak wolumenu, zablokowany, blad kontenera). is_apfs(src, offset=0) (magia NXSB na offset+32). SourceFile(src, offset, length): plik tylko do odczytu dla libyal (read/seek/tell/get_offset/get_size). Wszystkie wpisy allocated=True (brak usunietych).
worker/tasks/fs.py: open_fs(image, size, volume) wybiera APFS albo pytsk3; params maja `volume` (domyslnie 0). CLI ls/scan/timeline: `--volume N`; WorkerFs(..., volume=N).

## Artefakty macOS (src/analizator/artifacts, T-015a; uruchamiane w workerze)
sqlite_mem.py: read_all(fs, path, size, limit=256 MiB) -> bytes; open_bytes(data) -> sqlite3.Connection (w pamieci, defensive, trusted_schema off, query_only); columns(con, table); text(v, limit); ArtifactDbError(ValueError).
macos_quarantine.py: scan_events_db(fs, entries, errors) -> Artifact(module "macos.quarantine", kind "quarantine_event", source = sciezka bazy, ts z Cocoa); scan_xattrs(fs, entries, errors) -> kind "quarantine_xattr" {flags, agent, event_id, where_froms} (fs_type apfs/hfs); na ext2/3/4 kind "xdg_origin_xattr" modulu "linux.origin" {origin_url, referrer_url, email_from, email_subject} (T-031c); parse_quarantine(bytes), parse_where_froms(bytes).
macos_tcc.py: scan_tcc(fs, entries, errors) -> Artifact("macos.tcc", "tcc_permission", sciezka TCC.db, last_modified) {service, client, decision (allowed|denied|unknown|limited), scope (system|user), severity (medium = wrazliwa usluga dla klienta spoza com.apple.), client_type, auth_reason, ...}.
macos_dsstore.py: parse(bytes) -> list[str] (unikalne nazwy, kolejnosc B-drzewa; DsStoreError dla wszystkich bledow formatu); scan_dsstore(fs, entries, errors) -> Artifact("macos.dsstore", "dsstore_entry", sciezka .DS_Store, mtime) {folder, name, present}.
Detektory workera: signatures, launchd, quarantine, tcc, dsstore, macho, profiles, btm, system, yara. CLI scan: --no-<detektor> dla kazdego (lista: commands_fs.SCAN_DETECTORS).

## Raport (T-019)
report.py: build_html(*, case_name, examiner, generated_ns, evidence, artifacts, notes, bookmarks, audit, verify: VerifyResult, tz=None, max_rows=10000) -> str. Wszystkie wartosci przez esc() (html.escape + widoczne znaki sterujace); CSP default-src 'none' (tylko style inline); brak skryptow.
commands_report.py: cmd_report (CLI `report --case DIR --out FILE [--force] [--tz] [--max-rows]`); przy poprawnym lancuchu audytu dopisuje `report_export` z SHA-256 raportu; przy zepsutym lancuchu raport powstaje, wpis NIE jest dopisywany, kod wyjscia 3. CaseDB.all_notes().

## GUI przez workera (T-012f2)
fsbackend: WorkerFs/InProcessFs.stat(path) -> (FileEntry, {xattr: rozmiar}); read(path, offset, size<=1 MiB) -> bytes. Odpowiedzi workera jako artefakty metadanych "worker.fs": xattr_sizes {sizes}, file_data {offset, b64}; rodzic waliduje (base64, offset, dlugosc <= zadanej), inaczej WorkerFailed.
gui/jobs.py (bez Qt): Job(title, args, writes).argv() -> [python, -m, analizator, *args]; Target(image, partition, volume); case_dir(path) dokleja .noindex; hash_job/scan_job(case, target, disabled, examiner, hashdb, yara, tz)/timeline_job/report_job/verify_job/note_job/tag_job(case, (type, target), ...); detector_help() -> {nazwa: opis} z parsera scan.
gui/casedata.py (bez Qt): CaseView(dir).evidence() -> [Evidence(id, path, format, size, sha256)], .artifacts(tz) (wiersze z id, tags, detail), .annotations(tz), .verify(); load_timeline(json, tz); matches(row, text, cols).
gui (Qt): runner.run_job(parent, job) -> (kod, linie); runner.IN_PROCESS dla testow z FakeFs; app.MainWindow.new_case/open_case/add_image/load_image/run_scan(disabled, hashdb, yara); tables.FilterTable(columns).set_rows(rows), .predicate; files_view.FilesView; case_tabs.CaseTabs(win, tabs) (win.ct): build_timeline(), set_tz(tz), annotate(kind, text), export_report(out), verify_audit(); jobs.bookmark_job; jobs.Unlock(kind, secret, legal_basis) (sekret tylko w Job.env pod SECRET_VAR); Target(..., unlock); model.Session(image, tz, unlock=(kind, secret)); dialogs.ask_unlock, is_locked_error; casedata.parse_bound(text, tz, end), in_range(row, start, stop).
scan --progress: linie stderr "progress: N artifacts (etap)" co >= 0,5 s.
gui/wizard_plan.py (bez Qt, T-040e): check_case(path, new)/check_examiner/check_image(path)->format/check_device(source, out, fmt)->out/check_tz(tz) (ValueError = co poprawic); Plan(case, new_case, examiner, source case|image|device, image, kind, device, acq_format, e01_meta, unlock, partition, auto_partition, volume, tz, scan, disabled, hashdb, yara, timeline).acquire_job()/add_job()/scan_job(partition)/summary(). jobs.acquire_job(case, source, out, fmt, examiner, meta). gui/wizard.OpenWizard(parent, examiner, tz).plan; gui/wizard_run.execute(win, plan) -> bool; MainWindow.open_wizard().
gui/model.Session.open_partition(index, volume=0): domyslnie WorkerFs (worker na kazde zadanie); testy z FakeFs: commands_fs.USE_WORKER = False.

## YARA (src/analizator/detect/yara_scan.py, T-017c)
compile_rules(path pliku lub katalogu *.yar/*.yara) -> (bajty skompilowanych regul, sha256 zrodel, liczba plikow); ValueError przy bledzie. scan_yara(fs, entries, rules: bytes, errors, max_size=64 MiB) -> Artifact("detect.yara", "yara_match") {rule, namespace, tags, meta, matches[<=20], severity (meta severity lub high)}.
run_worker(..., files={nazwa: bajty}): pliki zapisywane w katalogu tymczasowym workera przed startem (nazwy: [A-Za-z0-9][A-Za-z0-9._-]{0,63}). Worker czyta reguly z $ANALIZATOR_WORKER_TMP/rules.yarc. fs.scan(detectors, sink, yara_rules=None). CLI scan --yara RULES; audyt scan_start: details.yara {path, sha256, files}.

## Mach-O i podpis kodu (src/analizator/detect/macho*.py, codesign.py; T-017d2)
macho.parse(read(off, n) -> bytes, file_size) -> list[Slice{offset, arch, filetype, flags, ncmds, dylibs[(rodzaj, sciezka)], rpaths, signature (dataoff, datasize)|None, encrypted, platform}]; MachOError. macho.kind(naglowek) -> "thin"|"fat"|None (fat odroznia od Java po nfat_arch <= 16).
codesign.parse_signature(bajty SuperBlob) -> CodeSignature{identifier, team_id, flags[adhoc, runtime, linker_signed, ...], hash_type, cd_version, platform, cms_size, signer_hint, entitlement_keys, risky_entitlements, entitlements_error, ticket}; SignatureError. Nic nie jest weryfikowane kryptograficznie.
macho_scan.scan_macho(fs, entries, errors) -> Artifact("detect.macho", "macho_binary" {severity, reasons, size, slices[]} | "macho_malformed" {severity, error}). high: unsigned/adhoc/zly podpis w sciezce systemowej lub podejrzanej, albo disable-library-validation/allow-dyld-environment-variables w podejrzanej; medium: unsigned, zly podpis, ryzykowne entitlements, wykonywalny stos; info: tylko glowne pliki wykonywalne poza sciezkami systemowymi. Podpisane pliki systemowe sa pomijane. Glowny plik .app ma bundle_ticket (bilet w <app>/Contents/CodeResources, tylko obecnosc).

## Profile konfiguracyjne i MDM (src/analizator/artifacts/macos_profiles.py, T-017d3)
classify(path) -> "profile" (*.mobileconfig, *.configprofile) | "store" (/var/db/ConfigurationProfiles/Store/*) | "dep" (Settings/.cloudConfig*) | "managed" (/Library/Managed Preferences/[user/]domena.plist) | None.
scan_profiles(fs, entries, errors) -> Artifact("macos.profiles", "config_profile" {source, severity, cms_signed, payloads[{type, identifier, displayname, organization, uuid, details}], identifier, payloads_truncated?} | "managed_preferences" {user, domain, keys} | "mdm_enrollment_marker" {marker, size} | "profile_unparseable" {source, error}). Payloady wyszukiwane po kluczu PayloadType (limit 64 payloadow, 20000 wezlow, glebokosc 32). medium: com.apple.mdm, security.root (T1553.004), proxy/DNS/filtr tresci (T1557), VPN, PPPC/TCC, polityki rozszerzen.

## Login items, Recent Items, historia instalacji (T-015c)
nskeyed.decode(plist) -> wartosci Pythona (NSDictionary/NSArray/NSString/NSData/NSURL/NSUUID; inne klasy -> dict z "$class"); ArchiveError; limity: glebokosc 40, 100000 wezlow.
bookmark.parse(blob "book"/"alis") -> {path, volume_path, volume_name, created_ns, volume_created_ns, name}; BookmarkError.
macos_btm.scan_btm(fs, entries, errors) -> Artifact("macos.btm", "background_item" {name, identifier, developerName, teamIdentifier, executablePath, url, type[], type_flags, disposition[], path..., severity} T1547.015 gdy sciezka podejrzana | "recent_item" {user, list, order, path, volume_*, display_name} | "list_unparseable").
macos_system.scan_system(fs, entries, errors) -> Artifact("macos.system", "install_event" (czas = data instalacji) | "login_hook" (high, T1037.002) | "loginwindow_settings" (autoLoginUser -> medium) | "firewall_state" | "plist_unparseable").

## ATT&CK i Sigma (src/analizator/detect/attack.py, sigma.py; T-018)
attack.TECHNIQUES {id: (nazwa, taktyki)} offline; describe(id) -> {id, name, tactics, url}; summarize(artefakty z CaseDB) -> wiersze {id, name, tactics, url, count, max_severity, examples[<=5]} posortowane wg taktyki. Test pilnuje, by kazde ID w kodzie bylo w katalogu.
sigma.export(artefakty, case_name, generated_ns) -> (YAML, liczba regul): tylko medium/high; process_creation Image (macho_binary, background_item, login_hook, program launchd), Hashes|contains (zle hashe), file_event TargetFilename (reszta); jedna regula na (modul, rodzaj, kategoria, poziom); id uuid5 (deterministyczne); skalary tylko ASCII w cudzyslowach.
CLI: analizator sigma --case DIR --out FILE [--force] (audyt sigma_export z sha256); raport HTML ma sekcje MITRE ATT&CK.

## Akwizycja (src/analizator/acquire.py, T-013a)
acquire(source, output, *, fmt="raw"|"e01", meta: EwfMeta|None, segment_size=1500 MiB, chunk=1 MiB, verify=True, progress=None) -> AcquireResult{source, output, size, sector_size, digests, format, files[], bad_sectors[<=10000], bad_sector_count, verified, source_mounted, started_ns, finished_ns}. copy(read(off, n), size, sector, out, res, chunk, progress) -> Digests (zle sektory zerowane). source_geometry(fd) -> (size, sector, is_dev). mounted(rdev) -> bool|None. output_on_source(rdev, output) -> bool.
CLI: analizator acquire SRC --out FILE [--case] [--no-verify] [--json]; FILE.json (sidecar, 0444); audyt acquire_start / acquire_done | acquire_mismatch (exit 3) | acquire_failed; dowod dopisany do case.db.
EwfWriter(path *.E01, media_size, sector=512, meta=EwfMeta{case_number, evidence_number, description, examiner, notes, version, platform, acquired_s}, segment_size, physical=False, level=1): write(bytes), finish(md5, sha1, bad_sectors) -> lista segmentow. segment_name(base, n).
collect(source_dir, output.tar, progress=None) -> LogicalResult{source, output, manifest, files, bytes, skipped[], errors[], tar_sha256, manifest_sha256, started_ns, finished_ns, atime_unprotected} (acquire_logical.py, T-013d). CLI: analizator collect DIR --out FILE.tar [--case]; audyt collect_start / collect_done / collect_failed.

## FSEvents (src/analizator/artifacts/macos_fsevents.py, T-016a)
gunzip(raw, limit=64 MiB); records(dane) -> {path, event_id, flags, flag_names, version, node_id?}; scan_fsevents(fs, entries, errors) -> Artifact("macos.fsevents", "fsevent", plik logu, mtime pliku, {... , time_source: "log_file_mtime"}); limit 1 000 000 rekordow na skan.
scan_knowledgec(fs, entries, errors) -> Artifact("macos.knowledgec", "knowledgec_event", baza, ZSTARTDATE, {stream, value, value_int, value_double, start_ns, end_ns, duration_s, seconds_from_gmt, source_bundle, scope}) (T-016b; limit 1 000 000 wierszy na baze).
run_worker(..., sandbox=True); WorkerFs(..., sandbox=True); sandbox_mode(platform, enabled=True) (T-012f3). Bootstrap pomija Landlock/seccomp tylko gdy supervisor ustawi ANALIZATOR_WORKER_UNSAFE_NO_SANDBOX=1.

## Raport (T-019, T-019b)
report_model.blocks(case_name, examiner, generated_ns, evidence, artifacts, notes, bookmarks, audit, verify, tz, max_rows) -> lista blokow ("h1"|"h2", tekst) | ("p", tekst, klasa) | ("table", naglowki, wiersze, klasy). report.build_html(**kw) -> str; report_pdf.build_pdf(**kw) -> bytes. CLI: report --out X.pdf|X.html [--format html|pdf].
scan_biome(fs, entries, errors) -> Artifact("macos.biome", "biome_record", plik, czas rekordu, {stream, scope, segb_version, state (written|deleted), crc_ok, offset, size, sha256, strings[<=20]}) (T-016c); segb1/segb2(bytes) -> rekordy; proto_strings(bytes, out).
Unified Logs (T-016d1, bez formatowania komunikatow): lz4block.decompress_stream(bytes, max_output=64 MiB) (ramki bv41/bv4-/bv4$, LZ4Error); macos_timesync.parse(bytes, errors) -> {boot_uuid: Boot(numer, denom, boot_ns, syncs)}, Boot.to_unix_ns(ct), merge(parts); macos_firehose.parse_chunk(payload) -> FirehoseChunk(proc_id, base_ct, entries[FirehoseEntry(record, level, flags, thread, ct, fmt: FormatRef(formatter, offset, pc_id, large_offset, large_shared_cache, alt_index, uuid_relative), subsystem_id, args)]); macos_tracev3.iter_events(bytes, boots=None, stats=Counter) -> Event(time_ns, ct, record, level, pid, euid, thread, process_uuid, dsc_uuid, subsystem, category, fmt, args); parse_header, parse_catalog, chunks. Event.images = (uuid, load, size) obrazow procesu.
Formaty (T-016d2): macos_uuidtext.UuidText(bytes).format_string(off), .image_path; Dsc(bytes).format_string(off) -> DscHit(format_string, library_path, library_uuid), fallback_library(); macos_logformat.format_message(fmt, args) (MISSING gdy brak argumentu); macos_logresolve.Strings(loader: sciezka wzgledna w uuidtext -> bytes|None, max_files=256), uuidtext_path(uuid) "XX/<30 hex>", dsc_path(uuid) "dsc/<32 hex>", resolve(Event, Strings) -> Resolved(message, format_string, library, process), shared_cache_offset(FormatRef).
scan_unifiedlog(fs, entries, errors, max_events=500k) -> Artifact("macos.unifiedlog", "log_event", plik tracev3, czas Unix ns, {severity info, store, level, record, pid, euid, thread, subsystem, category, process, library, process_uuid, message; gdy brak formatu: format_ref "<formatter>:<offset>", args}) (T-016d3); <prefix>/var/db/diagnostics/<store>/*.tracev3 (uuidtext w <prefix>/var/db/uuidtext, timesync w diagnostics/timesync) i <x>.logarchive/<store>/*.tracev3.

imageio.dmg (T-008b1): DmgImage(path, cache_chunks=8) = ImageSource (format "dmg"); parse_mish(bytes, data_fork) -> [Run(start, count, kind, offset, length)]; adc_decompress(src, limit); DmgError. sniff() zwraca tez "dmg" (trailer koly) i "encrypted-dmg" (encrcdsa/cdsaencr/AEA1; open_image odmawia).
artifacts.macos_spotlight_maps (T-029c): entries/types/values/indexes((header, offsets, data)) -> tabele; Store(data, maps=None), maps(n) -> pliki dbStr-n.map; SpotlightError.
imageio.sparseimage (T-008d): SparseImage(path) = ImageSource (format "sparseimage"), is_sparseimage(head). imageio.vhd (T-008e): VhdImage(path) = ImageSource (format "vhd"), is_vhd(tail8). fs.ext_xattr (T-011x): ExtXattrs(src, fs_offset).read(inode) -> {nazwa: bajty}; parse_entries(buf, start, base); ExtXattrError. TskFileSystem.xattrs() dolacza je dla ext*.
imageio.archive: archive_format(head 512 B) -> gzip|bzip2|xz|zstd|lz4|zip|7z|rar|tar|None; NotADiskImage(ValueError). sniff() zwraca "archive", check_not_archive(path) rzuca NotADiskImage z nazwa formatu (open_image, open_evidence przez open_image, wizard_plan.check_image); bez rozpakowywania.
imageio.vhdx (T-008h): VhdxImage(path) = ImageSource (format "vhdx"), is_vhdx(head), crc32c(bytes), VhdxError; sniff() "vhdx".
imageio.qcow2 (T-008g): Qcow2Image(path, cache_clusters=16) = ImageSource (format "qcow2"), is_qcow2(head), Qcow2Error; sniff() "qcow2".
imageio.vmdk (T-008f): VmdkImage(path, cache_grains=16) = ImageSource (format "vmdk"), is_vmdk(head), VmdkError. sniff() zwraca "sparseimage" (naglowek sprs), "vhd" (stopka conectix), "vmdk" (KDMV) i "vmdk-descriptor" (open_image odmawia).
imageio.sparsebundle (T-008b2): SparseBundleImage(katalog) = ImageSource (format "sparsebundle"), is_sparsebundle(path); dmg.lzfse_raw_size(stream). sniff() zwraca "sparsebundle" dla katalogu z Info.plist.
fs.tsk (T-011w): na NTFS walk() zwraca tez strumienie ADS jako FileEntry("<plik>:<strumien>", inode pliku, "file", rozmiar strumienia); stat/read przyjmuja te sciezki (tylko NTFS; gdzie indziej ':' to zwykly znak).
artifacts.browsers (T-027): scan_browsers(fs, entries, errors) -> Artifact("browser", "browser_visit", baza, czas, {browser, user, profile, url, title, visit_count, transition}) i Artifact("browser", "browser_download", ..., {browser, user, profile, target_path, urls[], end_ns, total_bytes, danger_type, ...}).
artifacts.macos_messages (T-028): scan_messages -> Artifact("macos.messages", "message", chat.db, czas, {user, rowid, text, from_me, peer, service, chat, read_ns, delivered_ns, attachments[]}); typedstream_text(blob). artifacts.macos_notes: scan_notes -> Artifact("macos.notes", "note", NoteStore.sqlite, modyfikacja|utworzenie, {user, note_id, title, created_ns, modified_ns, text}); note_text(gzip protobuf), proto_field(bytes, n).
artifacts.unix_auth (T-031a): scan_authlog -> Artifact("linux.auth", "auth_event", log, czas, {event ssh_login|ssh_failed|ssh_invalid_user|sudo|su|user_created|group_created, host, program, pid, user, ip, port, method, target, command, error, line}, attack). artifacts.unix_shell: scan_shell(fs, entries, errors, history=True, cron=True) -> "unix.shell"/"shell_command" {user, line_no, command} i "unix.cron"/"cron_job" {user, schedule, command}; SUSPICIOUS (regex) podnosi do medium.
detect.search (T-032): validate(specs) (lista 1..32 {kind text|regex, value 1..1000, ignore_case}), compile_patterns, search_files(fs, entries, specs, errors, max_hits, max_size) -> Artifact("search", "search_hit", plik, mtime, {pattern, encoding utf-8|utf-16-le|regex, offset, length, context}). Worker op "search" (patterns, max_hits<=100k, max_size, path); InProcessFs/WorkerFs.search(patterns, max_hits, max_size, sink, path="/").

## Adnotacje sprawy (src/analizator/commands_case.py, T-034)
CLI: `note --case C (--artifact ID | --evidence ID [--file /PATH]) TEXT`, `tag ... NAME [--remove]`, `bookmark --case C --evidence ID /PATH [--comment]`, `annotations --case C [--json]` (tylko odczyt).
Cele: `artifact:<id>`, `evidence:<id>`, `file:<evidence_id>:<path>`; cel musi istniec w case.db. Audyt: note_added, tag_added, tag_removed, bookmark_added. Zlamany lancuch audytu = odmowa zmiany (kod 1).
CaseDB: all_tags() -> [{name, target_type, target}], artifact(id) -> dict | None. report_model.blocks(..., tags=) dodaje sekcje "Tags".

## Kosz, Time Machine, sudo macOS (T-030)
macos_trash: scan_trash(fs, entries, errors) -> Iterator[Artifact] (module macos.trash, kind trash_item: trash, name, user, uid, present, original_path, allocated, size); trash_owner(folder), original_path(ptbL, ptbN). Detektor `trash`.
macos_dsstore: records(data) -> list[(name, code, type, value)], put_back(data) -> {name: (ptbL, ptbN)}.
macos_timemachine: timemachine(path, ts, plist) -> timemachine_settings / timemachine_destination / timemachine_backup (module macos.system); redact_url(url).
unix_auth: takze /private/var/log/system.log* i secure.log* (.gz, .bz2) -> module macos.auth.

## Odzyskiwanie usunietych plikow (src/analizator/recover.py, T-033a)
TskFileSystem.deleted_size(inode) -> int | None (None = metadane uzyte ponownie), read_inode(inode, offset, size) -> bytes.
recover_messages(fs, entries, max_size, errors) -> worker.fs/recover_data {seq, inode, offset, b64 (<= 512 KiB), last, error?, size?, mtime_ns?, ...}.
RecoveryWriter(out_dir, max_size, max_total).feed(artifact) -> rekord | None; close(); records. Weryfikuje kolejnosc, ciaglosc, limity (worker niezaufany).
Worker op "recover" (path, max_size); InProcessFs/WorkerFs.recover(max_size, sink, path="/").
CLI: `recover IMAGE --case C [--partition N] [--path /] [--max-size] [--max-total] [--json]`; audyt recover_start / recover_done (sha256 manifestu) / recover_failed.

## Carving (src/analizator/carve.py, fs/tsk_alloc.py, worker/tasks/fs_carve.py; T-033b)
carve.TYPES {jpeg, png, gif, pdf, zip} -> (regex naglowka, funkcja konca, max rozmiar); header_regex(types); carve_range(read, start, end, types) -> (typ, offset, dlugosc); carve_messages(...) -> strumien recover_data ze sciezka "carved/<typ>@<offset w partycji>".
tsk_alloc.unallocated_ranges(TskFileSystem) -> [(start, end)] bajtow; merge(), complement().
Worker op "carve" (types, scope unallocated|all; scope all nie otwiera FS). WorkerFs.carve(types, scope, sink); InProcessFs.carve -> RuntimeError.
CLI: `carve IMAGE --case C [--types jpeg,png,...] [--all] [--max-size] [--max-total] [--json]` -> <case>/carved/<czas>/NNNNNN.bin + manifest.json; artefakty `carved_file` (type, partition_offset, image_offset, hashe); audyt carve_start/done/failed.

## systemd journal (src/analizator/artifacts/linux_journal*.py, T-031b)
linux_journal_format: header(data) -> Header; Journal(data).entries() -> Iterator[Entry(seqnum, realtime_us, monotonic_us, boot_id, fields: dict[str, bytes])]; Journal.errors; decompress(flags, raw); JournalError.
linux_journal: scan_journal(fs, entries, errors) (detektor `journal`); to_artifact(path, Entry) -> journal_entry | auth_event.
unix_auth.classify(prog, msg) -> (kind, fields, attack, severity) | None.
worker/tasks/fs.SIMPLE: tabela detektor -> (modul, funkcje fn(fs, walk, errors)).

## Keychain (src/analizator/artifacts/macos_keychain.py, T-029a)
parse(data) -> Iterator[(klasa, {atrybut: wartosc})]; to_artifact(path, klasa, atrybuty) -> keychain_item (module macos.keychain); scan_keychain(fs, entries, errors) (detektor `keychain`); KeychainError. Dane testowe: tests/data/login.keychain (dtformats, Apache-2.0).

## Odblokowanie APFS (src/analizator/unlock.py, T-010c)
add_arguments(parser): --password-env VAR | --password-prompt | --recovery-key-env VAR, --legal-basis TEXT. secret(args) -> (kind, secret) | None (ValueError bez podstawy prawnej); audit_details(args) -> {"unlock": {method, legal_basis}}; take_from_env() (worker). SECRET_ENV.
run_worker(..., secret=) -> tylko env workera; WorkerFs(..., unlock=(kind, secret)); parametr workera secret_kind; ApfsFileSystem(..., password=, recovery_key=).
Szyfrowane DMG (T-008b3): imageio.encrypted_dmg: EncryptedDmgBlob(blob, password) = Blob odszyfrowanych danych; open_encrypted_dmg(blob, password) -> DmgImage | BlobImage; unwrap_key(rekord, haslo, bajty_klucza); EncryptedDmgError. open_evidence(path, sandbox, secret=) -> IsolatedImage(kind 'encrypted-dmg', secret tylko do workerow); worker.container.open_container(ch, kind, secret); zadanie image bierze haslo z env (take_from_env). unlock.dmg_password(args) -> haslo | None; `hash` i `partitions` maja te same opcje (--password-env/--password-prompt + --legal-basis), audyt bez sekretu.

## Spotlight (src/analizator/artifacts/macos_spotlight*.py, T-029b)
macos_spotlight_format: Store(data) (types, values, lists, strings; record_pages(); items(errors) -> Iterator[Item(identifier, flags, item_identifier, parent_identifier, last_updated_us, attrs)]); varint(); decode_value(); SpotlightError.
macos_spotlight: scan_spotlight(fs, entries, errors) (detektor `spotlight`, kind spotlight_item); paths(names) -> (id, sciezka); cocoa_ns(v); to_artifact(source, Item, path).

## Blob (T-037a, imageio/blob.py)
```python
class Blob(Protocol):      # one evidence file: FileBlob (parent, O_RDONLY) or IPC-backed (worker, T-037b)
    name: str; size: int; closed: bool
    def pread(self, n: int, offset: int) -> bytes: ...   # short at EOF
    def close(self) -> None: ...                          # idempotent
class BlobDir(Protocol):   # directory image (sparsebundle): members "Info.plist", "token", "bands/<hex>"
    name: str
    def open(self, member: str) -> Blob | None: ...      # None = missing; other names = ValueError
    def close(self) -> None: ...
def as_blob(src: str | Blob) -> Blob
```
Container readers (DmgImage, VmdkImage, Qcow2Image, VhdImage, VhdxImage, SparseImage) take `str | Blob`; SparseBundleImage takes `str | BlobDir`.

## Pliki kontenera przez IPC (T-037b)
- `read` ma opcjonalne `file` (0..2^48-1, domyslnie 0); nowe `stat {id, file}` (worker->rodzic) i `stat_result {id, size|null}` (rodzic->worker).
- Rodzic: `worker.evidence.FileSetHandler(kind, path)`: `__call__(ReadRequest) -> bytes` (krotko za koncem pliku, pusto gdy pliku brak), `stat(i) -> int | None`. Pliki: kontener jednoplikowy = 0; sparsebundle: 0 Info.plist, 1 token, 2+n bands/<hex n> (`dir_member`).
- Worker: `worker.container.open_container(ch, kind) -> ImageSource`, `Window(src, offset, length)`; `Channel.read(offset, length, file=0)`, `Channel.stat(file)`.

## Dowod izolowany (T-037c, isolated.py)
- `open_evidence(path, sandbox=True)` -> `RawImage` (RAW, urzadzenia) albo `IsolatedImage` (kontenery, takze E01/Ex01: pliki = segmenty z pyewf.glob, w workerze `EwfImage(list[Blob])` przez `open_file_objects`). `IsolatedImage.stored_hashes()` = hashe zapisane w E01.
- `IsolatedImage(path, kind)`: `info()`, `partition_table()`, `digests()` (z workera `analizator.worker.tasks.image`, ops info/hash; rodzic waliduje odpowiedz), `handler()` -> FileSetHandler, `close()`. Brak `read_at`.
- `partition_table(img)`, `media_digests(img)`: dzialaja dla obu rodzajow.
- `worker.tasks.fs` params: `container` (rodzaj) + `window` [offset, length] -> worker dekoduje kontener i wycina partycje (`worker.container.Window`).

## Reguly i bazy (T-042, pakiet rules/)
- Siec tylko w `analizator rules update`; analiza czyta lokalna kopie. Katalog: `$ANALIZATOR_DATA_DIR` albo macOS `~/Library/Application Support/analizator`, Windows `%LOCALAPPDATA%\analizator`, Linux `$XDG_DATA_HOME/analizator`; reguly w `<dir>/rules/<zrodlo>/`, `manifest.json` (format 1: `sources.<nazwa>` = kind, url, final_url, license, version, download{size, sha256, sha1, fetched_utc, etag, last_modified}, stats, files{rel: {sha256, size}}, installed_utc, checked_utc). Ponowny `rules update` pyta warunkowo (If-None-Match/If-Modified-Since) i przy 304 zostawia nienaruszona kopie (T-049).
- `rules.catalog`: `Source(name, kind yara|sigma|attack|nsrl, url, license, description, default, size_hint, max_bytes, checksum_url)`, `SOURCES`, `BY_NAME`, `select(names|None, include_all=False, without=None) -> list[Source]` (None = wszystkie zrodla; without = nazwy lub rodzaje; w obrebie rodzaju pelniejszy zestaw pierwszy).
- `rules.store.Store(root=None)`: `manifest()`, `entry(name)`, `path(name)`, `staging(name)` (ctx), `commit(name, staged, entry)` (atomowa podmiana katalogu), `verify(name) -> list[str]`, `verified_file(name, rel, quick=False) -> Path` (ValueError, gdy plik inny niz w manifescie).
- `rules.fetch.fetch(url, dest, max_bytes, progress, etag="", last_modified="") -> Download(url, final_url, size, sha256, sha1, fetched_utc, etag, last_modified) | None` (None = 304 albo ten sam ETag; nic nie zapisano): tylko HTTPS (takze przekierowania), limit rozmiaru; `release_tag(final_url)`. `Store.verify(name, quick=False)`, `Store.record_check(name, download)`; `update(..., force=False)`, `update_one(..., force=False)`.
- `rules.unpack.extract(zip, dest, suffixes, max_total, max_file=None, strip=0)`: bez `..`, sciezek absolutnych, symlinkow; tylko wskazane rozszerzenia.
- `rules.yara_build.compile_in_worker(sources, base, sandbox=True) -> Built(data, sha256, rules, files_ok, errors)`: worker `analizator.worker.tasks.yara_compile` (pliki src-NNNN.yar w katalogu przebiegu; wynik jako artefakty yarc_chunk base64 512 KiB + yara_built z SHA-256; yara_error dla zrodel pominietych).
- `rules.update.update(sources, store, sandbox=True, say) -> list[str]` (nieudane; poprzednia wersja zostaje), `update_one(...) -> dict`, `plan(...)`.
- `rules.installed`: `is_keyword(v)` (`installed`, `installed:NAZWA`), `yara_rules(v) -> (bytes, sha256, files, name)`, `hashdb_path(v) -> (path, name)`, `attack_catalogue() -> {tid: {name, tactics, platforms, deprecated}}` (cache; `{}` gdy brak). `detect.attack.describe` najpierw korzysta z katalogu.
- ClamAV (T-046): `detect.clamav_lib`: `find_library() -> str` ($ANALIZATOR_LIBCLAMAV, potem znane sciezki; `ClamAVUnavailable`), `library_dirs(lib)`, `certs_dir()`, `db_files(dir)`, `Engine(lib, db, tmpdir, limits=None, certs=None).scan(bytes, name) -> nazwa|None`, `.version`, `.signatures`, `.close()`. `detect.clamav_scan`: `validate(cfg)` (cfg = {lib, db, max_size?, certs?}, sciezki absolutne), `read_dirs(cfg)`, `scan_clamav(fs, entries, cfg, errors, tmpdir) -> Artifact("detect.clamav", "clamav_match") {signature, severity (Heuristics.* medium, PUA.* low, reszta high), size, engine, signatures}`. Parametr zadania fs `clamav` tylko razem z detektorem `clamav`. `run_worker(..., read_dirs=())` -> env `ANALIZATOR_WORKER_READ` -> dodatkowe katalogi do odczytu w Landlock/Seatbelt (Windows: ACL AppContainera). `Limits.max_file_bytes` (RLIMIT_FSIZE, domyslnie 0). `WorkerFs.scan(..., clamav=cfg)`. `rules.clamav`: `system_db()`, `freshclam_path()`, `config(lib, db, max_size=None)`, `check_in_worker(cfg) -> {signatures, engine, databases}` (zadanie `worker.tasks.clamav_check`), `build_clamav(staged, previous, sandbox, say)`; `rules.installed.clamav_db(v) -> (dir, name)` (pelna weryfikacja). CLI `scan --clamav DIR|installed[:clamav]|system [--clamav-max-size MB]`; audyt scan_start.details.clamav {db, dir, lib, max_size}.
- CLI: `rules list [--available] [--json]`, `rules update [ZRODLA...] [--without LISTA] [--all] [--force] [--dry-run] [--unsafe-no-sandbox]` (bez nazw = wszystko, T-047), `rules verify [--json]` (kod 3 przy niezgodnosci), `rules path [ZRODLO]`; `scan --yara installed[:ZRODLO]`, `scan --hashdb installed[:ZRODLO]`.

## Bezpieczny podglad (T-044, pakiet preview/)
- Dekodery tylko w workerze fs: op `preview` (params `path`, `plugin` = "auto" | nazwa z REGISTRY, `page` >= 0, `max_size` = limit bajtow pliku). Rodzic nie importuje modulow pluginow ani ich bibliotek.
- `preview.plugin`: modul pluginu ma `NAME`, `probe(head: bytes, name: str) -> int` (0..100), `render(src: Source, opts: Options) -> Iterator[Block]`; `Source(name, size, read(offset, length))`, `Options(page=0, max_bytes=64 MiB)`, `PreviewError` (czytelny blad = blok error), `REGISTRY {nazwa: modul}`, `choose(head, name)`, `read_all(src, opts)`.
- Schemat blokow v1 (`preview.blocks`, budowniczowie): plugin {name, choices}, error {message}, text {title, text, encoding, truncated}, properties {title, items [[klucz, wartosc]]}, table {title, columns, rows, truncated}, findings {title, items [{severity info|low|medium|high, kind, detail, location}]}, image {title, width, height, rgba (base64, w*h*4)}, nav {page, pages, label}. Limity: MAX_TEXT, MAX_ROWS, MAX_COLS, MAX_ITEMS, MAX_PIXELS, MAX_BLOCKS, MAX_OUTPUT.
- Transport: `preview.run.emit` -> artefakty `preview/block_part {block, seq, last, b64}` (<= 512 KiB czesc). Rodzic: `preview.validate.Collector().add(a)`, `.result() -> Preview(plugin, choices, blocks)`; JSON jak IPC (bez duplikatow, NaN), dokladne pola, `clean()` zamienia znaki sterujace i bidi na \uXXXX; `PreviewInvalid` = cala odpowiedz odrzucona (WorkerFs -> WorkerFailed).
- `fsbackend`: `WorkerFs.preview(path, plugin="auto", page=0)` z `PREVIEW_LIMITS`; `InProcessFs.preview` tylko dla testow. GUI: `Session.safe_preview`, `gui.preview_view.PreviewView` (QImage z surowych pikseli, QLabel zawsze PlainText), zakladka "Preview" w FilesView ladowana leniwie.
- PDF (T-044c): `preview.pdf_lex` (normalise_names, literal_string, hex_string, value_after, filters, decode_stream z budzetem), `preview.pdf_struct.parse(bytes) -> PdfDoc(objects {(num, gen): PdfObject}, version, header_offset, eof_markers, trailing_bytes, duplicates; stream(obj), get(ref))`; plugin `pdf`: properties PDF, findings (KEYWORDS z waga, auto_javascript, document_javascript, obfuscated_names, header, trailing_data, incremental_updates, broken_streams), tabele Links/Launch/Embedded files, tekst JavaScript.
- Viewer PDF (T-044d): `preview.pdf_view.page_blocks(data, page) -> [nav, image, text]` (PDFium, bez formularzy); plugin `pdf` dokleja je po findings; GUI: przyciski Poprzednia/Nastepna wysylaja `requested(plugin, page)`.
- Office OOXML (T-044e): `preview.zipxml.Package(bytes)` (read(name, limit) z limitami niezaleznymi od naglowkow ZIP, xml(name) z odmowa DTD, errors), `parse_xml`, `rels(pkg, part) -> [(id, typ, target, external)]`, `resolve(part, target)`; plugin `office`: properties, findings (vba_macros, xlm_macros, embedded_object, activex, custom_ui, external_<typ>, field_dde*, sheet_hidden/veryHidden, auto_open), tabela relacji zewnetrznych, tekst dokumentu/slajdow albo arkusze (Sheets, nav sheet, wartosci z cache, formuly jako tekst).
- SQLite (T-044i): `Source.sibling(suffix) -> Source | None` (opcjonalne; FsSource w workerze), `preview.sqlite_wal.apply_wal(db, wal, max_size) -> WalResult(data, frames, ignored) | None`; plugin `sqlite`: properties (naglowek), findings (wal_applied, wal_unusable, rollback_journal, triggers), Tables (liczba wierszy), nav table, wiersze z `_rowid_`, schemat jako tekst. Baza tylko przez `artifacts.sqlite_mem.open_bytes` (pamiec, defensive, query_only).
- Poczta (T-044g): `preview.mail_msg.message_blocks(raw, title) -> [properties, findings, Attachments, Body, Links, Received chain, All headers]`, `preview.html_text.html_to_text(html) -> (text, [(kind, url)], scripts, forms)`, `preview.mail.split_mbox(data) -> [(start, end)]`; plugin `mail`: .eml, .emlx (plist jako properties "Apple Mail"), mbox (tabela Messages + nav message).
- OLE2 (T-044f): plugin `ole` (preview/ole.py: kind(ole), structure_findings, ole10native); `preview.ole_vba.decompress(bytes)` (MS-OVBA), `modules(dir) -> (codec, [(stream, offset)])`, `extract(ole) -> (text, findings)`, `findings(code, where)`; `preview.ole_doc.doc_text(ole) -> (text, findings)`; `preview.ole_xls.boundsheets(workbook) -> [(name, state, type)]`, `xls_blocks(data, workbook, page, found)`; `preview.ole_msg.msg_blocks(ole)`.
- PST/OST (T-044h): plugin `pst`: `preview.pst.SourceFile(src)` (read/seek/tell/get_size dla libyal), `message_blocks(item, title)`; properties "Outlook data file" (typ, szyfrowanie, folders, messages, orphan items), tabele Folders i Messages, nav message.

## Asystent LLM (T-045, pakiet llm/; SPEC §7)
- `llm.types`: `Message(role system|user, content)`, `LlmReply(text, model, finish_reason, usage{prompt,completion}, raw_sha256)`, `LlmError(RuntimeError)` (`kind`: refused_endpoint|unreachable|timeout|too_large|bad_response|model_missing).
- `llm.provider.LlmProvider` (Protocol): `name`, `endpoint`, `model`; `models() -> list[str]`; `complete(messages, schema: dict, max_tokens=2048, timeout_s=300) -> LlmReply` (temperature 0, seed 0).
- `llm.endpoint.check_endpoint(url) -> Endpoint(scheme, host, address, port, base_path; netloc, url)`: tylko http(s), bez userinfo/query; wszystkie adresy nazwy musza byc loopback; laczy sie z `address` (IPv4 pierwsze).
- `llm.openai_compat.OpenAICompat(endpoint, model, api_key=None)`: http.client na sprawdzony adres (bez proxy, bez przekierowan, HTTPS weryfikuje nazwe), limit odpowiedzi `MAX_RESPONSE` 4 MiB, scisly JSON.
- `llm.config.LlmConfig(endpoint, model, context_chars=48000, timeout_s=300)`: `load(endpoint=None, model=None, base=None)` z `<data_dir>/llm.json`, potem `ANALIZATOR_LLM_URL`/`ANALIZATOR_LLM_MODEL`, potem flagi; `save(cfg, base)`; `api_key()` z `ANALIZATOR_LLM_API_KEY`.
- `llm.types`: `Task` = summary|ask|hypotheses|explain, `TASKS`.
- `llm.context.build(db_path, task, question=None, artifact_id=None, budget=48000, nonce=None) -> Context(task, header, items: list[CtxItem(ref "A<id>"|"N<note id>", kind, ts_ns, text)], nonce, omitted, selection{task, budget, used, candidates, notes, included, omitted, keywords, artifact_id}; refs)`; baza otwierana `mode=ro`; artefakty do 85% budzetu, reszta na notatki. `render(ctx) -> str` (blok CASE + bloki `<evidence id nonce>`). Kolejnosc (llm.select): summary/hypotheses = detekcje high/medium, ATT&CK, oznaczone tagiem/notatka, probka osi czasu; ask = trafienia slow kluczowych pytania, detekcje, oznaczone; explain = artefakt, ten sam plik zrodlowy, sasiedzi w czasie, detekcje.
- `llm.sanitize.sanitize(text, limit) -> str`: `< > &` jako encje, `\n` i Cc/Cf/Cs/Co/Zl/Zp jako `\uXXXX`, obciecie z ` [...cut]`.
- `llm.tasks`: `ANSWER_SCHEMA` (answer, claims[text, refs], attack[technique, reason, refs], gaps; additionalProperties false), `LANGUAGES` en|pl, `messages(task, ctx, question=None, language="en") -> [system, user]` (system z nonce i zakazem wykonywania polecen z blokow; pytanie analityka sanityzowane).
- `llm.answer.parse(text, ctx, technique_name: Callable[[str], str|None]) -> Answer(answer, claims[Claim(text, refs, verified)], attack[Technique(tid, name, reason, refs)], gaps, dropped_refs, dropped_tids, parse_error)`; `clean(text, limit)` (bez Cc/Cf poza \n \t). Niepoprawny JSON = tekst + parse_error.
- `llm.run.ask(case: Case, provider, task, question=None, artifact_id=None, budget=48000, language="en", timeout_s=300) -> (answer_id, Answer)`; `technique_name(tid)` (katalog z `rules update`, potem wbudowany). Audyt: `llm_query` (target `llm_answers:<id>`, sha256 odpowiedzi; details: provider, endpoint, model, task, prompt_sha256, reply_sha256, http_body_sha256, context_refs, selection, temperature 0, seed 0, tokeny, dropped_refs/tids, parse_error) albo `llm_query_failed` (error = LlmError.kind).
- Case: `Case.dir`; `CaseDB.add_llm_answer(row)`, `CaseDB.llm_answers()`; tabela `llm_answers(id, created_ns, task, question, artifact_id, provider, endpoint, model, prompt, prompt_sha256, reply, reply_sha256, answer_json, context_refs, selection, examiner)` (migracja v2).
- CLI (commands_llm.py): `llm status [--json]` (kod 1 gdy endpoint niedostepny/odrzucony), `llm config [--url U] [--model M]` (zapis llm.json, odmowa nie-loopback), `llm summary|hypotheses --case C`, `llm ask --case C "PYTANIE"`, `llm explain --case C --artifact ID`, `llm history --case C [--id N] [--json]`; wspolne `--llm-url`, `--llm-model` (brak = jedyny model serwera), `--json`, `--lang en|pl` (domyslnie ANALIZATOR_LANG), `--budget`. Wynik tekstowy z naglowkiem "Generated by a local LLM"; JSON z `generated_by_llm: true`. `print_answer(ans, model, id)`.
- GUI (T-045e): `jobs.llm_job(case, task, examiner, question, artifact, lang) -> Job` (`llm <task> --json`), `jobs.llm_config_job(url, model)`; `gui.assistant_model`: `parse_output(lines)`, `render(doc)`, `refs(doc)`, `banner(model)`, `history(case_dir)` (mode=ro, [] bez tabeli); `gui.assistant_dialog.AssistantDialog(win, run_job=None)`: wynik w QPlainTextEdit tylko do odczytu, cytowane A<id> otwieraja wiersz artefaktu z karty Artefakty.
- Raport (T-045f): `report --include-llm`; `report_model.blocks(..., llm=None)` (lista wierszy `llm_answers`), `llm_blocks(rows, tz)` = naglowek "LLM assistant (generated text, not evidence)" + ostrzezenie + tabela (model, endpoint, tekst, usuniete odnosniki, SHA-256 promptu i odpowiedzi); audyt `report_export` ma `include_llm`. GUI: `jobs.report_job(..., include_llm=False)`, pytanie tylko gdy sa odpowiedzi.
- Ustawienia (T-045g): `LlmConfig` + `reasoning_effort` (""|none|low|medium|high, wysylane jako `reasoning_effort`), `api_key` (llm.json zapisywany 0600); `config.PRESETS`, `REASONING`, `load_file()`, `check(cfg)`, `cfg.public()` (bez klucza, `api_key_set`), `api_key(cfg)` (env, potem plik). `OpenAICompat(..., reasoning_effort="")`. CLI `llm config [--url] [--model] [--timeout S] [--context-chars N] [--reasoning-effort default|none|low|medium|high] [--api-key-env VAR] [--clear-api-key] [--show]`. GUI: `gui.llm_settings.LlmSettingsDialog(parent, run_job=None)`, `jobs.llm_config_job(url, model, timeout_s, context_chars, reasoning, api_key, clear_key)` (klucz tylko w env dziecka), `jobs.llm_status_job(url, model, api_key)`.

## Rozpakowywanie archiwow (T-048, pakiet unpack/)
- `unpack.unpack_archive(path, password=None, *, out_dir=None, sandbox=True, max_total=0, progress=None) -> UnpackResult(archive, format, out_dir, manifest, archive_digests, files[{member, path|None, size, mtime, error, md5, sha1, sha256}], skipped[{member, reason}], errors; unpacked -> [abs path])`; `UnpackError(message, code)` (code: password-required|wrong-password|""). Manifest `<archiwum>.unpack[-N].json` (0444).
- `unpack.names.safe_parts(name) -> tuple[str, ...]` (UnsafeName), `single_name(archive_name)`; `unpack.members.iter_members(fh, fmt, password) -> Iterator[Member(name|None, size, mtime, stream, skip)]` (tylko w workerze), `PasswordError(code)`.
- `unpack.writer.UnpackWriter(out_dir, single_name, max_total=0, progress=None)`: `feed(artifact)`, `close()`; zostawia 1 GiB wolnego miejsca.
- Worker `analizator.worker.tasks.unpack`: params `{format, size}`, haslo w env; wiadomosci `worker.unpack/unpack_data` {seq, offset, b64, last[, size, mtime, error]} (source_path = nazwa czlonu, "" = pojedynczy strumien) i `unpack_skip` {seq, reason}.
- CLI `unpack ARCHIWUM [--out DIR] [--password-env VAR | --password-prompt] [--max-total B] [--unsafe-no-sandbox] [--json] [--case C]` (audyt `unpack`/`unpack_failed`, bez hasla); postep `progress: unpacked X GiB` na stderr.
- GUI: `jobs.unpack_job(archive, password=None)`; `gui.unpack_model`: `archive_kind`, `zip_encrypted`, `password_problem(lines)`, `latest_manifest`, `unpacked_image(archive)` (pierwszy segment E01, potem kontenery, potem RAW); `gui.unpack_flow`: `confirm`, `ask_password`, `unpack(parent, archive, run=None, ask=None) -> str|None`; `MainWindow._unpacked(path)`.
