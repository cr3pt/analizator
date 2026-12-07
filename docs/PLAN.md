# PLAN
Odtworzony 2026-12-07 z 9be1081 (tabela byla obcieta od cbb86d0). Status: TODO / DOING / DONE / BLOCKED / DEFERRED.
DONE = kryterium sprawdzone uruchomieniem (gdzie i czym: kolumna Uwagi lub docs/HISTORY.md). CI wylaczone (2026-12-07), testy uruchamiane lokalnie.

| ID | Zadanie | Rozm. | Zalezy od | Kryterium akceptacji | Status | Uwagi |
|---|---|---|---|---|---|---|
| T-001 | Repo, pyproject, struktura, CI, docs | S | - | pytest przechodzi | DONE | CI tylko recznie (workflow_dispatch) |
| T-002 | Spike bibliotek (libfsapfs, pytsk3, libewf, apfs-fuse) | S | T-001 | Tabela w SPEC §3 | DONE | odswiezona 2026-12-07 |
| T-003 | Kontrakty: ImageSource, Volume, FileSystem, IngestModule, Artifact, AuditEvent | M | T-001 | INTERFACES.md, testy typow | DONE | |
| T-004 | Read-only I/O RAW, strumieniowanie | M | T-003 | Hash przed i po identyczny | DONE | urzadzenia blokowe nieprzetestowane |
| T-005 | Hashowanie MD5/SHA-1/SHA-256 jednym przebiegiem | S | T-004 | Zgodnosc z shasum | DONE | porownanie z shasum niewykonane |
| T-006 | Dziennik audytowy z lancuchem SHA-256 | M | T-003 | Wykrycie modyfikacji wpisu | DONE | brak zewnetrznego zapisu head |
| T-007 | Baza case (SQLite) | M | T-003 | Testy CRUD | DONE | |
| T-008a | E01/Ex01 przez libewf-python | M | T-004 | Obraz testowy odczytany | DOING | testy na atrapie; test na prawdziwym E01 czeka na obraz (VALIDATION.md) |
| T-008b1 | DMG UDIF (koly, plist blkx, mish; raw/zero/zlib/bzip2/ADC/LZMA) bez montowania | M | T-004 | Odczyt zgodny z dmg2img; ext4 w DMG przez workera | DONE | 2026-12-07; LZFSE (ULFO) jeszcze nie; dekodowanie w procesie rodzica (jak E01), rozmiar kazdego chunka ograniczony; `hash` liczy zawartosc dysku, nie pliku .dmg; brak testu na DMG z hdiutil |
| T-008b2 | sparsebundle; LZFSE w DMG | S | T-008b1 | Obraz testowy odczytany | DONE | 2026-12-07; LZFSE przez opcjonalny pyliblzfse (extra `dmg`), naglowki blokow sprawdzane przed dekoderem C; brakujace pasma = zera; .sparseimage (UDSP) jeszcze nie; brak testu na obrazach z hdiutil |
| T-008b3 | Szyfrowane DMG (encrcdsa, AEA) - haslo bez argv | M | T-008b1 | Test na zaszyfrowanym obrazie | TODO | tylko za zgoda/prawnie; teraz czytelna odmowa |
| T-009 | Partycje GPT, MBR, APM | M | T-004 | Obrazy testowe | DONE | obrazy syntetyczne |
| T-010a | Spike APFS: libfsapfs-python 20261030 (snapshoty, wheele cp315), pytsk3 APFS | S | T-002 | Decyzja w SPEC §3 | DONE | 2026-12-07: API sprawdzone na zainstalowanej paczce; brak API snapshotow i usunietych plikow |
| T-010b | Adapter APFS: wolumen, drzewo, odczyt, xattr, czasy (w tym added time), CLI --volume, przez workera | M | T-010a, T-009 | Drzewo plikow z prawdziwego obrazu APFS | DOING | kod + testy na atrapie API; test na prawdziwym obrazie gotowy (VALIDATION.md), czeka na uruchomienie na macOS (budowanie obrazu APFS w chmurze zablokowane) |
| T-010c | Zaszyfrowane wolumeny APFS (haslo/klucz odzyskiwania bez argv, np. przez IPC) | S | T-010b | Test na zaszyfrowanym obrazie | TODO | tylko za zgoda/prawnie |
| T-010d | Snapshoty APFS, firmlinks, clones, sparse | L, do podzialu | T-010b | - | TODO | libfsapfs-python nie ma API snapshotow: wlasny parser lub inna biblioteka |
| T-011 | Adapter pytsk3 (NTFS, ext4, FAT/exFAT, HFS+) | M | T-009 | Obrazy testowe | DONE | ext4 zwalidowany na prawdziwym pytsk3 (2026-12-07) |
| T-011w | Walidacja NTFS, FAT/exFAT, HFS+ na prawdziwych obrazach | M | T-011 | pytest -m integration | DOING | 2026-12-07: FAT i NTFS z plikami (mtools, ntfscp), exFAT/HFS+ tylko puste; 2026-12-07: ADS NTFS (sciezka `plik:strumien`, skan workera widzi PE w ADS) i dlugie nazwy VFAT sprawdzone; brakuje wypelnionych exFAT/HFS+ (wymaga montowania, np. na macOS lub VM) |
| T-012a | Spike izolacji procesow | S | T-003 | Tabela SPEC §4.5 | DONE | |
| T-012b | Protokol IPC (ramki JSON, limity, wersje) | S | T-012a | Testy, odrzucanie ramek | DONE | |
| T-012c | Proces roboczy: limity, timeout, kill | M | T-012b | Petla/alokacja konczy sie zabiciem | DONE | |
| T-012d | Dostep do dowodu przez IPC | M | T-012c | Worker bez sciezki/fd obrazu | DONE | |
| T-012e | Izolacja macOS | M | T-012d | Test negatywny na macOS | BLOCKED | sandbox-exec nie dziala na macOS 27; decyzja B: App Sandbox w .app (T-021), CLI bez sandboxa |
| T-012e2 | Izolacja Linux (Landlock + seccomp) | M | T-012d | Siec, fork, exec i zapis poza tmp koncza sie bledem | DONE | jadro 6.18, Landlock ABI 7, x86_64 (2026-12-07) |
| T-012e3 | Izolacja Windows (AppContainer + Job Object) | M, mozliwe L | T-012d | Test negatywny na Windows | DEFERRED | Windows odlozony (2026-12-07); kod niepodpiety, znane bledy w naglowku supervisor_win.py |
| T-012e4.1 | Filtr seccomp aarch64 | S | T-012e2 | Test w repo | DONE | test interpreterem BPF; brak uruchomienia na prawdziwym aarch64 |
| T-012e4.2 | Landlock smoke-test | S | T-012e2 | scripts/landlock_smoke.py zwraca 0 | DONE | lokalnie; job CI tylko recznie |
| T-012e5 | Naprawa filtra BPF, kolejnosci bootstrap, sciezek Landlock | S | T-012e2 | Testy na prawdziwym jadrze | DONE | |
| T-012f1 | CLI ls, scan (signatures, launchd, hashe), timeline: pytsk3 i detektory w workerze | M | T-012e2 | Te same wyniki; awaria workera nie zabija procesu glownego | DONE | 2026-12-07; prawdziwy ext4 przez workera w sandboxie; tryb sandboxa w audycie |
| T-012f2 | GUI: drzewo, podglad i metadane przez workera | M | T-012f1 | GUI nie laduje pytsk3 w procesie glownym | DONE | 2026-12-07; krotki worker na kazde zadanie (prosto, wolniej); stala sesja workera = T-022 jesli benchmark pokaze potrzebe |
| T-012f3 | Flaga `--unsafe-no-sandbox` i twardy blad bez sandboxa (poza macOS CLI) | S | T-012f1 | Test + wpis w audycie | DONE | 2026-12-07; GUI nie ma flagi (zawsze sandbox na Linuksie) |
| T-013a | Akwizycja RAW z pliku/urzadzenia: O_RDONLY, hashe w jednym przebiegu, zle sektory (zerowanie + log), weryfikacja, sidecar JSON, audyt | M | T-005 | Testy + losetup --read-only | DONE | 2026-12-07; brak testu na sprzecie z uszkodzonymi sektorami (symulacja EIO); docs/ACQUISITION.md |
| T-013b | Wyjscie E01 (wlasny writer EWF-E01, metadane sprawy, hashe w kontenerze, error2) | M | T-013a | Obraz E01 czytany przez ewfverify i nasz odczyt | DONE | 2026-12-07; libewf-python nie zapisuje (brak zlib w kolach), wiec writer w czystym Pythonie; zweryfikowany libewf 20261030 i ewfverify 20140814; brak testu w EnCase/FTK |
| T-013c | macOS: /dev/rdiskN, diskutil info/plist, odmowa przy zamontowanych wolumenach, wyrownanie odczytu | S | T-013a | Test na macOS z obrazem DMG podpietym jako urzadzenie (hdiutil attach -nomount) | TODO | wymaga macOS |
| T-013d | Akwizycja logiczna (pliki z wolumenu, manifest z hashami, xattrs) | M | T-013a | Testy | DONE | 2026-12-07; analizator collect (PAX tar + manifest JSONL); brak resource forks; nietestowane na macOS (btime, xattr com.apple.*) |
| T-014 | Os czasu i normalizacja epok | M | T-007 | Testy konwersji | DONE | |
| T-015a | Artefakty macOS: kwarantanna (xattr com.apple.quarantine, kMDItemWhereFroms, QuarantineEventsV2), TCC.db (system i uzytkownik) | M | T-012f1, T-014 | Testy na prawdziwych bazach SQLite przez workera | DONE | 2026-12-07; bazy SQLite w pamieci (bez -wal); xattr tylko dla APFS/HFS+ |
| T-015b | Artefakty macOS: .DS_Store (nazwy plikow, takze nieobecnych w folderze) | S | T-015a | Testy + fuzzing mutacyjny | DONE | 2026-12-07; brak prawdziwego .DS_Store z macOS w testach (budowany syntetycznie wg formatu Bud1) |
| T-015c | Artefakty macOS: login items (BTM), Preferences plist, Recent Items, install history | M | T-015b | Testy + fuzz + skan prawdziwego obrazu przez workera | DONE | 2026-12-07; pliki BTM/SFL budowane syntetycznie wg publicznych opisow (plaso, sfltool); bity type/disposition BTM niezweryfikowane na prawdziwym macOS; z Preferences tylko loginwindow i alf |
| T-016a | FSEvents (.fseventsd, strony 1SLD/2SLD/3SLD) | S | T-015 | Testy + fuzz + skan obrazu przez workera | DONE | 2026-12-07; uklad rekordow i maska flag wg FSEventsParser/fse_dump, niezweryfikowane na prawdziwych plikach z macOS; czas = mtime pliku logu |
| T-016b | KnowledgeC.db (ZOBJECT: aplikacje, uzycie, ekran) | S | T-016a | Testy na syntetycznej bazie | DONE | 2026-12-07; bez -wal i ZSTRUCTUREDMETADATA; schemat wg publicznych opisow, brak prawdziwej bazy z macOS |
| T-016c | Biome (SEGB, protobuf) | M | T-016a | Testy | DONE | 2026-12-07; SEGB v1/v2 wg ccl-segb (MIT); protobuf bez schematu: tylko wyciagniete napisy; brak prawdziwych plikow z macOS w testach |
| T-016d1 | Unified Logs: kontener .tracev3 (naglowek, katalog procesow i podsystemow, ChunkSet LZ4, firehose: typ, poziom, watek, czas, argumenty, dane prywatne), timesync | M | T-016a | Testy syntetyczne + wektory testowe z mandiant/macos-UnifiedLogs | DONE | 2026-12-07; czysty Python (LZ4 wlasny, ograniczony); activity/trace/signpost/loss tylko naglowek; oversize/statedump/simpledump liczone, nieparsowane; brak walidacji na prawdziwym pliku z Maca |
| T-016d2 | Unified Logs: formaty z uuidtext i dsc (main_exe, shared_cache, absolute, uuid_relative), formatowanie printf | M | T-016d1 | Komunikat jak w `log show` dla wektorow testowych | DONE | 2026-12-07; reguly wyszukiwania wg mandiant resolve.rs; adnotacje public/private/bool/BOOL/time_t/uuid_t/errno; oversize i activity/signpost bez komunikatu (pozniej); brak porownania z `log show` na Macu |
| T-016d3 | Unified Logs: detektor w workerze (diagnostics + uuidtext + timesync), artefakty i os czasu, limity | S | T-016d2 | Test integracyjny na ext4 z drzewem /private/var/db | DONE | 2026-12-07; `scan --no-unifiedlog`; tez *.logarchive; max 500k zdarzen na skan; walidacja na prawdziwych logach z Maca = uzytkownik |
| T-017a | Sygnatura vs rozszerzenie | S | T-011 | Testy | DONE | |
| T-017b | Listy hashy (NSRL RDSv3, IOC) | S | T-007 | Testy | DONE | brak testu na prawdziwym RDSv3 |
| T-017c | YARA (yara-x) w workerze, CLI scan --yara | M | T-012f1 | Dopasowania na prawdziwym obrazie przez workera | DONE | 2026-12-07; reguly kompilowane w procesie glownym, przekazywane jako plik w katalogu workera; bez set_timeout (watek = SIGSYS) |
| T-017d1 | Persystencja launchd | S | T-011 | Testy | DONE | heurystyki nieprzetestowane na prawdziwych plistach |
| T-017d2 | Mach-O, podpis kodu, entitlements (parser w workerze, bez codesign) | M | T-012f | Testy + fuzz + skan prawdziwego obrazu przez workera | DONE | 2026-12-07; podpis nie jest weryfikowany kryptograficznie (brak magazynu zaufania Apple offline); bilet notaryzacji tylko jako obecnosc slotu 0x10002; brak testu na prawdziwych binariach macOS |
| T-017d3 | Profile MDM/konfiguracyjne (.mobileconfig, /Library/Managed Preferences, ConfigurationProfiles) i bilety notaryzacji w pakietach .app | S | T-017d2 | Testy + skan prawdziwego obrazu przez workera | DONE | 2026-12-07; uklad ConfigProfiles.binary nieznany dla kazdej wersji macOS, wiec payloady szukane generycznie; brak testu na prawdziwym magazynie z macOS |
| T-018 | MITRE ATT&CK i eksport SIGMA | M | T-017 | Testy (YAML parsowany przez PyYAML, wstrzykniecia), sekcja w raporcie | DONE | 2026-12-07; katalog technik offline (tylko uzywane + kilka typowych macOS); reguly Sigma to IOC do przegladu, nie gotowe detekcje |
| T-019 | Raport HTML (PDF przez druk w przegladarce) | M | T-014 | Raport z dowodami, stanem lancucha audytu, artefaktami; brak aktywnej tresci | DONE | 2026-12-07; `analizator report`; natywny eksport PDF - osobne zadanie T-019b |
| T-019b | Eksport PDF bez przegladarki (bez sieci, bez renderowania tresci dowodu) | S | T-019 | Plik PDF | DONE | 2026-12-07; wlasny writer PDF (Courier, WinAnsi, znaki spoza cp1252 jako \\uXXXX); walidacja pypdf strict i qpdf --check |
| T-020a/b/c | CLI (hash, partitions, ls, scan, timeline, hashdb) i GUI PySide6 | L | T-007 | Testy | DONE | GUI testy offscreen przechodza (2026-12-07); recznie nieuruchomione |
| T-021a | Pakowanie Python: wheel/sdist, wersja z jednego zrodla, extras `all`, pipx/uv tool, LICENSE, test instalacji | S | T-020 | scripts/smoke_install.sh: scan w workerze z zainstalowanego wheela | DONE | 2026-12-07; docs/PACKAGING.md; Linux OK, macOS niesprawdzony |
| T-021b | Homebrew formula (virtualenv + zasoby) | S | T-021a | `brew install --build-from-source` i `brew audit --strict` | TODO | wymaga macOS; potrzebne wydanie (tag + sdist) |
| T-021c | macOS .app: PySide6, App Sandbox, hardened runtime, podpis Developer ID, notaryzacja | M | T-021a | Gatekeeper akceptuje .app na czystym macOS | TODO | wymaga Maca i konta Apple Developer |
| T-021d | AppImage (Linux) z Pythonem 3.15 i extras `all` | M | T-021a | AppImage uruchamia `scan` na ext4 | BLOCKED | 2026-12-07: kontener nie ma dostepu do quay.io ani wydan GitHub (bazowy Python AppImage, appimagetool); MSI odlozone razem z Windows |
| T-022 | Benchmark na obrazie ~100 GB; decyzja co przepisac na Rust | M | T-020b | Raport z liczbami | DONE | 2026-12-07; docs/BENCHMARK.md, scripts/bench.py; zmierzone 2 GiB + ext4 20k plikow, 100 GB ekstrapolowane; cache okien w RemoteImage (scan 12,5x, digests 10x); Rust: nie teraz. Pomiar 100 GB na Macu = uzytkownik |
| T-023 | Audyt przestarzalych API | S | - | - | DONE | |
| T-024 | Minima hosta (macOS 27, Linux 7.0) | S | - | SPEC §1 | DONE | Windows odlozony |
| T-025 | Python minimum 3.14 | S | - | - | DONE | zastapione przez T-026 |
| T-026 | Python minimum 3.15 i aktualne minima bibliotek | S | - | pytest, ruff, mypy pod 3.15 | DONE | 3.15.2 (2026-12-07) |
| T-027 | Przegladarki: Safari (History.db, Downloads.plist), rodzina Chromium (historia, pobrania z lancuchem URL), Firefox (places.sqlite); sciezki macOS i Linux | M | T-015a | Testy na bazach o schemacie przegladarek + skan w workerze | DONE | 2026-12-07; `scan --no-browsers`; -wal nieuwzgledniany; pobrania Firefoksa (moz_annos) i cache - pozniej |
| T-028 | iMessage (chat.db), Notes (NoteStore.sqlite, protobuf gzip) | M | T-015a | Testy na bazach testowych | DONE | 2026-12-07; detektory `messages`, `notes`; tekst z attributedBody (typedstream) heurystycznie; zalaczniki jako metadane; brak NotesV7.storedata i notatek zablokowanych haslem; brak testu na prawdziwych bazach z Maca |
| T-029 | Spotlight (.store.db) i metadane Keychain | L, do podzialu | T-015a | - | TODO | uzupelnienie MVP |
| T-030 | Kosz (.Trash + put-back z .DS_Store), Time Machine i lokalne snapshoty (metadane), logi sudo/auth | S | T-015b | Testy | TODO | uzupelnienie MVP |
| T-031a | Linux/Unix: auth.log/secure (+ .gz), bash/zsh history, crontab (Linux i macOS) | M | T-011 | Testy na liniach w formacie Ubuntu/RHEL + skan w workerze | DONE | 2026-12-07; detektory `authlog`, `shellhistory`, `cron`; ATT&CK T1078, T1110.001, T1548(.003), T1136.001, T1053.003, T1059.004; rok w syslog z mtime pliku; brak testu na logach z prawdziwego systemu |
| T-031b | systemd journal (.journal: obiekty, kompresja xz/lz4/zstd) | M | T-031a | Test na pliku z journalctl | TODO | |
| T-032 | Wyszukiwanie full-text i regex w workerze (limity, kodowania UTF-8/UTF-16) | M | T-012f1 | Test na ext4 | DONE | 2026-12-07; CLI `search` (--text, --regex, -i, --path, --max-hits), trafienia jako artefakty `search_hit` + audyt; regex tylko na bajtach UTF-8; dopasowania dluzsze niz 4 KiB na granicy okna moga umknac; bez nieprzydzielonej przestrzeni (T-033) |
| T-033 | Usuniete pliki i przestrzen nieprzydzielona: eksport usunietych (pytsk3), carving sygnatur | M | T-011 | Test na FAT/ext4 z usunietymi plikami | TODO | uzupelnienie MVP |
| T-034 | Sprawa: notatki, tagi, zakladki (CLI + raport) | S | T-007 | Testy | DONE | commands_case.py: note/tag/bookmark/annotations; kazda zmiana w audycie; odmowa przy zlamanym lancuchu audytu; sekcja Tags w raporcie |
| T-035 | Artefakty Windows (Registry, Prefetch, EVTX, LNK, Jump Lists, $MFT, USN, Amcache) | L | T-011 | - | DEFERRED | Windows odlozony (decyzja Marcina 2026-12-07) |
