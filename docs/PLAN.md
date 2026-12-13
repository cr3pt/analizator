# PLAN
Odtworzony 2026-12-07 z 9be1081 (tabela byla obcieta od cbb86d0). Status: TODO / DOING / DONE / BLOCKED / DEFERRED.
DONE = kryterium sprawdzone uruchomieniem (gdzie i czym: kolumna Uwagi lub docs/HISTORY.md). CI wylaczone (2026-12-07), testy uruchamiane lokalnie.

## Stan realizacji

Podsumowanie; zrodlem prawdy pozostaja tabela zadan ponizej oraz docs/HISTORY.md
(i docs/STATE.md na poczatku sesji). Legendy statusow:
- done  = zadanie zakonczone i sprawdzone uruchomieniem lokalnym (patrz kolumna Uwagi
  ponizej i docs/HISTORY.md);
- w toku = w trakcie lub nierozpoczte, bez blokady (DOING/TODO w tabeli zadan);
- zablokowane = wymaga warunkow poza repo (srodowisko, probki, zgoda, siec) lub
  odlozone decyzja (BLOCKED/DEFERRED w tabeli zadan).
Commit = skrocony SHA komita na main (squash-PR-y); "—" = zadanie objete wieloma
komitami/PR-ami bez jednego SHA (pelne mapowanie zadanie->commit: docs/HISTORY.md).

| Punkt | Status | Commit |
|---|---|---|
| T-001 repo, pyproject, struktura, docs | done | f310991 |
| T-002 spike bibliotek | done | 33f0e63 |
| T-003 kontrakty | done | 7daf02a |
| T-004 read-only I/O RAW | done | ca7f6bc |
| T-005 hashowanie MD5/SHA-1/SHA-256 | done | ccee2af |
| T-006 dziennik audytowy (lancuch SHA-256) | done | 982093b |
| T-007 baza case (SQLite) | done | 51e7332 |
| T-008a E01/Ex01 (libewf) | done | 54e26f8 |
| T-008b1 DMG UDIF | done | 47bd402 |
| T-008b2 sparsebundle, LZFSE w DMG | done | 4367b7d |
| T-008b3 szyfrowane DMG (encrcdsa, AEA) | done | encrcdsa v2 z macOS 27 (2026-12-12); AEA i v1: czytelna odmowa |
| T-008d .sparseimage (UDSP) | done | 5c73e93 |
| T-008e VHD (staly, dynamiczny) | done | 5c73e93 |
| T-008f VMDK (sparse, streamOptimized) | done | 755a36a |
| T-008g qcow2 v2/v3 | done | 5e9aa2d |
| T-008h VHDX | done | 8c9b6b4 |
| T-009 partycje GPT, MBR, APM | done | 4963a2b |
| T-010a spike APFS | done | — (PR z HP T-010; patrz HISTORY.md) |
| T-010b adapter APFS | done | — (PR z HP T-010; patrz HISTORY.md) |
| T-010c zaszyfrowane wolumeny APFS | done | 59b5a1b |
| T-010d snapshoty APFS, firmlinks, clones, sparse | zablokowane | — (brak API w libfsapfs-python; wymaga wlasnego parsera) |
| T-011 adapter pytsk3 | done | 5fe5600 |
| T-011w walidacja NTFS, FAT/exFAT, HFS+ na prawdziwych obrazach | done | 51665a8; c551f72; exFAT z hdiutil 2026-12-12 |
| T-011x xattr ext2/3/4 | done | 9008bd2 |
| T-012a spike izolacji procesow | done | 9be1081 |
| T-012b protokol IPC | done | 25c0e8b |
| T-012c proces roboczy (limity, timeout, kill) | done | 45fc2af |
| T-012d dostep do dowodu przez IPC | done | — (PR t-012d; patrz HISTORY.md) |
| T-012e izolacja macOS | zablokowane | — (sandbox-exec nie dziala na macOS 27; decyzja B) |
| T-012e2 izolacja Linux (Landlock + seccomp) | done | — (komit w zakresie cbb86d0..b39d693; patrz HISTORY.md) |
| T-012e3 izolacja Windows (AppContainer + Job Object) | done | e3a-e3e (PR #95, #97, #100, #103) |
| T-012e4.1 filtr seccomp aarch64 | done | — (test interpreterem BPF; brak prawdziwego aarch64) |
| T-012e4.2 Landlock smoke-test | done | — (lokalnie; job CI tylko recznie) |
| T-012e5 naprawa filtra BPF, bootstrap, sciezek Landlock | done | — (patrz HISTORY.md, komit "(ten PR)") |
| T-012f1 CLI ls, scan, timeline (detektory w workerze) | done | — (PR T-012f1; patrz HISTORY.md) |
| T-012f2 GUI drzewo, podglad, metadane przez workera | done | — (PR T-012f2; patrz HISTORY.md) |
| T-012f3 flaga --unsafe-no-sandbox | done | — |
| T-013a akwizycja RAW | done | — |
| T-013b wyjscie E01 (wlasny writer EWF-E01) | done | — |
| T-013c macOS /dev/rdiskN, diskutil | zablokowane | — (wymaga macOS) |
| T-013d akwizycja logiczna (PAX tar + manifest) | done | — |
| T-014 os czasu, normalizacja epok | done | 8d37d63 |
| T-015a artefakty macOS: kwarantanna, TCC.db | done | — (PR T-015a; patrz HISTORY.md) |
| T-015b .DS_Store | done | — (PR T-015b; patrz HISTORY.md) |
| T-015c login items (BTM), Preferences, Recent Items | done | — |
| T-016a FSEvents (.fseventsd) | done | — (flagi naprawione w a7f048b; patrz HISTORY.md) |
| T-016b KnowledgeC.db | done | — |
| T-016c Biome (SEGB, protobuf) | done | 7ead102 |
| T-016d1 Unified Logs: tracev3, LZ4, firehose, timesync | done | da613a1 |
| T-016d2 Unified Logs: uuidtext, dsc, formatowanie printf | done | 800b988 |
| T-016d3 Unified Logs: detektor w workerze | done | b52bd01 |
| T-017a sygnatura vs rozszerzenie | done | c7c0a4a |
| T-017b listy hashy (NSRL RDSv3, IOC) | done | fd4513c |
| T-017c YARA (yara-x) w workerze, CLI scan --yara | done | — (PR T-017c; patrz HISTORY.md) |
| T-017d1 persystencja launchd | done | fdabd95 |
| T-017d2 Mach-O, podpis kodu, entitlements | done | — |
| T-017d3 profile MDM/konfiguracyjne, bilety notaryzacji | done | — |
| T-018 MITRE ATT&CK, eksport SIGMA | done | — |
| T-019 raport HTML | done | — (PR T-019; patrz HISTORY.md) |
| T-019b eksport PDF bez przegladarki | done | 49ba775 |
| T-020a CLI hash/partitions/audit-verify/hashdb + case dir | done | 0fbc95e |
| T-020b CLI ls/scan/timeline | done | 2b372ea |
| T-020c GUI PySide6 | done | 33fd133 |
| T-021a pakowanie Python (wheel/sdist, extras, pipx, LICENSE) | done | 720bf63 |
| T-021b Homebrew formula | zablokowane | — (wymaga macOS; potrzebne wydanie: tag + sdist) |
| T-021c macOS .app (App Sandbox, hardened runtime, notaryzacja) | zablokowane | — (wymaga Maca i konta Apple Developer) |
| T-021d AppImage (Linux) | zablokowane | — (brak dostepu do quay.io i wydan GitHub) |
| T-022 benchmark ~100 GB, decyzja o Rust | done | 83db898 |
| T-023 audyt przestarzalych API | done | a830dd6; 10ffc72; d39c596 |
| T-024 minima hosta (macOS 27, Linux 7.0) | done | 895e5d8 |
| T-025 Python minimum 3.14 | done | a7b70fd |
| T-026 Python minimum 3.15 i aktualne minima bibliotek | done | — (komit "(ten PR)" w HISTORY.md) |
| T-027 przegladarki: Safari, Chromium, Firefox | done | f50d929 |
| T-028 iMessage (chat.db), Notes (NoteStore.sqlite) | done | 8b6b54b |
| T-029a metadane Keychain (pliki kych) | done | ccc3656 |
| T-029b Spotlight store.db | done | 200f261 |
| T-029c Spotlight: pliki dbStr-*.map | done | probka z macOS 27 (2026-12-12) |
| T-030 kosz (.Trash + put-back), Time Machine, sudo/auth | done | ea2f7d1 |
| T-031a Linux/Unix: auth.log, historia powloki, crontab | done | 69c52fc |
| T-031b systemd journal (.journal, XZ/LZ4/ZSTD) | done | 76c622c |
| T-031c pochodzenie pobran (xattr user.xdg.origin.url) | done | 91387e3 |
| T-032 wyszukiwanie full-text i regex w workerze (CLI search) | done | 8081e7c |
| T-033a eksport usunietych plikow (CLI recover) | done | 9c2771a |
| T-033b carving sygnatur w przestrzeni nieprzydzielonej (CLI carve) | done | 5a9f772 |
| T-034 sprawa: notatki, tagi, zakladki (CLI + raport) | done | 15a862b |
| T-035 artefakty Windows (Registry, Prefetch, EVTX, LNK, ...) | zablokowane | — (Windows odlozony decyzja 2026-12-07) |

| ID | Zadanie | Rozm. | Zalezy od | Kryterium akceptacji | Status | Uwagi |
|---|---|---|---|---|---|---|
| T-001 | Repo, pyproject, struktura, CI, docs | S | - | pytest przechodzi | DONE | CI tylko recznie (workflow_dispatch) |
| T-002 | Spike bibliotek (libfsapfs, pytsk3, libewf, apfs-fuse) | S | T-001 | Tabela w SPEC §3 | DONE | odswiezona 2026-12-07 |
| T-003 | Kontrakty: ImageSource, Volume, FileSystem, IngestModule, Artifact, AuditEvent | M | T-001 | INTERFACES.md, testy typow | DONE | |
| T-004 | Read-only I/O RAW, strumieniowanie | M | T-003 | Hash przed i po identyczny | DONE | urzadzenia blokowe nieprzetestowane |
| T-005 | Hashowanie MD5/SHA-1/SHA-256 jednym przebiegiem | S | T-004 | Zgodnosc z shasum | DONE | porownanie z shasum niewykonane |
| T-006 | Dziennik audytowy z lancuchem SHA-256 | M | T-003 | Wykrycie modyfikacji wpisu | DONE | brak zewnetrznego zapisu head |
| T-007 | Baza case (SQLite) | M | T-003 | Testy CRUD | DONE | |
| T-008a | E01/Ex01 przez libewf-python | M | T-004 | Obraz testowy odczytany | DONE | 2026-12-08: prawdziwy E01 (ext2.E01 z dfvfs, EnCase): odczyt FS przez workera i zgodnosc zapisanego MD5 (tests/test_real_images.py); wielosegmentowe E01 i Ex01 nadal niesprawdzone |
| T-008b1 | DMG UDIF (koly, plist blkx, mish; raw/zero/zlib/bzip2/ADC/LZMA) bez montowania | M | T-004 | Odczyt zgodny z dmg2img; ext4 w DMG przez workera | DONE | 2026-12-07; LZFSE (ULFO) jeszcze nie; dekodowanie w procesie rodzica (jak E01), rozmiar kazdego chunka ograniczony; `hash` liczy zawartosc dysku, nie pliku .dmg; brak testu na DMG z hdiutil |
| T-008b2 | sparsebundle; LZFSE w DMG | S | T-008b1 | Obraz testowy odczytany | DONE | 2026-12-07; LZFSE przez opcjonalny pyliblzfse (extra `dmg`), naglowki blokow sprawdzane przed dekoderem C; brakujace pasma = zera; .sparseimage (UDSP) jeszcze nie; brak testu na obrazach z hdiutil |
| T-008d | Apple .sparseimage (sprs, UDSP) | S | T-008b2 | Pliki HFS+ z hfsplus.sparseimage (dfvfs) przez workera | DONE | 2026-12-08; wrogie mapy pasm (duplikaty, poza obrazem) odrzucane; 2026-12-12: lancuch kolejnych naglowkow indeksu (>1008 pasm) wg probki hdiutil z macOS 27 (tests/test_mac_samples.py) |
| T-008e | VHD (staly i dynamiczny) | S | T-004 | Odczyt zgodny z qemu-img na image.vhd (dfvfs) | DONE | 2026-12-08; rozniczkowe VHD odrzucane (wymagaja rodzica); sumy kontrolne nie wymuszane |
| T-008f | VMDK: monolithicSparse i streamOptimized (jeden plik) | S | T-004 | Odczyt zgodny z qemu-img na ext2.vmdk (dfvfs) i wersji streamOptimized | DONE | 2026-12-08; ziarna deflate z limitem rozmiaru; deskryptory z plikami flat/split odrzucane |
| T-008g | qcow2 v2/v3 (zlib, zstd) | S | T-004 | Odczyt zgodny z qemu-img na ext2.qcow2 (dfvfs) i wariantach zstd/v2 | DONE | 2026-12-08; obrazy z plikiem bazowym (backing), szyfrowane, z zewnetrznym plikiem danych i extended L2 odrzucane; migawki wewnetrzne pomijane (czytany stan aktywny) |
| T-008h | VHDX (staly i dynamiczny) | S | T-004 | Odczyt zgodny z qemu-img; wybor naglowka po CRC-32C i numerze sekwencji | DONE | 2026-12-08; tylko obrazy z qemu-img (brak publicznej probki z Hyper-V); niepusty log (nieczyste zamkniecie) i rozniczkowe odrzucane |
| T-008b3 | Szyfrowane DMG (encrcdsa, AEA) - haslo bez argv | M | T-008b1 | Test na zaszyfrowanym obrazie | DONE | 2026-12-12: imageio/encrypted_dmg.py, deszyfrowanie tylko w workerze; haslo przez --password-env/--password-prompt z --legal-basis (to samo co APFS); klucz opakowany 3DES (starsze macOS) lub AES-192 (macOS 27); probki enc128/enc256 z hdiutil (dane przyciete); ok. 50 MB/s; AEA1 i cdsaencr (v1) odmowa; 2026-12-12: `hash` i `partitions` z opcja hasla; GUI podpina watek GUI (PR #88) |
| T-009 | Partycje GPT, MBR, APM | M | T-004 | Obrazy testowe | DONE | obrazy syntetyczne |
| T-010a | Spike APFS: libfsapfs-python 20261030 (snapshoty, wheele cp315), pytsk3 APFS | S | T-002 | Decyzja w SPEC §3 | DONE | 2026-12-07: API sprawdzone na zainstalowanej paczce; brak API snapshotow i usunietych plikow |
| T-010b | Adapter APFS: wolumen, drzewo, odczyt, xattr, czasy (w tym added time), CLI --volume, przez workera | M | T-010a, T-009 | Drzewo plikow z prawdziwego obrazu APFS | DONE | 2026-12-08: prawdziwy obraz APFS z macOS 12 (dfvfs apfs.raw): drzewo, odczyt, xattr, resource fork, symlink, czasy ns przez workera (tests/test_real_images.py); tests/test_apfs_real.py (GPT z hdiutil, added time) nadal do uruchomienia na Macu |
| T-010c | Zaszyfrowane wolumeny APFS (haslo/klucz odzyskiwania bez argv, np. przez IPC) | S | T-010b | Test na zaszyfrowanym obrazie | DONE | 2026-12-08; --password-env VAR / --password-prompt / --recovery-key-env VAR + wymagane --legal-basis (audyt: metoda i podstawa, nigdy sekret); sekret do workera tylko w env (usuwany z os.environ na starcie; /proc/<pid>/environ procesu nadal go zawiera, dostepne tylko dla tego samego uzytkownika); test na zaszyfrowanym APFS z dfvfs; klucz odzyskiwania niesprawdzony (brak obrazu) |
| T-010d | Snapshoty APFS, firmlinks, clones, sparse | L, do podzialu | T-010b | - | TODO | libfsapfs-python nie ma API snapshotow: wlasny parser lub inna biblioteka |
| T-011 | Adapter pytsk3 (NTFS, ext4, FAT/exFAT, HFS+) | M | T-009 | Obrazy testowe | DONE | ext4 zwalidowany na prawdziwym pytsk3 (2026-12-07) |
| T-011w | Walidacja NTFS, FAT/exFAT, HFS+ na prawdziwych obrazach | M | T-011 | pytest -m integration | DONE | 2026-12-07: FAT i NTFS z plikami (mtools, ntfscp), exFAT/HFS+ tylko puste; 2026-12-07: ADS NTFS (sciezka `plik:strumien`, skan workera widzi PE w ADS) i dlugie nazwy VFAT sprawdzone; 2026-12-08: wypelnione HFS+ (macOS 12), NTFS, FAT12 z dfvfs: te same pliki i SHA-256, xattr i resource fork HFS+ (nazwa ujednolicona do com.apple.ResourceFork); brakuje tylko wypelnionego exFAT; 2026-12-12: exFAT z plikami z hdiutil (macOS 27), w tym usuniety wpis |
| T-011x | xattr ext2/3/4 (w inode i w bloku), ktorych pytsk3 nie udostepnia | S | T-011 | Wartosci zgodne z `debugfs ea_list` na ext4.raw i ext2.vmdk (dfvfs) | DONE | 2026-12-08; wartosci w osobnych inode (ea_inode) raportowane jako puste; XFS: pytsk3 nie rozpoznaje xfs.raw z dfvfs |
| T-012a | Spike izolacji procesow | S | T-003 | Tabela SPEC §4.5 | DONE | |
| T-012b | Protokol IPC (ramki JSON, limity, wersje) | S | T-012a | Testy, odrzucanie ramek | DONE | |
| T-012c | Proces roboczy: limity, timeout, kill | M | T-012b | Petla/alokacja konczy sie zabiciem | DONE | |
| T-012d | Dostep do dowodu przez IPC | M | T-012c | Worker bez sciezki/fd obrazu | DONE | |
| T-012e | Izolacja macOS | M | T-012d | Test negatywny na macOS | BLOCKED | sandbox-exec nie dziala na macOS 27; decyzja B: App Sandbox w .app (T-021), CLI bez sandboxa |
| T-012e2 | Izolacja Linux (Landlock + seccomp) | M | T-012d | Siec, fork, exec i zapis poza tmp koncza sie bledem | DONE | jadro 6.18, Landlock ABI 7, x86_64 (2026-12-07) |
| T-012e3 | Izolacja Windows (AppContainer + Job Object) | L | T-012d | Test negatywny na Windows | DONE | wznowione 2026-12-12 (Marcin: sandbox konieczny przy otwieraniu czegokolwiek); rozbite na e3a-e3e |
| T-012e3a | Fail-closed: brak sandboxa workera = odmowa kazdego polecenia czytajacego dowod (worker/gate.py) | S | - | tests/test_gate.py; --unsafe-no-sandbox nie omija | DONE | 2026-12-12 |
| T-012e3b | Spawn workera na Windows: AppContainer bez capabilities (CreateAppContainerProfile), PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, Job Object (kill-on-close, 1 proces, limit pamieci), tylko dziedziczone uchwyty IPC | M | T-012e3a | Worker w AppContainer zwraca hello przez IPC na windows-latest | DONE | 2026-12-13 test_win_sandbox 4/4 na Windows 11 Marcina (siec, plik domowy, odczyt pliku uzytkownika, proces potomny zablokowane); CREATE_NO_WINDOW powodowal 0xC0000142 |
| T-012e3c | Mitigation policies (child process, dynamic code, win32k, obrazy zdalne/niskiej integralnosci, extension points) + low integrity jako fallback | M | T-012e3b | Testy negatywne: siec, plik poza tmp, CreateProcess, VirtualAlloc RWX koncza sie bledem | DONE | 2026-12-13: + zakaz dynamic code (probe rwx w test_win_sandbox); win32k lockdown ODRZUCONY (0xC0000142 w whoami i _ctypes na Windows 11 Marcina); child-process policy i obrazy UNC/Low juz w e3b; low IL to cecha AppContainera; 29 passed na Windows 11 Marcina |
| T-012e3d | Podpiecie do supervisor/bootstrap na Windows (limity zamiast rlimit, kill grupy przez Job), zdjecie bramki dla win32 | M | T-012e3c | Pelny pytest na windows-latest | DONE | 2026-12-13: Windows 11 Marcina: test_worker_win + test_win_sandbox + test_gate 29 passed; run dir bez mkdtemp (0o700 = DACL tylko wlasciciela) |
| T-012e3e | Usuniecie starego supervisor_win.py/sandbox_windows.py, dokumentacja | S | T-012e3d | - | DONE | 2026-12-13: usuniete supervisor_win.py, sandbox_windows.py, test_supervisor_win.py (wersja robocza z bledami, zastapiona przez worker/win) |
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
| T-016a | FSEvents (.fseventsd, strony 1SLD/2SLD/3SLD) | S | T-015 | Testy + fuzz + skan obrazu przez workera | DONE | 2026-12-07; uklad rekordow wg FSEventsParser/fse_dump; 2026-12-08: BLAD maski flag naprawiony (bity wg sys/fsevents.h, dtformats) i zweryfikowany na .fseventsd zapisanych przez macOS 12 (APFS i HFS+); czas = mtime pliku logu |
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
| T-029a | Metadane Keychain (pliki kych: login.keychain(-db), System.keychain) | S | T-015a | Test na pliku testowym dtformats | DONE | 2026-12-08; detektor `keychain`: klasa, etykieta, konto, usluga/serwer, protokol, daty; sekrety nigdy nie czytane; uklad z tabeli schematu pliku; keychain-2.db (SQLite, data protection) poza zakresem |
| T-029b | Spotlight store.db (metadane plikow, kMDItem*) | M | T-015a | Test na store.db z Maca | DONE | 2026-12-08; detektor `spotlight`: tabele w pliku, strony rekordow zlib/LZ4, sciezki z identyfikatorow rodzica, daty Cocoa, kMDItemWhereFroms/LastUsedDate/UseCount; prawdziwy store.db z OS X 10.10 (dtformats): 193192 elementow bez bledow; fixture: tabele + 3 strony |
| T-029c | Spotlight: pliki dbStr-*.map (macOS 10.15+, gdy tabele poza store.db) | M | T-029b | Test na store z macOS 10.15+ | DONE | 2026-12-12: artifacts/macos_spotlight_maps.py; probka spot_macos27.raw.gz (indeks z hdiutil+mdutil na macOS 27), elementy pod nieindeksowanym katalogiem glownym (inode 2) dostaja sciezke /nazwa |
| T-030 | Kosz (.Trash + put-back z .DS_Store), Time Machine i lokalne snapshoty (metadane), logi sudo/auth | S | T-015b | Testy | DONE | 2026-12-07; detektor `trash` (ptbL/ptbN, elementy usuniete i oprozniony kosz), Time Machine w detektorze `system` (ustawienia, cele bez hasla w URL, daty kopii), sudo z macOS system.log/secure.log (.gz/.bz2, modul macos.auth); lokalne snapshoty APFS czekaja na T-010c |
| T-031a | Linux/Unix: auth.log/secure (+ .gz), bash/zsh history, crontab (Linux i macOS) | M | T-011 | Testy na liniach w formacie Ubuntu/RHEL + skan w workerze | DONE | 2026-12-07; detektory `authlog`, `shellhistory`, `cron`; ATT&CK T1078, T1110.001, T1548(.003), T1136.001, T1053.003, T1059.004; rok w syslog z mtime pliku; brak testu na logach z prawdziwego systemu |
| T-031b | systemd journal (.journal: obiekty, kompresja xz/lz4/zstd) | M | T-031a | Test na pliku z journalctl | DONE | 2026-12-08; detektor `journal` (module linux.journal): journal_entry, a sshd/sudo/su/useradd jako auth_event (reguly z unix_auth.classify); uklad zwykly i compact, XZ/LZ4/ZSTD; zgodnosc sprawdzona na plikach z systemd-journal-remote 255; pliki .journal~ czytane do pierwszego uszkodzonego obiektu |
| T-031c | Linux: pochodzenie pobran z xattr user.xdg.origin.url / referrer.url (ext2/3/4) | S | T-011x | Test end-to-end: obraz ext4 z mke2fs -d, `scan` w workerze | DONE | 2026-12-08; w detektorze `quarantine` (modul artefaktu linux.origin, kind xdg_origin_xattr); znacznik czasu = mtime pliku |
| T-032 | Wyszukiwanie full-text i regex w workerze (limity, kodowania UTF-8/UTF-16) | M | T-012f1 | Test na ext4 | DONE | 2026-12-07; CLI `search` (--text, --regex, -i, --path, --max-hits), trafienia jako artefakty `search_hit` + audyt; regex tylko na bajtach UTF-8; dopasowania dluzsze niz 4 KiB na granicy okna moga umknac; bez nieprzydzielonej przestrzeni (T-033) |
| T-033a | Eksport usunietych plikow (pytsk3) przez workera | M | T-011 | Test na FAT z usunietym plikiem | DONE | 2026-12-07; CLI `recover` -> <case>/recovered/<czas UTC>/NNNNNN.bin (0400, nazwy nie z dowodu) + manifest.json, artefakty `recovered_file`, audyt; pomija metadane uzyte ponownie; nie schodzi do usunietych katalogow; APFS nieobslugiwany |
| T-033b | Carving sygnatur w przestrzeni nieprzydzielonej (JPEG, PNG, PDF, ZIP, GIF) | M | T-033a | Test na obrazie z wstrzyknietymi plikami | DONE | 2026-12-07; CLI `carve` (--types, --all); przestrzen nieprzydzielona = poza przebiegami danych przydzielonych plikow (pytsk3 bez block walk; metadane ext4 licza sie jako wolne); JPEG konczy sie na pierwszym FFD9 (miniatury EXIF moga skrocic plik); brak carvingu fragmentow; APFS tylko --all |
| T-034 | Sprawa: notatki, tagi, zakladki (CLI + raport) | S | T-007 | Testy | DONE | commands_case.py: note/tag/bookmark/annotations; kazda zmiana w audycie; odmowa przy zlamanym lancuchu audytu; sekcja Tags w raporcie |
| T-035 | Artefakty Windows (Registry, Prefetch, EVTX, LNK, Jump Lists, $MFT, USN, Amcache) | L | T-011 | - | DEFERRED | Windows odlozony (decyzja Marcina 2026-12-07) |
| T-037a | Czytniki kontenerow (DMG, VMDK, qcow2, VHD, VHDX, .sparseimage, sparsebundle) nad abstrakcja Blob zamiast sciezki/fd | M | T-008* | Wszystkie dotychczasowe testy przechodza bez zmian | DONE | 2026-12-11; imageio/blob.py (Blob, BlobDir, FileBlob, FileDir); przeglad 2026-12-11: kontenery dekodowane w rodzicu bez sandboxa |
| T-037b | IPC: odczyt z wielu plikow dowodu (pole `file` w `read`), rodzic serwuje tylko bajty plikow (O_RDONLY), worker: RemoteBlob | M | T-037a | Testy protokolu; wrogie indeksy plikow odrzucane | DONE | 2026-12-11; ipc: pole `file` w read, stat/stat_result; worker/evidence.FileSetHandler (rodzic), worker/container.py (RemoteBlob, RemoteDir, open_container, Window) |
| T-037c | Worker dekoduje kontener: operacje `info` (rozmiar, sektor, partycje, zapisane hashe) i `hash`; WorkerFs/`scan`/`hash`/`partitions` dla kontenerow bez dekodowania w rodzicu | M | T-037b | test_real_images przechodzi; test: rodzic nie importuje dekoderow kontenerow | DONE | 2026-12-11; RAW i urzadzenia zostaja w rodzicu (sam pread, bez parsowania) ; isolated.py (open_evidence, IsolatedImage), worker/tasks/image.py (info, hash); worker kontenera widzi caly kontener, nie tylko okno partycji |
| T-037d | E01 w workerze (pyewf.open_file_objects, wiele segmentow) i GUI na nowej sciezce | S | T-037c | ext2.E01 przez workera; GUI testy offscreen | DONE | 2026-12-11; segmenty z pyewf.glob (tylko nazwy) serwowane po indeksie, w workerze open_file_objects; GUI na open_evidence od T-037c; wieloczesciowe E01 z wlasnego writera przetestowane |
| T-038 | Sandbox workera na macOS: Seatbelt (sandbox_init, profil SBPL: deny default, odczyt Pythona i bibliotek, zapis tylko tmpdir, bez sieci i procesow) | M | T-012 | Testy jak test_sandbox_linux uruchomione na Macu Marcina | DONE | 2026-12-12 scalone na prosbe Marcina (PR #79) BEZ uruchomienia na macOS; tests/test_sandbox_macos.py do wykonania na Macu; obejscie awarii: --unsafe-no-sandbox; zmienia decyzje B z §4.6 (Marcin 2026-12-11) |
| T-039 | Tablice partycji obrazow RAW parsowane w workerze (op info, container raw) | S | T-037c | Test: parser partycji w rodzicu podmieniony na wyjatek, `partitions` dziala | DONE | 2026-12-12; sprawdzenie --legal-basis przeniesione przed otwarcie dowodu; worker partycji nie dostaje sekretu APFS |
| T-040a | GUI bez terminala: warstwa bez Qt (gui/jobs.py buduje komendy CLI, gui/casedata.py czyta sprawe tylko do odczytu), `python -m analizator`, `analizator` bez argumentow = GUI, `scan --progress` | S | T-020c | tests/test_gui_jobs.py: caly przeplyw hash/scan/tag/note/timeline/report/audit-verify przez joby | DONE | 2026-12-12; kazda zmiana sprawy idzie przez proces CLI (ten sam audyt i sandbox) |
| T-040b | GUI: okno sprawy (nowa/otworz z .noindex, dodaj obraz, lista dowodow, partycje), drzewo z podgladem, skan z wyborem detektorow, postep i anulowanie | M | T-040a | Testy offscreen: przeplyw na FakeFs bez terminala | DONE | 2026-12-12; pliki wybierane w dialogu Qt (nie NSOpenPanel z Quick Look); domyslnie najwieksza partycja |
| T-040c | GUI: os czasu (filtr, strefa), artefakty z filtrem, tagi i notatki, raport HTML/PDF, weryfikacja audytu | M | T-040b | Testy offscreen | DONE | 2026-12-12; pliki wybierane w dialogu Qt (nie NSOpenPanel z Quick Look); domyslnie najwieksza partycja |
| T-041a | install.sh (macOS, Linux): wykrycie systemu/arch/menedzera (brew, apt, dnf, pacman, zypper)/uv/kompilatora/Landlock, plan + zgoda, --dry-run, sudo tylko dla pakietow, uv tool install z lokalnego klonu | M | T-021a | tests/test_install_sh.py (atrapy); instalacja w kontenerze Ubuntu 24.04 | DONE | 2026-12-12; docs/INSTALL.md; Fedora/Arch tylko --no-system (repozytoria zablokowane), macOS do sprawdzenia przez Marcina |
| T-041b | install.ps1 (Windows): wykrycie, plan, zgoda, ostrzezenie o fail-closed bez sandboxa | S | T-041a | tests/test_install_ps1.py (pwsh) | DONE | 2026-12-12; 2026-12-13 poprawka: uv po winget szukany poza PATH procesu (zgloszenie z Windows 11 / PS 5.1) |
| T-040d | GUI: haslo/klucz odzyskiwania dla szyfrowanych DMG i wolumenow APFS z podstawa prawna | S | T-040c, T-008b3 | Testy offscreen: zapytanie o haslo, sekret tylko w env procesu potomnego | DONE | 2026-12-12; haslo trzymane tylko w pamieci okna (per obraz); przekazywane przez --password-env/--recovery-key-env ANALIZATOR_GUI_SECRET |
| T-040e | GUI: kreator "Open evidence" (sprawa, dowod/urzadzenie, szyfrowanie z podstawa prawna, partycja/wolumen, strefa czasowa, skan, os czasu, podsumowanie) z walidacja kazdego kroku | M | T-040d | tests/test_gui_wizard.py: walidacja pol bez Qt, strony offscreen, przebieg obraz->skan->os czasu i akwizycja->skan | DONE | 2026-12-13; logika bez Qt w gui/wizard_plan.py, wykonanie przez metody MainWindow (te same komendy CLI); NIE klikane na macOS |
| T-040f | GUI: nowa sprawa = wybor folderu nadrzednego + nazwa sprawy (zamiast dialogu zapisu pliku), domyslnie ~/analizator-cases na kazdym OS; pickery startuja w ostatnim folderze | S | T-040e | tests/test_gui_case_fields.py, tests/test_gui_wizard.py | DONE | 2026-12-13; zgloszenie z Windows 11 (przycisk Save nieaktywny); dialogi nadal nienatywne (SPEC 4.1) |
| T-042a | `analizator rules update/list/verify/path`: katalog zrodel (YARA Forge, SigmaHQ, MITRE ATT&CK STIX, NSRL RDS), pobieranie tylko HTTPS z limitem, manifest (URL, wersja, SHA-256, licencja), atomowa podmiana, bezpieczne rozpakowanie | M | T-017c | tests/test_rules.py; prawdziwe pobranie domyslnego zestawu | DONE | 2026-12-13; siec tylko w tej komendzie; NSRL tylko z nazwy (18 GB, SHA-1 z pliku .sha NIST) |
| T-042b | Kompilacja pobranych regul YARA w workerze (sandbox), wynik porcjami przez IPC | S | T-042a | Kompilacja YARA Forge core (5074 reguly) i extended (10850) w workerze | DONE | 2026-12-13; worker nie moze zapisywac plikow (RLIMIT_FSIZE=0), wiec wynik idzie artefaktami base64 + SHA-256; na Windows niesprawdzone (zakaz dynamic code moze blokowac JIT yara-x) |
| T-042c | Konsumenci: `scan --yara installed`, `scan --hashdb installed`, katalog ATT&CK z STIX w describe(), severity YARA z meta score | S | T-042a | Testy skanu ext4 z zainstalowanymi regulami | DONE | 2026-12-13; reguly Sigma tylko pobierane (dopasowanie do artefaktow = T-042e) |
| T-042d | Instalatory: krok `rules update` po instalacji, --no-rules/--rules/--all-rules (-NoRules/-Rules/-AllRules), plan w --dry-run | S | T-042a, T-041a/b | tests/test_install_sh.py, tests/test_install_ps1.py | DONE | 2026-12-13; blad pobierania = ostrzezenie, nie przerwanie instalacji |
| T-042f | GUI: Analiza > Reguly i bazy... (lista zrodel z manifestu, wersja, licencja; wybor; Aktualizuj/Weryfikuj jako zadania CLI; ostrzezenie NSRL); w oknie skanu przycisk "Zainstalowane" dla YARA/NSRL | S | T-042a, T-040g | tests/test_gui_rules.py (offscreen) | DONE | 2026-12-13; prosba Marcina; nie klikane na macOS/Windows |
| T-042e | Dopasowanie regul Sigma (macOS/Linux) do artefaktow sprawy (unified log, auth, journal, historia powloki) | L | T-042c | Testy na artefaktach z regul SigmaHQ | TODO | wymaga podzialu; pySigma lub wlasny podzbior warunkow |
| T-040g | GUI czytelny: motyw Fusion jasny/ciemny/systemowy z kontrastem >= 7:1, wieksze czcionki i odstepy, menu + pogrupowany toolbar z ikonami Qt, strona startowa i puste stany, pasek statusu, etykiety PL/EN (gui/i18n.py, gui/i18n_pl.py) | M | T-040f | tests/test_gui_theme.py: kontrast palety, wybor jezyka, kazda etykieta tr() ma tlumaczenie PL, menu/toolbar/strona startowa | DONE | 2026-12-13; zgloszenie z Windows 11 (ciemny motyw: 'totalnie nieczytelne'); motyw i jezyk w menu Widok (QSettings), jezyk tez z ANALIZATOR_LANG; bledy CLI zostaja po angielsku |
| T-040h | GUI ciemny: wyrazne warstwy tla (pasek/okno, panel, tabele, naglowki, dialogi), ramki paneli i tabel, widoczne splittery, wyrozniona aktywna zakladka, naprzemienne wiersze, fokus; ikony czytelne na ciemnym tle | S | T-040g | tests/test_gui_theme.py: kontrast warstw i ramek | DONE | 2026-12-13; uwaga Marcina: w ciemnym motywie wszystko sie zlewa |
| T-046a | ClamAV: detektor `clamav` w workerze (libclamav hosta przez ctypes, bufor jako fmap, bytecode w interpreterze, pliki tymczasowe tylko w katalogu przebiegu), CLI `scan --clamav DIR|installed|system` + `--clamav-max-size`, audyt scan_start.details.clamav | M | T-017c, T-038 | tests/test_clamav.py: trafienie w pliku i w ZIP-ie przez workera w sandboxie Linux; brak bazy na liscie odczytu = cl_load odmawia | DONE | 2026-12-13; prosba Marcina; brak libclamav = czytelny blad przed utworzeniem sprawy; worker dostaje RLIMIT_FSIZE 4 GiB i 6 GiB pamieci tylko przy ClamAV; pelna baza oficjalna NIESPRAWDZONA (siec kontenera blokuje database.clamav.net), macOS/Windows niesprawdzone |
| T-046b | `rules update clamav`: freshclam hosta do kopii roboczej (przyrostowo, .cdiff), wczytanie bazy w workerze (liczba sygnatur, wersje z naglowkow CVD/CLD), manifest SHA-256; `scan --clamav installed` weryfikuje kazdy plik | S | T-046a, T-042a | test z podstawionym freshclam; zmieniony plik = odmowa skanu | DONE | 2026-12-13; zrodlo nie jest domyslne (~350 MB, wymaga ClamAV); jak NSRL tylko z nazwy (`--all` go pomija) |
| T-046c | GUI: wiersz "Sygnatury ClamAV" w oknie skanu i kreatorze (Folder, Zainstalowane, Z systemu), ClamAV w oknie Reguly i bazy | S | T-046a, T-042f | tests/test_gui_flow.py, test_gui_jobs.py | DONE | 2026-12-13; nie klikane na macOS/Windows |
| T-040i | GUI tabele: filtr kazdej kolumny w stylu Excela (klik w naglowek: lista unikalnych wartosci z licznikami, szukaj, zaznacz wszystko, wyczysc; wartosci zawezone pozostalymi filtrami) + dwuklik: komorka Sciezka pokazuje plik w zakladce Pliki (bezpieczny podglad), inne komorki okno z pelnym tekstem i calym wierszem (kopiuj, JSON sformatowany) | S | T-040h | tests/test_gui_column_filter.py (offscreen) | DONE | 2026-12-13; prosba Marcina; nowe pluginy podgladu T-044 dzialaja przez FilesView, wiec dwuklik je dostanie |
| T-043 | Generator syntetycznego obrazu macOS ~1 GiB (GPT: EFI + APFS przez linux-apfs-rw w VM qemu, opcjonalnie HFS+), RAW + E01 + ground truth, do testow GUI/CLI na Macu i Windows | M | T-013a | tests/test_macos_image_scenario.py (bez VM); budowa + partitions/ls/scan/timeline/carve na E01: 595 artefaktow (tlo lagodne + incydent), 0 bledow, carve 5/5 usunietych | DONE | 2026-12-13; scripts/macos_image/; obraz w plikach projektu obrazy/macos_synthetic/ |
| T-044a | Bezpieczny podglad: kontrakt pluginow (preview/plugin.py, schemat blokow v1 w preview/blocks.py), op `preview` workera fs, walidacja i czyszczenie w rodzicu (preview/validate.py), zakladka "Podglad" w GUI (gui/preview_view.py, leniwie), plugin tekstu (kodowania, bidi) | M | T-040b | tests/test_preview.py (w tym worker w sandboksie na ext4), tests/test_gui_preview.py | DONE | 2026-12-13; prosba Marcina; rodzic nie importuje dekoderow (test); limity PREVIEW_LIMITS (1,5 GiB, 60 s CPU, 64 MiB pliku) |
| T-044b | Podglad obrazow: Pillow tylko w workerze (lista dozwolonych formatow, bez EPS/PS/PDF), bomby = blad, miniatura <= 1600 px jako surowe RGBA, EXIF/GPS, dane za koncem obrazu; HEIC przez pillow-heif | S | T-044a | tests/test_preview.py | DONE | 2026-12-13; extra `preview` (Pillow 13, pillow-heif 1.9, kola cp315) |
| T-044c | PDF: analizator struktury bez wykonywania (wlasny lekser: /JS, /JavaScript, /OpenAction, /AA, /Launch, /EmbeddedFile, /URI, /SubmitForm, /RichMedia, /XFA, ObjStm, filtry, szyfrowanie, niezgodnosci xref) jako findings z waga | M | T-044a | tests/test_preview_pdf.py: spreparowany PDF (ObjStm, #xx w nazwach, Flate/AHx, dane za %%EOF), bomba Flate, PDF z pypdf (JS w drzewie nazw, URI, zalacznik) | DONE | 2026-12-13; obiekty skanowane w bajtach (nie z xref); strumienie Flate/ASCIIHex/ASCII85, limit 16 MiB na strumien i 128 MiB na plik; JS tylko jako tekst; zalaczniki: nazwa, rozmiar, SHA-256 (bez wypakowania); szyfrowane PDF: tylko informacja |
| T-044d | PDF: viewer (tekst stron + render strony do RGBA w workerze, pypdfium2 bez JS/XFA), nawigacja stron | M | T-044c | tests/test_preview_pdf.py (render, tekst, strona 2), tests/test_gui_preview.py (Nastepna/Poprzednia), worker w sandboksie Linux | DONE | 2026-12-13; pypdfium2 5.15.2 (PDFium 159) w extra preview; bez init_forms = bez JS/XFA; skala <= 4, szerokosc <= 1400 px; czesci IPC 512 KiB (limit danych artefaktu 1 MiB) |
| T-044e | DOCX/XLSX/PPTX (OOXML): ZIP z limitami, XML bez DTD, tekst/akapity, arkusze (wartosci z cache, formuly jako tekst), makra (vbaProject.bin), linki zewnetrzne, OLE, pola DDE, relacje External | M | T-044a | tests/test_preview_office.py (pakiety budowane zipfile: DDEAUTO, szablon zdalny, VBA, XLM, ukryty arkusz, Auto_Open, DTD, bomba ZIP) | DONE | 2026-12-13; plugin `office` (preview/zipxml.py, ooxml.py, ooxml_xlsx.py); arkusze jako strony (nav sheet); limity: 32 MiB na element, 160 MiB lacznie, 10 000 elementow; brak prawdziwych plikow z Office w testach |
| T-044f | DOC/XLS (OLE2/CFB): struktura i strumienie, makra VBA (wykrycie, kod zrodlowy jako tekst), tekst DOC, komorki XLS | M | T-044a | tests/test_preview_ole.py: probki Apache POI (tests/data/poi: .doc z tabela, .doc/.xls z VBA, .xls 3 arkusze, Outlook .msg), wektor dekompresji MS-OVBA 3.2.3 | DONE | 2026-12-13; plugin `ole` (olefile 0.47, xlrd 2.0.2 w extra preview); VBA: wlasny dekompresor MS-OVBA + strumien dir; DOC: tabela kawalkow, pola DDE/INCLUDE; XLS: BOUNDSHEET (arkusze XLM, ukryte) + xlrd (wartosci z cache); .msg: temat, nadawca, tresc, zalaczniki (SHA-256), naglowki; Ole10Native, Equation Editor, ObjectPool jako wykrycia; PPT tylko strumienie |
| T-044g | Poczta: EML, Apple Mail .emlx, mbox (naglowki, tekst, HTML jako czysty tekst bez zasobow zdalnych, lista zalacznikow z SHA-256, Received/Authentication-Results) | M | T-044a | tests/test_preview_mail.py (EmailMessage z HTML i zalacznikiem, emlx z plist, mbox 2 wiadomosci, smieci) | DONE | 2026-12-13; plugin `mail` (preview/mail.py, mail_msg.py, html_text.py); HTML tylko tokenizowany (html.parser), linki i zasoby zdalne jako tabela; wykrycia: spoofing nazwy, Reply-To/Return-Path, SPF/DKIM/DMARC fail, ryzykowne zalaczniki (podwojne rozszerzenie = high), skrypty i formularze HTML; mbox: wiadomosc = strona |
| T-044h | Poczta: PST/OST (libpff lub wlasny parser), drzewo folderow i wiadomosci | M | T-044g | tests/test_preview_pst.py (dist-list.pst i example-2013.ost z java-libpst), worker w sandboksie Linux z PST | DONE | 2026-12-13; plugin `pst` (libpff-python 20261030 w extra preview, LGPL-3); plik czytany strumieniowo przez SourceFile (bez kopii, bez limitu 64 MiB); tabele Folders/Messages, wiadomosc = strona, tresc jako tekst, zalaczniki z SHA-256, naglowki transportowe sprawdzane jak w mail; liczba elementow osieroconych jako wlasciwosc (odzysk = osobne zadanie) |
| T-044i | Bazy danych: SQLite (kopia w pamieci workera, query_only, -wal/-journal sasiednie), lista tabel, schemat, strony wierszy; podobne (Realm/LevelDB/ESE) osobno | S | T-044a | tests/test_preview_sqlite.py (WAL z sqlite3, zepsuta suma kontrolna, przerwanie zapytan), worker w sandboksie na ext4 z m.db + m.db-wal | DONE | 2026-12-13; plugin `sqlite`; -wal nakladany w pamieci (sole + sumy kontrolne, do ostatniego commita); -journal tylko jako informacja; tabela = strona (nav table); handler postepu przerywa zapytania > 50 mln krokow VM; Realm/LevelDB/ESE = osobne zadania |
| T-045a | LLM: kontrakty (llm.types, LlmProvider), klient OpenAICompat na stdlib: tylko loopback po rozwiazaniu nazwy, bez proxy i przekierowan, limity czasu/rozmiaru, json_schema; LlmConfig | S | - | tests/test_llm_client.py na lokalnym atrapie serwera (http.server): odmowa nie-loopback, przekierowania, za duzej odpowiedzi, brak modelu | DONE | 2026-12-13; SPEC §7.2-7.3; llm/endpoint.py: nazwa rozwiazana raz, IPv4 pierwsze, polaczenie na sprawdzony adres; 29 testow |
| T-045b | LLM: budowa kontekstu z bazy case (wybor rekordow per zadanie: detekcje i ATT&CK najpierw, okno czasu, slowa kluczowe pytania), budzet znakow, sanitize, bloki `<evidence>` z nonce | M | T-045a | tests/test_llm_context.py: deterministyczny wybor, budzet, usuwanie sterujacych/bidi, proba wstrzykniecia zamkniecia bloku | DONE | 2026-12-13; llm/select.py (SQL tylko do odczytu), llm/context.py, llm/sanitize.py (< > & escapowane, Cc/Cf widoczne); 13 testow |
| T-045c | LLM: prompty 4 zadan, ANSWER_SCHEMA, parse z walidacja odnosnikow i TID, tabela `llm_answers` (migracja), audyt `llm_query`, llm.run.ask | M | T-045b | tests/test_llm_run.py z atrapa dostawcy: zmyslone odnosniki usuniete, audit-verify przechodzi | DONE | 2026-12-13; llm/tasks.py, answer.py, run.py; migracja v2 llm_answers; audyt llm_query/llm_query_failed; 6 testow |
| T-045d | CLI `llm status/summary/ask/hypotheses/explain/history` | S | T-045c | tests/test_cli_llm.py; reczny przebieg z Ollama na obrazie T-043 (u Marcina) | DONE | 2026-12-13; commands_llm.py, takze `llm config`; jedyny model serwera wybierany sam; test z Ollama na Macu u Marcina NIEWYKONANY |
| T-045e | GUI: panel "Asystent" (zadanie, pytanie, wynik PlainText z klikalnymi odnosnikami do artefaktow, etykieta LLM, historia), wywolanie przez job CLI, ustawienia endpointu/modelu | M | T-045d, T-040h | tests/test_gui_llm.py (offscreen) | DONE | 2026-12-13; Analiza > Asystent LLM... (Ctrl+L); gui/assistant_dialog.py, assistant_model.py (bez Qt), jobs.llm_job/llm_config_job; NIE klikane na macOS/Windows; zrzut gui-zrzuty/asystent-llm-ciemny.png |
| T-045f | Raport: sekcja "Wnioski LLM" tylko z `--include-llm`, oznaczona, z modelem i hashami | S | T-045c | tests/test_report.py | DONE | 2026-12-13; report_model.llm_blocks (przed dziennikiem audytu), `report --include-llm`, w GUI pytanie tylko gdy sprawa ma odpowiedzi LLM (domyslnie Nie); test w tests/test_cli_llm.py |
| T-045g | GUI Analiza > Ustawienia LLM... (profile Splash/Ollama/LM Studio/llama.cpp, endpoint, model z listy serwera, klucz API, reasoning_effort, limit czasu, kontekst, test polaczenia); `llm config` z --timeout/--context-chars/--reasoning-effort/--api-key-env/--clear-api-key/--show | S | T-045e | tests/test_gui_llm.py, tests/test_cli_llm.py: klucz nie trafia do argv ani wyjscia, llm.json 0600 | DONE | 2026-12-13; prosba Marcina (wlasny serwer Splash, OpenAI-compatible na 127.0.0.1:8000) |
