# PLAN
Aktualny status zadan: docs/STATE.md i docs/HISTORY.md (ta tabela to lista zadan i kryteria).

| ID | Zadanie | Rozm. | Zalezy od | Kryterium akceptacji |
|---|---|---|---|---|
| T-001 | Repo, pyproject, struktura, CI, docs | S | - | CI zielone, pytest przechodzi |
| T-002 | Spike: libfsapfs, pytsk3, libewf, apfs-fuse (wersje, wheel'e, licencje) | S | T-001 | Tabela decyzji w SPEC §3 |
| T-003 | Kontrakty: ImageSource, Volume, FileSystem, IngestModule, Artifact, AuditEvent | M | T-001 | INTERFACES.md, testy typow |
| T-004 | Warstwa read-only I/O: RAW, strumieniowanie, blokada zapisu | M | T-003 | Hash przed i po identyczny |
| T-005 | Hashowanie strumieniowe MD5/SHA-1/SHA-256 | S | T-004 | Zgodnosc z shasum |
| T-006 | Dziennik audytowy z lancuchem hashy | M | T-003 | Wykrycie modyfikacji wpisu |
| T-007 | Baza case (SQLite): schemat, migracje, notatki, tagi | M | T-003 | Testy CRUD |
| T-008 | E01 (libewf) i DMG/sparsebundle | M | T-004 | Obraz testowy odczytany (T-008a E01 zrobione, T-008b DMG otwarte) |
| T-009 | Partycje GPT, MBR, APM | M | T-004 | Obrazy testowe |
| T-010 | APFS (wolumeny, snapshoty, xattr) | L, do podzialu | T-002, T-009 | Drzewo plikow z obrazu |
| T-011 | NTFS, ext4, FAT/exFAT, HFS+ (pytsk3) | M | T-009 | Obrazy testowe |
| T-012a | Spike: mechanizmy izolacji macOS/Linux/Windows, tabela w SPEC §4.5, decyzje §4.6 | S | T-003 | Tabela ze zrodlami; brak kodu produkcyjnego (DONE) |
| T-012b | Protokol IPC: ramki JSON, limit rozmiaru, wersjonowanie, kontrakty w INTERFACES.md | S | T-012a | Testy kodowania/dekodowania, odrzucenie zniekształconych ramek |
| T-012c | Proces roboczy: start, limity (pamiec, CPU, czas, pliki), timeout, zabicie po przekroczeniu | M | T-012b | Petla nieskonczona i nadmierna alokacja konczy sie zabiciem |
| T-012d | Dostep do dowodu przez IPC (`read(offset,len)` u rodzica, worker bez sciezki obrazu) | M | T-012c | Worker nie otworzy obrazu ani nie zapisze na dysk |
| T-012e | Izolacja systemowa macOS (Seatbelt/`sandbox-exec`, profil SBPL, bez sieci, zapis tylko w tmp) | M | T-012d | Test negatywny: siec i zapis poza tmp koncza sie bledem (na prawdziwym macOS) |
| T-012e2 | Izolacja Linux (Landlock + seccomp) | M | T-012e | Test negatywny jak wyzej |
| T-012e3 | Izolacja Windows (AppContainer + Job Object) | M, mozliwe L | T-012e | Test negatywny jak wyzej |
| T-012f | Podpiecie parserow (signatures, launchd, adapter FS) pod workera; CLI i GUI przez workera | M | T-012d | Te same wyniki co dzis; awaria workera nie zabija procesu glownego |
| T-013 | Akwizycja z urzadzen blokowych | L, do podzialu | T-005 | Obraz RAW/E01 z weryfikacja hashy |
| T-014 | Os czasu i normalizacja epok | M | T-007 | Testy konwersji |
| T-015 | Artefakty macOS fala 1: plist, quarantine, TCC, .DS_Store | M | T-010, T-014 | Wyniki na obrazie referencyjnym |
| T-016 | Artefakty macOS fala 2: FSEvents, KnowledgeC/Biome, Unified Logs | L, do podzialu | T-015 | - |
| T-017 | Detekcje: YARA, hash listy, rozszerzenia, persystencja | L, do podzialu | T-015 | - |
| T-018 | MITRE ATT&CK i eksport SIGMA | M | T-017 | - |
| T-019 | Raport HTML/PDF | M | T-014 | - |
| T-020 | CLI, potem GUI | L, do podzialu | T-007 | T-020a/b/c zrobione |
| T-021 | Pakowanie: Homebrew, .app, AppImage, MSI | L, do podzialu | T-020 | - |
| T-022 | Benchmark na obrazie ~100 GB (hash, walk, scan, timeline, pamiec) + profilowanie; decyzja co przepisac na Rust | M | T-020b | Raport z liczbami; lista waskich gardel |
