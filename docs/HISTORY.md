# HISTORY (dziennik zadan; czytaj razem z docs/STATE.md na poczatku sesji)
Format: commit | zadanie | weryfikacja | ograniczenia. Nowe wpisy dopisuj na koncu, w tym samym PR co zmiana.

f310991 | T-001 struktura, CI, docs | nie uruchomiono testow ani CI | STATE oznaczal T-001 jako DOING
33f0e63 | T-002 spike bibliotek | zrodla z sieci | libfsapfs = podstawa APFS (bez snapshotow); apfs-fuse odrzucony; wersje/platformy pytsk3 i libewf czesciowo niezweryfikowane; dodano T-010a (snapshoty APFS)
7daf02a | T-003 kontrakty | 4 testy w sandboxie | tymczasowy pakiet
ca7f6bc | T-004 RAW read-only I/O | 5 testow w sandboxie | sciezki urzadzen i Windows nieprzetestowane
ccee2af | T-005 hashowanie MD5/SHA-1/SHA-256 jednym przebiegiem | 4 testy | brak porownania z shasum
982093b | T-006 audit log JSONL z lancuchem SHA-256 | 7 testow | usuniecie koncowych wpisow niewykrywalne bez zewnetrznego zapisu head; brak podpisu
51e7332 | T-007 case DB SQLite | 7 testow | kopie typow
4963a2b | T-009 partycje GPT/MBR/APM | 10 testow, obrazy syntetyczne | wykonane przed T-008
8d37d63 | T-014 normalizacja czasu, timeline MACB | 13 testow | prawdziwe artefakty i Windows niezweryfikowane
5fe5600 | T-011 adapter pytsk3 | 8 testow na atrapach | pytsk3 i prawdziwe obrazy niezweryfikowane (zadanie T-011v)
c7c0a4a | T-017a sygnatura vs rozszerzenie | 18 testow | tablica sygnatur z pamieci
fd4513c | T-017b listy hashy (tekst, NSRL CSV, RDSv3) | 8 testow w sandboxie | brak testu na prawdziwym RDSv3 i w skali
fdabd95 | T-017d1 launchd persistence | 19 testow w sandboxie | heurystyki nieprzetestowane na prawdziwych plistach
0fbc95e | T-020a CLI hash/partitions/audit-verify/hashdb + case dir; korekta SPEC 4.3 (.noindex) | 13 testow na kopiach modulow z historii | tylko RAW
2b372ea | T-020b CLI ls/scan/timeline (PR #1, squash) | 9 testow na FakeFs; detektory signatures/launchd w sandboxie byly zamiennikami | pytsk3 i prawdziwe obrazy niezweryfikowane
9bedd8e | T-011v testy integracyjne pytsk3 na prawdziwym ext4 + extra `fs` + docs/VALIDATION.md (PR #2, squash) | w sandboxie przeszedl tylko test stanu wzorcowego (debugfs); 6 testow z pytsk3 pominietych | NIE potwierdzono, ze adapter dziala z prawdziwym pytsk3; NTFS/FAT/HFS+ otwarte
54e26f8 | T-008a E01/Ex01 przez pyewf, open_image() po sygnaturze, weryfikacja zapisanych hashy w `hash`, extra `e01` (PR #3, squash) | w sandboxie 11 passed, 1 skipped; test wspolbieznosci wykrywa brak blokady (mutacja) | pyewf NIE uruchomiony - atrapa wg dokumentacji; DMG/sparsebundle (T-008b) otwarte
33fd133 | T-020c GUI: gui/model.py (bez Qt), gui/app.py (PySide6), `analizator gui`, extra `gui`, testy (PR #4, squash) | w sandboxie 10 passed (model, hexdump, sanityzacja, case ro, komunikat braku PySide6), 1 skipped (testy Qt) | app.py NIGDY nie uruchomiony, testy offscreen nieuruchomione; UI laduje dane w watku glownym; parsowanie w tym samym procesie (T-012)
9be1081 | T-012a spike izolacji procesow; SPEC §4.5-4.6; podzial T-012 na a-f (+e2/e3); dodano T-022 benchmark (PR #5, squash) | tylko dokumentacja; zrodla z wyszukiwania w sieci (glownie nieoficjalne blogi/issues + dokumentacja kernel.org i Microsoft) | mechanizmy NIEZWERYFIKOWANE na naszych systemach; `sandbox-exec` przestarzaly; przyjeto domyslne decyzje (SPEC §4.6)
a830dd6 | T-023 audyt przestarzalych API (PR #6, squash): przeczytano recznie timeutil, timeline, audit, casedb, commands, imageio/ewf, fs/tsk, detect/persistence_launchd, gui/*, pyproject, ci.yml. Poprawiono: `license = "Apache-2.0"` (SPDX, PEP 639) i hatchling>=1.27; akcje CI checkout@v7, setup-python@v7 (wersje wg zrodel nieoficjalnych); dodano ruff UP,DTZ,B i pytest filterwarnings (DeprecationWarning z analizator = blad) | NIE uruchomiono ruff/pytest/mypy na repo | matryca CI zawiera macos-13 (prawdopodobnie wycofany - niezweryfikowane); Qt.ItemDataRole.UserRole + 1 w gui/app.py moze nie dzialac w nowych enumach PySide6 (niezweryfikowane); nowe reguly ruff moga wykazac naruszenia
PR t-023c | T-023b/c: przeczytano reszte zrodel (commands_fs, hashing, imageio/raw i __init__, detect/hashlist i signatures, partitions/*, contracts/{types,protocols}); brak nowych przestarzalych wywolan. Poprawki: (1) HashDB.import_nsrl_sqlite waliduje --algos (tylko md5/sha1/sha256; wczesniej nazwy trafialy do SQL i dawaly KeyError/blad SQL), (2) hashdb-lookup zwraca blad zamiast tworzyc pusta baze dla nieistniejacej sciezki, (3) adnotacja typu gen() w hashing.hash_image; nowy test tests/test_hashlist_algos.py | w sandboxie z uproszczonymi kopiami modulow: 7 passed z `-W error::DeprecationWarning`; po usunieciu walidacji 6 testow pada (test wykrywa regresje); zmiana w commands.py (is_file) NIE przetestowana, istniejace testy CLI niesprawdzone | NIE przeczytano tests/* (20 plikow), fs/__init__, detect/__init__, contracts/__init__, __init__; ruff/mypy nieuruchomione (brak ruff w sandboxie); TskFileSystem.read otwiera plik przy kazdym wywolaniu (wydajnosc, sprawa T-022)

Uwaga: sumy testow z roznych zadan to wyniki lokalne, nie pelny suite. Uzytkownik uruchomi pelne testy po zakonczeniu projektu.
