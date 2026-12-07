# STATE (checkpoint 2026-12-07; zweryfikowano uruchomieniem lokalnie: Python 3.15.2, Linux 6.18 x86_64, Landlock ABI 7)

- Ostatnie zadania: T-017d2 DONE (Mach-O/fat, podpis kodu i entitlements w workerze, scan --no-macho), T-017c DONE (YARA przez yara-x w workerze), T-012f2 DONE (GUI przez workera), T-019 DONE (raport HTML), T-015b DONE (.DS_Store), T-015a DONE (kwarantanna + TCC.db w workerze). T-010a DONE, T-010b DOING (adapter APFS gotowy, walidacja na prawdziwym obrazie czeka na macOS: scripts/make_apfs_fixture.sh + tests/test_apfs_real.py). T-012f1 DONE (CLI ls/scan/timeline: pytsk3 i detektory w sandboxowanym workerze, obraz przez IPC). Wczesniej: T-012e5 DONE (naprawa sandboxa Linux), T-026 DONE (Python 3.15 + minima bibliotek), odtworzony PLAN.md. CI wylaczone (tylko workflow_dispatch, bez Windows). Windows jako host ODLOZONY (T-012e3 DEFERRED).
- Testy: `pytest -m "integration or not integration"` = 361 passed, 4 skipped (Windows, E01 bez obrazu, fork jako root); `ruff check .` czysto; `mypy` czysto (86 plikow). `python -P scripts/landlock_smoke.py` = OK.
- Struktura: src/analizator/{cli,commands,commands_fs,commands_report,report,fsbackend,audit,casedb,hashing,timeutil,timeline}.py; contracts/, imageio/ (raw, ewf), partitions/ (gpt, mbr, apm), fs/{tsk,apfs}.py, artifacts/ (sqlite_mem, macos_quarantine, macos_tcc, macos_dsstore), detect/ (signatures, hashlist, persistence_launchd, yara_scan, macho, codesign, macho_scan), gui/ (model, app, launch), ipc/ (frames, messages), worker/ (bootstrap, limits, rss, supervisor, evidence, client, tasks/fs, sandbox_linux; supervisor_win i sandbox_windows NIEUZYWANE). scripts/landlock_smoke.py. docs/{SPEC,PLAN,STATE,HISTORY,INTERFACES,VALIDATION,MEMORY}.md.
- Interfejsy: patrz docs/INTERFACES.md (nowa sekcja "Sandbox Linux"; bootstrap: TMP_ENV, SANDBOX_EXIT; run_worker odmawia Windows).
- Znane problemy:
  1. Obraz E01 (pyewf) i tablice partycji sa dekodowane w procesie rodzica. GUI: worker na kazde zadanie (opoznienie niezmierzone).
  2. macOS: worker CLI bez sandboxa systemowego (decyzja B); tryb zapisywany w audycie scan_start (`sandbox`, `parser_process`); flaga `--unsafe-no-sandbox` = T-012f3.
  7. Kazdy odczyt pytsk3 w workerze = rundka IPC; wydajnosc niezmierzona (T-022).
  3. pytsk3 nie ma wheeli cp315: `pip install .[fs]` kompiluje ze zrodel (macOS: potrzebne Xcode CLT). Niesprawdzone na macOS 27.
  4. Filtr seccomp aarch64 sprawdzony tylko interpreterem BPF w tescie, nie na prawdziwym jadrze aarch64.
  5. Brak walidacji na prawdziwym E01, NTFS, FAT, HFS+, APFS. APFS: brak snapshotow, usunietych plikow i zaszyfrowanych wolumenow w CLI (T-010c/d).
  6. GUI: testy offscreen przechodza, aplikacja nie byla uruchomiona recznie.
- Nastepny krok: uzytkownik: uruchomic tests/test_apfs_real.py na macOS. Kod: T-015c (login items, plist, Recent Items), T-017d3 (profile MDM), T-013 (akwizycja), T-018 (ATT&CK/SIGMA).
