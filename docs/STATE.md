# STATE (checkpoint 2026-12-07; zweryfikowano uruchomieniem lokalnie: Python 3.15.2, Linux 6.18 x86_64, Landlock ABI 7)

- Ostatnie zadania (2026-12-07): T-016d1/d2 DONE (tracev3, LZ4, timesync, formaty uuidtext/dsc), T-022 DONE (benchmark, cache okien IPC; docs/BENCHMARK.md), T-016c DONE (Biome SEGB), T-019b DONE (report PDF), T-011w DOING (FAT/NTFS), T-012f3 DONE (--unsafe-no-sandbox), T-016a/b DONE (FSEvents, KnowledgeC), T-013a/b/d DONE (acquire RAW/E01, collect), T-018 DONE (ATT&CK, Sigma), T-015c/T-017d2/d3 DONE. Pelna historia: PLAN.md (kolumna uwag) i git log. CI wylaczone (tylko workflow_dispatch). Windows ODLOZONY.
- Testy: `pytest -m "integration or not integration"` = 468 passed, 4 skipped (Windows, E01 bez obrazu, fork jako root); `ruff check .` czysto; `mypy` czysto. `python -P scripts/landlock_smoke.py` = OK.
- Struktura: src/analizator/{cli,commands,commands_acquire,acquire,acquire_logical,commands_fs,commands_report,report,report_model,report_pdf,fsbackend,audit,casedb,hashing,timeutil,timeline}.py; contracts/, imageio/ (raw, ewf, ewf_writer), partitions/ (gpt, mbr, apm), fs/{tsk,apfs}.py, artifacts/ (sqlite_mem, macos_quarantine, macos_tcc, macos_dsstore, macos_profiles, macos_btm, macos_system, macos_fsevents, macos_knowledgec, macos_biome, macos_tracev3, macos_firehose, macos_timesync, macos_uuidtext, macos_logformat, macos_logresolve, lz4block, nskeyed, bookmark), detect/ (signatures, hashlist, persistence_launchd, yara_scan, macho, codesign, macho_scan, attack, sigma), gui/ (model, app, launch), ipc/ (frames, messages), worker/ (bootstrap, limits, rss, supervisor, evidence, client, tasks/fs, sandbox_linux; supervisor_win i sandbox_windows NIEUZYWANE). scripts/{landlock_smoke,bench}.py. docs/{BENCHMARK,SPEC,PLAN,STATE,HISTORY,INTERFACES,VALIDATION,MEMORY,ACQUISITION}.md.
- Interfejsy: patrz docs/INTERFACES.md (nowa sekcja "Sandbox Linux"; bootstrap: TMP_ENV, SANDBOX_EXIT; run_worker odmawia Windows).
- Znane problemy:
  1. Obraz E01 (pyewf) i tablice partycji sa dekodowane w procesie rodzica. GUI: worker na kazde zadanie (opoznienie niezmierzone).
  2. macOS: worker CLI bez sandboxa systemowego (decyzja B); tryb zapisywany w audycie scan_start (`sandbox`, `parser_process`); flaga `--unsafe-no-sandbox` = T-012f3.
  7. Worker: scan ~0,75x, digests ~0,6x szybkosci w procesie (docs/BENCHMARK.md); brak pomiaru na Macu i obrazie 100 GB.
  3. pytsk3 nie ma wheeli cp315: `pip install .[fs]` kompiluje ze zrodel (macOS: potrzebne Xcode CLT). Niesprawdzone na macOS 27.
  4. Filtr seccomp aarch64 sprawdzony tylko interpreterem BPF w tescie, nie na prawdziwym jadrze aarch64.
  5. Brak walidacji na prawdziwym E01, NTFS, FAT, HFS+, APFS. APFS: brak snapshotow, usunietych plikow i zaszyfrowanych wolumenow w CLI (T-010c/d).
  6. GUI: testy offscreen przechodza, aplikacja nie byla uruchomiona recznie.
- Nastepny krok: uzytkownik: uruchomic tests/test_apfs_real.py na macOS. Kod: T-016d3 (detektor Unified Logs w workerze), T-021.
