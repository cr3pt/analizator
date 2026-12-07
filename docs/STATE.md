# STATE (checkpoint 2026-12-07; zweryfikowano uruchomieniem lokalnie: Python 3.15.2, Linux 6.18 x86_64, Landlock ABI 7)

- Ostatnie zadania: T-012e5 DONE (naprawa sandboxa Linux), T-026 DONE (Python 3.15 + minima bibliotek), odtworzony PLAN.md. CI wylaczone (tylko workflow_dispatch, bez Windows). Windows jako host ODLOZONY (T-012e3 DEFERRED).
- Testy: `pytest -m "integration or not integration"` = 292 passed, 3 skipped (Windows, E01 bez obrazu, fork jako root); `ruff check .` czysto; `mypy` czysto (68 plikow). `python -P scripts/landlock_smoke.py` = OK.
- Struktura: src/analizator/{cli,commands,commands_fs,audit,casedb,hashing,timeutil,timeline}.py; contracts/, imageio/ (raw, ewf), partitions/ (gpt, mbr, apm), fs/tsk.py, detect/ (signatures, hashlist, persistence_launchd), gui/ (model, app, launch), ipc/ (frames, messages), worker/ (bootstrap, limits, rss, supervisor, evidence, sandbox_linux; supervisor_win i sandbox_windows NIEUZYWANE). scripts/landlock_smoke.py. docs/{SPEC,PLAN,STATE,HISTORY,INTERFACES,VALIDATION,MEMORY}.md.
- Interfejsy: patrz docs/INTERFACES.md (nowa sekcja "Sandbox Linux"; bootstrap: TMP_ENV, SANDBOX_EXIT; run_worker odmawia Windows).
- Znane problemy:
  1. Parsery (signatures, launchd, adapter FS) nadal dzialaja w procesie glownym CLI/GUI: worker nie jest jeszcze podpiety (T-012f).
  2. macOS: brak sandboxa workera w CLI (decyzja B); brak flagi `--unsafe-no-sandbox` i wpisu w audycie.
  3. pytsk3 nie ma wheeli cp315: `pip install .[fs]` kompiluje ze zrodel (macOS: potrzebne Xcode CLT). Niesprawdzone na macOS 27.
  4. Filtr seccomp aarch64 sprawdzony tylko interpreterem BPF w tescie, nie na prawdziwym jadrze aarch64.
  5. Brak walidacji na prawdziwym E01, NTFS, FAT, HFS+; APFS niezaimplementowany.
  6. GUI: testy offscreen przechodza, aplikacja nie byla uruchomiona recznie.
- Nastepny krok: T-012f (parsery przez workera), potem T-010a (spike libfsapfs-python 20261030).
