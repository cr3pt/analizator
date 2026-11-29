# STATE

- Ostatnie ukończone zadanie: T-012e3 (Windows sandbox: AppContainer + Job Object).
- Aktualna struktura: `src/analizator/worker/sandbox_linux.py`, `src/analizator/worker/sandbox_windows.py`, `src/analizator/worker/supervisor_win.py`, `src/analizator/worker/supervisor.py`, `src/analizator/worker/bootstrap.py`, `tests/test_sandbox_linux.py`, `tests/test_supervisor_win.py`, `docs/PLAN.md`, `docs/STATE.md`.
- Publiczne interfejsy: `apply_sandbox()` (Landlock + seccomp), `apply_sandbox()` (AppContainer + Job), `bootstrap.py` (twardy błąd Landlock / AppContainer), `spawn_windows()` (AppContainer + Job), `run_worker()` (Windows spawn).
- Znane problemy: Landlock niedostępny w środowisku testowym (errno=38); seccomp x86_64-only; realna walidacja AppContainer oczekuje (Windows host / CI `windows-latest`).
- Następny krok: realna walidacja Landlocka (jądro z `lsm=landlock`) i realna walidacja AppContainer (Windows host).
- CI: `.github/workflows/ci.yml` — `cache: pip`, `ruff check .`, `mypy .`, `pytest`.
