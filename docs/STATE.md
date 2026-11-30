# STATE

- Ostatnie ukończone zadanie: T-012e4.1 (seccomp aarch64).
- Aktualna struktura: `src/analizator/worker/sandbox_linux.py`, `src/analizator/worker/sandbox_windows.py`, `src/analizator/worker/supervisor_win.py`, `src/analizator/worker/supervisor.py`, `src/analizator/worker/bootstrap.py`, `tests/test_sandbox_linux.py`, `tests/test_supervisor_win.py`, `docs/PLAN.md`, `docs/STATE.md`.
- Publiczne interfejsy: `apply_sandbox()` (Landlock + seccomp), `apply_sandbox()` (AppContainer + Job), `bootstrap.py` (twardy błąd Landlock / AppContainer), `spawn_windows()` (AppContainer + Job), `run_worker()` (Windows spawn), `seccomp_filter_aarch64()` (aarch64 BPF).
- Znane problemy: Landlock niedostępny w środowisku testowym (errno=38); realna walidacja AppContainer oczekuje (Windows host / CI `windows-latest`); Landlock smoke-test (T-012e4.2) jeszcze nie wdrożony.
- Następny krok: T-012e4.2 (Landlock smoke-test w CI), potem T-012e2 DONE po zielonym runie.
- CI: `.github/workflows/ci.yml` — `cache: pip`, `ruff check .`, `mypy .`, `pytest`; planowany job `landlock-smoke` (ubuntu-latest).
