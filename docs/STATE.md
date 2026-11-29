# STATE

- Ostatnie ukończone zadanie: T-012e2 (PR #25, squash `1bdb172`) — poprawki seccomp BPF i Landlock.
- Aktualna struktura: `src/analizator/worker/sandbox_linux.py`, `tests/test_sandbox_linux.py`, `docs/PLAN.md`, `docs/STATE.md`.
- Publiczne interfejsy: `apply_sandbox()` (Landlock + seccomp), `bootstrap.py` (twardy błąd Landlock).
- Znane problemy: Landlock niedostępny w środowisku testowym (errno=38); seccomp x86_64-only.
- Następny krok: realna walidacja Landlocka (jądro z `lsm=landlock`) i integracja z `supervisor.py`.
- CI: `.github/workflows/ci.yml` — `cache: pip`, `ruff check .`, `mypy .`, `pytest`.
