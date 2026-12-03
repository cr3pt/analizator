# STATE (checkpoint 2026-12-03; zweryfikowano przez API GitHub, NIE uruchomieniem testow ani CI)

- main HEAD: dc32f49. Ostatnie zmiany: 86dc907 (seccomp aarch64), 56f28df (scripts/landlock_smoke.py), dc32f49 (job landlock-smoke w ci.yml), ab797fb (STATE), fdb032c (revert sandbox_linux.py do blobu a424ebd z 8503b66).
- Zadania w toku: T-012e2 DOING (Landlock niezwalidowany funkcjonalnie, wczesniej errno=38); T-012e4.1 DOING (kod w repo, test jednostkowy aarch64 NIE zapisany w repo, nic nie uruchomiono); T-012e4.2 DOING (skrypt + job w repo, wynik CI nieznany); T-012e4.3 DOING (dokumentacja).
- T-012e3 (Windows AppContainer/Job Object): wg PLAN DONE, kod w repo (cb85be7, 4fb85ec, 2c50b93, dc3190f, 5a9d872); walidacja na Windows nie wykonana.
- Struktura: src/analizator/worker/{sandbox_linux,sandbox_windows,supervisor,supervisor_win,bootstrap}.py, scripts/landlock_smoke.py, tests/test_sandbox_linux.py, tests/test_supervisor_win.py, docs/{SPEC,PLAN,STATE,HISTORY,INTERFACES,VALIDATION,MEMORY}.md, .github/workflows/ci.yml.
- Interfejsy: sandbox_linux: landlock_ruleset(tmpdir), seccomp_filter(), seccomp_filter_aarch64(), apply_seccomp(), apply_sandbox(tmpdir) -> "landlock+seccomp"|"seccomp-only"; LandlockError.
- Znane problemy (z analizy kodu, NIEZWERYFIKOWANE uruchomieniem):
  1. W seccomp_filter()/seccomp_filter_aarch64() instrukcja 1 (arch check) ma skok jt=13 -> przy zgodnej architekturze trafia na instrukcje 15 (KILL); wyglada na odwrocone (powinno byc jf). Jesli potwierdzone, apply_seccomp() zabija worker.
  2. PLAN opisuje PR #25 (1bdb172) jako filtr 72 instrukcje + twardy blad Landlock; plik w main ma filtr 16 instrukcji i fallback seccomp-only. Nie wiadomo, czy revert fdb032c cofnal prace; porownac z historia.
  3. Commit 4b4f40c (uszkodzenie pliku) nie wystapil w ostatnich 15 commitach main; stan pliku odtworzony przez fdb032c.
  4. Nie wiadomo, czy runner ubuntu-latest ma Landlock; skrypt zwraca FAIL przy ENOSYS.
  5. Wyniki CI nie byly dostepne dla narzedzi (brak endpointu Actions).
- Nastepny krok: obejrzec wynik runu CI dc32f49; potem T-012e5 (weryfikacja/naprawa filtra BPF, test instrukcji 1) i zapis testu aarch64; dopiero po zielonym smoke-tescie oznaczyc T-012e2 DONE.
- CI: ci.yml: job test (xcode-27, ubuntu-latest, windows-latest; ruff, mypy, pytest) + job landlock-smoke (ubuntu-latest).
