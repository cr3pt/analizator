# MEMORY (pamiec projektu; czytaj na poczatku kazdej sesji razem z STATE.md i HISTORY.md)

## Zasady pracy
- Jedna odpowiedz = jedno zadanie z PLAN.md; format: ZADANIE, kod/diff, WERYFIKACJA, STATE-UPDATE, NASTEPNE.
- Najpierw sprawdz stan repo (API/commity), potem pisz; nie zakladaj, ze zapowiedziana zmiana zostala zapisana.
- Status DONE tylko po rzeczywistej weryfikacji (uruchomiony test/CI). Brak uruchomienia = piszemy to wprost.
- Modyfikacja pliku nadpisuje caly plik: przed zapisem pobierz aktualny SHA i tresc; nie rob rewrite na slepo.
- Nigdy nie zapisuj pliku tekstem zastepczym (np. `<FIXED_CONTENT>`); po zapisie sprawdz `wc -l` i uruchom testy.

## Decyzje
- Jezyk glowny Python >=3.15 (2026-12-07). CI wylaczone (tylko recznie); testy uruchamiaj lokalnie przed oznaczeniem DONE.
- Windows jako host odlozony (2026-12-07): nie rozwijamy T-012e3 do odwolania.
- Izolacja workera: Linux Landlock + seccomp (dziala, T-012e5); Windows odlozony; macOS opcja B (GUI .app z App Sandbox, CLI bez sandboxa); sandbox-exec nie dziala na macOS 27.
- Kod ma byc read-only wobec dowodow; dowod nigdy nie jest wykonywany ani montowany automatycznie.

## Pulapki z sesji 2026-11-29..12-03
- Commit 4b4f40c uszkodzil sandbox_linux.py (213 linii -> 1); przywrocony przez fdb032c.
- Wczesniejsze odpowiedzi zawieraly deklaracje o commitach/testach, ktore nie byly potwierdzone; ufaj repo i wynikom narzedzi.
- Test jednostkowy aarch64 byl tylko pokazany w rozmowie, nie zapisany w repo.
- Blad filtra BPF i puste pliki z PR #25 naprawione w T-012e5 (2026-12-07).

## Checklista startu sesji
1. Przeczytaj docs/STATE.md, docs/PLAN.md, docs/HISTORY.md.
2. list_commits na main; porownaj HEAD z STATE.md.
3. Uruchom lokalnie: pytest -m "integration or not integration", ruff check ., mypy.
4. Wybierz jedno zadanie z PLAN.md i dzialaj wg formatu.
