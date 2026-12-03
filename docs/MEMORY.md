# MEMORY (pamiec projektu; czytaj na poczatku kazdej sesji razem z STATE.md i HISTORY.md)

## Zasady pracy
- Jedna odpowiedz = jedno zadanie z PLAN.md; format: ZADANIE, kod/diff, WERYFIKACJA, STATE-UPDATE, NASTEPNE.
- Najpierw sprawdz stan repo (API/commity), potem pisz; nie zakladaj, ze zapowiedziana zmiana zostala zapisana.
- Status DONE tylko po rzeczywistej weryfikacji (uruchomiony test/CI). Brak uruchomienia = piszemy to wprost.
- Modyfikacja pliku nadpisuje caly plik: przed zapisem pobierz aktualny SHA i tresc; nie rob rewrite na slepo.
- Narzedzie GitHub wymaga potwierdzenia (confirm_action) przy kazdym zapisie, mimo ogolnej zgody uzytkownika na branche/push/merge.

## Decyzje
- Jezyk glowny Python >=3.14; CI: xcode-27, ubuntu-latest, windows-latest.
- Izolacja workera: Linux Landlock + seccomp; Windows AppContainer + Job Object; macOS opcja B (GUI .app z App Sandbox, CLI bez sandboxa); sandbox-exec nie dziala na macOS 27.
- Kod ma byc read-only wobec dowodow; dowod nigdy nie jest wykonywany ani montowany automatycznie.

## Pulapki z sesji 2026-11-29..12-03
- Commit 4b4f40c uszkodzil sandbox_linux.py (213 linii -> 1); przywrocony przez fdb032c.
- Wczesniejsze odpowiedzi zawieraly deklaracje o commitach/testach, ktore nie byly potwierdzone; ufaj repo i wynikom narzedzi.
- Test jednostkowy aarch64 byl tylko pokazany w rozmowie, nie zapisany w repo.
- Podejrzenie bledu w filtrze BPF (instrukcja 1) i rozbieznosc z opisem PR #25: patrz STATE.md, zadanie T-012e5.

## Checklista startu sesji
1. Przeczytaj docs/STATE.md, docs/PLAN.md, docs/HISTORY.md.
2. list_commits na main; porownaj HEAD z STATE.md.
3. Sprawdz wynik CI (uzytkownik wkleja status Actions).
4. Wybierz jedno zadanie z PLAN.md i dzialaj wg formatu.
