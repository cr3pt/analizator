# Seria „Analizator Rust”

Te wskazówki dotyczą wyłącznie prac nad migracją Rust w gałęziach `codex/rust-*`.

1. Przed wyborem pracy przeczytaj [plan migracji](docs/PLAN-RUST.md) na aktualnym `main`. Porównaj stan z kodem, ostatnimi scaleniami i otwartymi PR-ami. Pomiń duplikaty oraz pozycje w toku.
2. Wybierz otwarte kryterium w zakresie R1–R7. Sprawdź zmianę lokalnie na danych publicznych, syntetycznych i błędnych, bez GitHub CI. Nie przenoś danych dowodowych poza obraz ani nie zmieniaj izolacji.
3. **Aktualizuj plan automatycznie w tym samym PR.** Podaj identyfikator zadania w opisie PR. Po potwierdzeniu kryterium zamień jego `[ ]` na `[x]` i dołącz wynik oraz odnośnik do testu lub pomiaru. Jeśli realizacja jest częściowa, dopisz wynik i brakujące kryterium bez zaznaczania. Dla R7.1–R7.3 użyj lokalnie `python -m scripts.benchmark_evtx --backend compare --runs 5 --update-plan` z rozszerzeniem release na właściwym systemie.
4. Przejrzyj razem zmiany kodu, testów i planu. Nie twórz osobnych PR-ów tylko do odhaczania pozycji. Po zakończeniu R1–R7 nie dopisuj kolejnych etapów.
