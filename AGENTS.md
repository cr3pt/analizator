# Seria „Analizator Rust”

Te wskazówki dotyczą wyłącznie prac nad migracją Rust w gałęziach `codex/rust-*`.

1. Przed wyborem pracy przeczytaj [plan migracji](docs/PLAN-RUST.md) na aktualnym `main`. Porównaj stan z kodem, ostatnimi scaleniami i otwartymi PR-ami. Pomiń duplikaty oraz pozycje w toku.
2. Realizuj cztery kroki z początku planu w kolejności. Najpierw pełna implementacja kroku, następnie ukierunkowane testy lokalne i jeden PR na krok. Nie używaj GitHub CI. Popraw błędy przed przejściem dalej.
3. W tym samym PR uaktualnij zakres, wyniki i braki. Nie oznaczaj niezweryfikowanych platform jako sprawdzonych. Zachowaj izolację i nie eksportuj danych dowodowych.
