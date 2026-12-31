# Plan przejścia na Rust

**Cel** — Rust wykonuje główne obliczenia analityczne. Python obsługuje GUI, integrację, konfigurację i sterowanie procesami. Instalacja podstawowa nadal działa bez kompilatora. Przy braku funkcji w rozszerzeniu pozostaje sprawdzona implementacja Python.

[Zakres aktualnej wersji](RUST.md) · [Instalacja](INSTALL.md#moduł-rust) · [Początek serii #273](https://github.com/cr3pt/analizator/pull/273)

## Jak czytać plan

Zaznaczona pozycja oznacza ukończenie opisanego kryterium, a nie całej technologii. W pierwszej kolejności sprawdzamy otwarte pozycje w kolejności tabeli poniżej. Jeśli potrzebna platforma jest niedostępna, realizujemy niezależną pozycję. Praca nad jednym punktem może objąć kilka PR-ów.

| Kolejność | Pozycje | Dlaczego |
| --- | --- | --- |
| 1 | R4.3, R3.3 | Pomiar wykazał wolniejsze przypadki detekcji. Dekoder tworzy 65 119 węzłów na publicznej próbce. |
| 2 | R5.3, R6.3 | Sprawdzamy koszt przetwarzania całych partii i odczytów, łącznie z kopiowaniem i IPC. |
| 3 | R7.2–R7.5 | Potwierdzamy wyniki na dostępnych platformach i mierzymy cały skan. |

## Lista kontrolna

### R1 i R2 — punkt odniesienia i integracja

- [x] **R1.1** Publiczny EVTX, kontrola SHA-256, kolejności, odzysku i trafień. [Benchmark](../scripts/benchmark_evtx.py) i [testy kontroli wyników](../tests/test_benchmark_evtx.py).
- [x] **R2.1** Opcjonalny moduł PyO3 i maturin z wykrywaniem funkcji. [Pakiet](../rust/evtx/pyproject.toml) i [integracja](../src/analizator/native_core.py).
- [x] **R2.2** Zachowanie instalacji Python bez Rust i działania ze starszym modułem. [Instrukcja](INSTALL.md#moduł-rust) i [testy EVTX](../tests/test_evtx_rust.py).

### R3 — EVTX i BinXML

- [x] **R3.1** Granice rekordów, szablony, fragmenty i typowane podstawienia. [#540](https://github.com/cr3pt/analizator/pull/540), [#544](https://github.com/cr3pt/analizator/pull/544).
- [x] **R3.2** Pola System, płaskie EventData, atrybuty Tau, czas i tekst źródłowy. [#539](https://github.com/cr3pt/analizator/pull/539), [#541](https://github.com/cr3pt/analizator/pull/541), [#542](https://github.com/cr3pt/analizator/pull/542), [#543](https://github.com/cr3pt/analizator/pull/543), [#545](https://github.com/cr3pt/analizator/pull/545).
- [ ] **R3.3** Zmierzyć koszt tworzenia drzewa i konwersji zagnieżdżonych UserData. Sprawdzić możliwość pominięcia obiektów pośrednich. Porównać pełne rekordy, ścieżki, duplikaty, ucięte dane i błędy dekodera.

### R4 — detekcja i korelacje

- [x] **R4.1** Indeks kandydatów, literały, porównania pól i warunki złożone. [Testy porównań](../tests/test_rust_field_refs.py) i [#535](https://github.com/cr3pt/analizator/pull/535).
- [x] **R4.2** Okna korelacji i łączenie identyfikatorów z zachowaniem kolejności. [#536](https://github.com/cr3pt/analizator/pull/536), [#537](https://github.com/cr3pt/analizator/pull/537).
- [ ] **R4.3** Powtórzyć pomiar Sigma, Hayabusa, Tau i Zircolite w zmiennej kolejności dla małych i większych zestawów reguł. Oddzielić koszt wyboru kandydatów, przejść Python–Rust i dopasowania. Zachować identyczne identyfikatory, źródła i liczniki pominięć.

### R5 — NTFS i carving

- [x] **R5.1** Korekta sektorów, pola MFT, indeksy i rekordy USN v2/v3. [Kod](../rust/evtx/src/core_scan.rs) i [testy](../tests/test_rust_records.py).
- [x] **R5.2** Wybór kandydatów carvingu wielu formatów. [Zakres](RUST.md#carving-wielu-formatów-080) i [testy](../tests/test_carve.py).
- [ ] **R5.3** Porównać przetwarzanie partii MFT i USN oraz carving na granicy bloków. Sprawdzić offsety, brak powtórzeń, niepełne rekordy, anulowanie i wznowienie. Wybierać do migracji tylko operacje z potwierdzonym kosztem.

### R6 — odczyt obrazu

- [x] **R6.1** Kolejka odczytów i RAW na macOS i Linuksie z kontrolą tożsamości pliku. [Czytnik](../rust/evtx/src/image.rs).
- [x] **R6.2** Współdzielenie buforów RAM i odczyty z wielu bloków. [Testy RAM](../tests/test_scan_ram.py).
- [ ] **R6.3** Porównać RAW i E01 z zimną i rozgrzaną pamięcią podręczną. Zmierzyć odczyty, kopiowanie i IPC. Zachować izolację E01/Ex01, wykrywanie zmiany źródła oraz raportowanie niepełnych odczytów. Windows zachowuje odczyt procesowy do walidacji.

### R7 — zgodność, czas i pamięć

- [x] **R7.1** Linux — publiczny EVTX, oddzielne procesy Python i Rust oraz pamięć szczytowa.
- [ ] **R7.2** macOS — publiczny EVTX, oddzielne procesy Python i Rust oraz pamięć szczytowa.
- [ ] **R7.3** Windows — publiczny EVTX, oddzielne procesy Python i Rust oraz pamięć szczytowa.
- [ ] **R7.4** Porównać pełny skan na tym samym syntetycznym obrazie, z tymi samymi regułami i NSRL. Uwzględnić skróty, klasyfikację, alerty, artefakty, błędy, wznowienie, czas CPU i szczyt pamięci pracowników. Test ≥100 GB na Apple Silicon z T-022 pozostaje do potwierdzenia na odpowiednim sprzęcie.
- [ ] **R7.5** Podsumować wyniki, regresje i pozostałe ścieżki Python. Oddzielić celowe pozostawienie biblioteki od braku testu. Zakończyć zakres R1–R7 bez dodawania kolejnych etapów.

## Pomiary EVTX

Poniższe wiersze uzupełnia lokalnie `python -m scripts.benchmark_evtx --backend compare --runs 5 --update-plan`. Zwykłe uruchomienie nie zmienia plików. Czas oznacza medianę dekodowania. Szczyt procesu obejmuje również weryfikację, detekcje i śledzenie alokacji. Nie jest to pomiar całego skanu.

| System | Architektura | Python | Próby | Python ms | Rust ms | Python MiB | Rust MiB |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Linux | x86_64 | 3.15.3 | 5 | 445.93 | 201.81 | 54.41 | 54.68 |
| macOS | — | — | — | — | — | — | — |
| Windows | — | — | — | — | — | — | — |

Pierwsze porównanie po [#545](https://github.com/cr3pt/analizator/pull/545) na Linuksie objęło 2286 zgodnych zdarzeń, 25 odzyskanych i 337 trafień na silnik. Dla pojedynczej reguły mediana Sigma wzrosła z 15,34 do 20,95 ms, Tau z 17,30 do 18,43 ms, a Zircolite z 17,38 do 18,86 ms. To sygnał do powtórzenia pomiaru w R4.3. W drugim porównaniu (tabela powyżej) Tau i Zircolite wypadły szybciej z rozszerzeniem, a Sigma i Hayabusa wolniej. Jeden zestaw reguł nie rozstrzyga o wydajności całego silnika.

Profil R3.3 z tej samej próbki wykazał 67 624 wywołania konstruktora Node, w tym węzły szablonów. W gotowych drzewach znalazło się 65 119 węzłów. Utworzenie 67 624 prostych obiektów Node w próbie syntetycznej trwało 26,85 ms (mediana siedmiu prób). To osobny pomiar, którego nie odejmujemy od czasu dekodowania.

## Powiązane plany i decyzje

| Dokument | Co zachowujemy w tym planie |
| --- | --- |
| [Plan projektu](PLAN.md) i [zamknięte zadania](ZAMKNIETE.md) | 187 zadań wykonanych, dwa zamknięte bez pełnego wdrożenia. T-022 łączy się z R6 i R7. |
| [Pomiary T-022](BENCHMARK.md) | Pierwsze pomiary dotyczyły 2 GiB RAW i 1 GiB ext4. Zachowujemy wnioski o IPC i ograniczeniach dysku. Zapis E01 pozostaje poza migracją czytników. |
| [Plan DFIR](ROADMAP-DFIR.md) i [walidacja](VALIDATION.md) | 58 zaznaczonych pozycji. 56 i 57 pozostają poza zakresem. Zachowujemy wymogi pochodzenia, odtwarzalności i izolacji. |
| [Plan detekcji](DETEKCJA.md#plan-rozbudowy-detekcji) | Korelacje, logowania, Sigma, Hayabusa, Chainsaw, YARA-X, Zircolite i scalanie wyników wyznaczają przypadki zgodności dla R4. |
| [Plan bezpieczeństwa](../FIX.md) i [etapy skanu](ETAPY-SKANU.md) | Bez eksportu dowodów, zmiany granic procesów ani osłabiania zabezpieczeń. Zachowujemy kolejność NSRL, punkty wznowienia i wyniki po anulowaniu. |
| [Historia migracji Rust](RUST.md) | Szczegółowe pomiary i granice implementacji. Duże pliki nadal korzystają z hashlib, gdy jest szybszy. |

## Aktualizacja

W każdym PR serii aktualizujemy ten sam plik. Zaznaczenie wymaga sprawdzonego wyniku i wskazania testu, pomiaru lub zmiany w repozytorium. Częściowe wdrożenie zostawia pustą kratkę i opis brakującego kryterium. Jeśli pomiar nie uzasadnia przeniesienia kodu, dokumentujemy decyzję bez pozornej optymalizacji. Zmiana statusu obowiązuje po scaleniu do `main`.
