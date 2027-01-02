# Plan przejścia na Rust

**Cel** — Rust wykonuje główne obliczenia analityczne. Python obsługuje GUI, integrację, konfigurację i sterowanie procesami. Instalacja podstawowa nadal działa bez kompilatora. Przy braku funkcji w rozszerzeniu pozostaje sprawdzona implementacja Python.

[Zakres aktualnej wersji](RUST.md) · [Instalacja](INSTALL.md#moduł-rust) · [Początek serii #273](https://github.com/cr3pt/analizator/pull/273)

## Cztery kroki migracji

Rust przejmuje obliczenia bez wymagania wcześniejszego dowodu przyspieszenia każdej funkcji. Po zakończeniu całego kroku wykonujemy jedną ukierunkowaną serię lokalną, poprawiamy wykryte błędy i otwieramy jeden PR. Dopiero wtedy zaczynamy kolejny krok. Nie korzystamy z GitHub CI. R1–R7 poniżej dokumentują wcześniejszy zakres i pomiary. Ich licznik nie określa stopnia migracji aplikacji.

1. **Silnik skanowania.** Rust steruje enumeracją, odczytami strumieniowymi, wyliczeniem trzech skrótów dla wszystkich rozmiarów, klasyfikacją, decyzjami NSRL, kolejkami i podziałem zasobów. Jeden przebieg po plikach, nagłówek z tego samego odczytu, zgłaszanie niepełnych odczytów. Budżet to maksymalnie liczba dostępnych procesorów logicznych minus jeden (minimum jeden) i 80% dostępnej pamięci po uwzględnieniu rezerwacji. Python łączy biblioteki systemów plików, izolowane procesy, IPC i SQLite.
2. **Parsery i detektory.** Dla każdej standardowej wtyczki z rejestru wskazać natywny punkt wejścia i przenieść analizę Windows, macOS, Linux, serwerów, przeglądarek, dokumentów, poczty i Deep Search. Dokończyć EVTX, korelacje reguł i NTFS. Zachować natywne biblioteki YARA, ClamAV oraz izolację VM. Sprawdzić również uszkodzone wejścia i kolejność trafień.
3. **Wyniki i korelacje.** Normalizacja, deduplikacja, zapis partiami, indeksy, oś MACB, powiązania incydentów i procesów. Transakcja obejmuje wyniki i kursor. Sprawdzić przerwanie i wznowienie bez utraty lub powtórzenia danych.
4. **Domyślny silnik Rust.** Dystrybucja gotowego rozszerzenia, wywołania partiami, jawna informacja o aktywnym silniku i zgodności starszych instalacji. Python pozostaje przy GUI, konfiguracji i integracji. Porównać pełen skan, zużycie pamięci i wyniki. Odnotować oddzielnie brakujące platformy.

W każdym kroku obowiązują dostęp do obrazu wyłącznie w trybie odczytu, izolacja źródeł i zgodność zapisanych spraw. Nie wolno ponawiać częściowo wykonanego skanu innym silnikiem po błędzie.

### Krok 1 — 0.14.0

Implementacja obejmuje [enumerację, odczyt bloków, budżety, walidację i NSRL](../rust/evtx/src/scan.rs) oraz [skróty i nagłówek](../rust/evtx/src/classify.rs). Zachowano biblioteki odczytu formatów, sterowanie wątkami i IPC w Pythonie, jak również wariant zgodności bez rozszerzenia. Rzeczywista liczba pracowników zależy od pamięci i liczby zadań.

Linux x86_64, CPython 3.15.3, release. 144 zaliczone, 16 pominiętych. Dodatkowy [test FAT16](../tests/test_rust_scan_engine.py) potwierdził skróty 384 plików. Test CLI UDF zatrzymuje się przed odczytem, ponieważ jądro nie udostępnia Landlock (errno 38). To samo na bazie #564. Izolacja pozostała włączona. Do weryfikacji pozostają pełny przebieg z Landlock, macOS, Windows i pomiary wydajności.

### Krok 2 — 0.15.0

Krok parserów i detektorów został wykonany w jednej gałęzi roboczej. Dodano natywne
punkty wejścia dla LevelDB, LZ4/Snappy, REGF, NTFS, journald, Slack, carvingu i
routingu Deep Search oraz dla detektorów ransomware, logowania, Sigma glob, web,
poczty, TCC i utmp. Standardowe wtyczki zachowują bezpieczny fallback Python.
Nie zmieniono granic izolacji, dostępu do obrazu ani polityki NSRL/YARA/ClamAV.

Na Linuksie x86_64 z CPython 3.15.3 wykonano release build modułu oraz końcową
wspólną serię testów: 140 zaliczonych i 23 pominięte zarówno z rozszerzeniem,
jak i bez niego. Testy obejmują krótkie i uszkodzone bufory, zgodność tras oraz
fallback. Na lokalnym CPython 3.15 runtime nie ładuje modułu PyO3 po wykryciu
niezgodnej konwersji krotek (zamiast ryzykować crash procesu używany jest fallback
Python); sam release build pozostaje sprawdzony. `cargo clippy -D warnings` nadal zatrzymuje istniejące ostrzeżenie
złożoności typu w `src/layout.rs:13`, niezwiązane z tym krokiem. macOS i Windows
pozostają do walidacji na odpowiednich hostach.

### Krok 3 — 0.16.0

- [x] [Publikacja wyników](../rust/evtx/src/results.rs) w transakcji kursora,
  unikalny indeks tymczasowy dla rozpoznanych trafień w obrębie kolejki,
  odbudowa indeksu dla `scan.integrity` oraz normalizacja i grupowanie MACB partiami.
- [x] Włączenie istniejących korelacji okien czasowych, procesów i plików
  dla zgodnego rozszerzenia. [Test awarii](../tests/test_rust_results.py)
  wymusza błąd po projekcji na oś czasu, otwiera ponownie sprawę i sprawdza
  oba strumienie, w tym powtórzenia bez wiarygodnego identyfikatora.

Linux x86_64, CPython 3.15.3, release, lokalnie 95 testów zaliczonych i 7
pominiętych z rozszerzeniem, 94 i 8 bez niego. W obu wariantach zaliczono
4 podtesty. Brak PySide6, yara_x i mkfs.ext4. Bez rozszerzenia pominięto
również test natywnego okna. macOS i Windows pozostają niesprawdzone.

Mediany pięciu prób SQLite w pamięci, z porównaniem pełnych wierszy
`tl_events` i `artifacts` w kolejności identyfikatorów. Bazą jest #566.
Pomiary obejmują zapis, bez dekodowania EVTX i bez pełnego skanu.

| Próbka | Baza | Python 0.16 | Z rozszerzeniem 0.16 |
|---|---:|---:|---:|
| 12 000 plików, 36 000 wpisów MACB | 191,70 ms | 155,08 ms | 149,18 ms |
| publiczny security.evtx, 2286 zdarzeń podanych dwukrotnie | 335,93 ms | 307,14 ms | 302,53 ms |

Wyniki były identyczne. Część poprawy wynika ze wspólnych zmian w SQLite.
### Krok 4 — 0.17.0, trwa weryfikacja

- [x] Domyślne wywołania zgodnego rozszerzenia, w tym klasy PyO3, zwroty
  krotek i partie EVTX. Tryby 0.16 i Python oraz `analizator --engine-info`.
- [x] Obsługa pojedynczego dołączonego wheel w instalatorach. Lokalnie
  zainstalowano bez kompilacji testowy wheel z biblioteki Cargo release
  spakowanej przez `wheel pack`. Brak maturin w pamięci podręcznej offline.
- [ ] Porównać pełne skany z `scripts/benchmark_full_scan.py` dla ext4 i FAT16.
  W obu wariantach obu próbek proces RAW kończy się przed odczytem z powodu
  braku Landlock (errno 38). Skróty obrazów pozostały zgodne. Nie zmieniać
  izolacji. Pozostaje walidacja paczki maturin oraz macOS i Windows.

Linux x86_64, CPython 3.15.3 z GIL. Lokalnie 376 zaliczonych i 21 pominiętych
z rozszerzeniem, 315 i 82 bez niego. Po 27 zaliczonych podtestów i jednym
błędzie `test_scan_through_worker` (Landlock). Brak PowerShell, PySide6,
yara_x i opcjonalnego dekodera python-evtx.

Kontrola wznowienia 2027-01-02: na CPython 3.15.3 uruchomiono ponownie 10
ukierunkowanych modułów (wybór silnika, wyniki, wznowienie, benchmark pełnego
skanu, EVTX, trasy, odwołania pól, partie NTFS, ramki czytnika i IPC). Uzyskano
80 zaliczonych testów, 15 pominiętych i 40 zaliczonych podtestów. Nie zmieniono
statusu pełnego skanu: dostępny host nie udostępnia Landlock (errno 38), a
`pytsk3` nie jest zainstalowane, więc nie wolno traktować tego przebiegu jako
pomiaru izolowanego obrazu. Nie instalowano kompilatora ani nie osłabiano
izolacji; gotowy wheel pozostaje ścieżką instalacji bez Rust.

Mediany pięciu prób po rozgrzewce, szczyt RSS całego procesu w KiB.
Pomiary częściowe, osobny proces dla każdego wariantu i próbki.

| Próba | Python (ms) | Rust (ms) | RSS Python | RSS Rust |
|---|---:|---:|---:|---:|
| test_fat16_scan z generowaniem obrazu i kontrolą 384 SHA-256 | 334,10 | 232,86 | 62652 | 64788 |
| decode z benchmark_evtx, publiczny security.evtx | 402,02 | 138,90 | 56412 | 58364 |

Wszystkie 2286 zdarzeń zachowało treść i kolejność. Kontrola wzorca EVTX
odbywała się poza pomiarem czasu. RSS wzrósł w obu próbach.

## Historyczne kryteria R1–R7

### R1 i R2 — punkt odniesienia i integracja

- [x] **R1.1** Publiczny EVTX, kontrola SHA-256, kolejności, odzysku i trafień. [Benchmark](../scripts/benchmark_evtx.py) i [testy kontroli wyników](../tests/test_benchmark_evtx.py).
- [x] **R2.1** Opcjonalny moduł PyO3 i maturin z wykrywaniem funkcji. [Pakiet](../rust/evtx/pyproject.toml) i [integracja](../src/analizator/native_core.py).
- [x] **R2.2** Zachowanie instalacji Python bez Rust i działania ze starszym modułem. [Instrukcja](INSTALL.md#moduł-rust) i [testy EVTX](../tests/test_evtx_rust.py).

### R3 — EVTX i BinXML

- [x] **R3.1** Granice rekordów, szablony, fragmenty i typowane podstawienia. [#540](https://github.com/cr3pt/analizator/pull/540), [#544](https://github.com/cr3pt/analizator/pull/544).
- [x] **R3.2** Pola System, płaskie EventData, atrybuty Tau, czas i tekst źródłowy. [#539](https://github.com/cr3pt/analizator/pull/539), [#541](https://github.com/cr3pt/analizator/pull/541), [#542](https://github.com/cr3pt/analizator/pull/542), [#543](https://github.com/cr3pt/analizator/pull/543), [#545](https://github.com/cr3pt/analizator/pull/545).
- [x] **R3.3** Zmierzono koszt drzewa i konwersji UserData. Rust omija listy pośrednie dla pól bez atrybutu Name. [Pomiary](RUST.md#userdata-w-wersji-01314) i [testy pełnych rekordów, ścieżek, duplikatów i błędów](../tests/test_evtx_user_fields.py).

### R4 — detekcja i korelacje

- [x] **R4.1** Indeks kandydatów, literały, porównania pól i warunki złożone. [Testy porównań](../tests/test_rust_field_refs.py) i [#535](https://github.com/cr3pt/analizator/pull/535).
- [x] **R4.2** Okna korelacji i łączenie identyfikatorów z zachowaniem kolejności. [#536](https://github.com/cr3pt/analizator/pull/536), [#537](https://github.com/cr3pt/analizator/pull/537).
- [x] **R4.3** [Porównanie wyboru kandydatów i dopasowania](RUST.md#r43--wybór-kandydatów-evtx) dla 1 i 128 reguł w każdym z czterech silników. Zgodne źródła, kolejność i 337 trafień na wariant, bez pominięć. [Testy zmian źródła i błędnych rekordów](../tests/test_evtx_routes.py).

### R5 — NTFS i carving

- [x] **R5.1** Korekta sektorów, pola MFT, indeksy i rekordy USN v2/v3. [Kod](../rust/evtx/src/core_scan.rs) i [testy](../tests/test_rust_records.py).
- [x] **R5.2** Wybór kandydatów carvingu wielu formatów. [Zakres](RUST.md#carving-wielu-formatów-080) i [testy](../tests/test_carve.py).
- [x] **R5.3** Porównano partie MFT i USN oraz carving. Dla 256 PDF w 4 MiB liczba odczytów spadła z 528 do 1. [Pomiary](RUST.md#partie-ntfs-i-carving-w-wersji-01315) i [testy granic bloków, niepełnych rekordów, przerwania i wznowienia iteratorów](../tests/test_rust_batches.py).

### R6 — odczyt obrazu

- [x] **R6.1** Kolejka odczytów i RAW na macOS i Linuksie z kontrolą tożsamości pliku. [Czytnik](../rust/evtx/src/image.rs).
- [x] **R6.2** Współdzielenie buforów RAM i odczyty z wielu bloków. [Testy RAM](../tests/test_scan_ram.py).
- [ ] **R6.3** Porównać RAW i E01 z zimną i rozgrzaną pamięcią podręczną. Zmierzyć odczyty, kopiowanie i IPC. Zachować izolację E01/Ex01, wykrywanie zmiany źródła oraz raportowanie niepełnych odczytów. Windows zachowuje odczyt procesowy do walidacji.
  - Zmierzono [odczyty fizyczne przez IPC](RUST.md#r63-odczyty-fizyczne-przez-ipc) i ograniczono kopiowanie na granicy okien. [Testy](../tests/test_reader_spans.py). Dla pierwszego odczytu RAW czas spadł z 7,32 do 5,05 ms po ograniczeniu kopii w IPC. [Zgodność ramek](../tests/test_ipc_pipe.py). Pozostaje porównanie odczytów logicznych z dekoderem E01 w działającej izolacji.
  - [Odbiór odpowiedzi IPC](../tests/test_ipc_pipe.py) dekoduje standardową ramkę bez kopii tekstowej. Linux x86_64, CPython 3.15.3, dwa procesy, dane w RAM. Porównano `read_frame` + `decode` z `read_reply` w `Channel.read` (mediana median z 5 serii po 40 par naprzemiennych po rozgrzewce). Fizyczne bajty publicznego `ext2.E01` (12 122 B) zajęły 106 → 77 µs, syntetyczne 256 KiB 1,42 → 0,73 ms, a 1 MiB 4,70 → 2,55 ms. Dla 1 MiB szczyt alokacji odbiornika w osobnym pomiarze `tracemalloc` na gotowej ramce w `BytesIO` spadł z 3,67 do 2,33 MiB. Pomiar nie obejmuje dekodera E01 ani pełnego skanu.
  - [Odczyty wieloramkowe RAW i segmentów](../tests/test_reader_spans.py) gromadzą odebrane bajty w jednym buforze. Linux, CPython 3.15.3, źródło w RAM zwracające fragmenty do 1 MiB, osobny pomiar alokacji przez `tracemalloc`. Szczyt dla obu czytników spadł z 8 do 5 MiB na publicznym `ext4.raw` (4 MiB) i z 32 do 17,88 MiB na danych syntetycznych (16 MiB). Mediana 15 odczytów syntetycznych dla RAW spadła z 16,29 do 9,72 ms, a dla czytnika segmentów z 17,15 do 9,96 ms. Pomiar obejmuje składanie fragmentów bez transportu IPC i dekodowania E01. Odczyty logiczne w izolacji pozostają do sprawdzenia.

### R7 — zgodność, czas i pamięć

- [x] **R7.1** Linux — publiczny EVTX, oddzielne procesy Python i Rust oraz pamięć szczytowa.
- [ ] **R7.2** macOS — publiczny EVTX, oddzielne procesy Python i Rust oraz pamięć szczytowa.
- [ ] **R7.3** Windows — publiczny EVTX, oddzielne procesy Python i Rust oraz pamięć szczytowa.
- [ ] **R7.4** Porównać pełny skan na tym samym syntetycznym obrazie, z tymi samymi regułami i NSRL. Uwzględnić skróty, klasyfikację, alerty, artefakty, błędy, wznowienie, czas CPU i szczyt pamięci pracowników. Test ≥100 GB na Apple Silicon z T-022 pozostaje do potwierdzenia na odpowiednim sprzęcie.
  - [Porównanie po wznowieniu](../tests/test_rust_scan_resume.py) potwierdza zgodność SHA-256, typów, decyzji NSRL, artefaktów i ostrzeżeń po zmianie silnika w obu kierunkach. Na syntetycznym systemie plików po przerwaniu brakowało szczegółu błędu odczytu (1 zamiast 2 ostrzeżeń). Teraz oba przebiegi zwracają 2. Pozostaje pełny skan obrazu z izolacją i pomiarami CPU oraz pamięci.
  - [Test 40 nieczytelnych plików](../tests/test_rust_scan_resume.py) wykazał zależność liczby alertów od punktu przerwania. Przed poprawką zapisano 32 alerty bez przerwy, 40 po wznowieniu po 20 plikach i 37 po wznowieniu po 35 plikach. Teraz każdy wariant zachowuje 40 alertów z właściwą ścieżką i numerem inode oraz jedno ostrzeżenie zbiorcze.
  - Po #559 [porównanie pełnych skanów](../scripts/benchmark_full_scan.py) domyślnie korzysta z publicznego obrazu testowego ext4 z dfVFS i wspólnej bazy z jednym wpisem NSRL i jednym IOC. Dwa środowiska Pythona 3.15 muszą mieć tę samą wersję interpretera, ten sam katalog źródeł z instalacją edytowalną oraz te same zależności, w tym obsługę systemów plików. Tylko drugie ma zainstalowane rozszerzenie release. Uruchom z katalogu repozytorium poleceniem `python -m scripts.benchmark_full_scan --python ŚCIEŻKA_PYTHON --rust ŚCIEŻKA_PYTHON_Z_RUST`. Oba argumenty wskazują interpretery, również na Windows.
  - Raport wymaga zgodności podsumowań, klasyfikacji, SHA-256, tras detektorów, znanych plików i artefaktów z alertami. Czas obejmuje start CLI. CPU i szczyt sumy RSS procesów potomnych są próbkowane co około 20 ms. Krótkie procesy mogą umknąć, a pamięć współdzielona może być liczona wielokrotnie. Kolejność Python → Rust i mała próbka nie wystarczają do oceny wydajności dużego obrazu.
  - [Testy porównania](../tests/test_benchmark_full_scan.py) i [syntetycznego wznowienia](../tests/test_rust_scan_resume.py) potwierdziły obsługę zmiany silnika, anulowanych wpisów i niepełnego odczytu. Na dostępnym Linuksie izolacja RAW i E01 zatrzymała się na Landlock (errno 38). Nie uzyskano pomiaru pełnego skanu. Potrzebny jest host z działającą izolacją.
  - Po #560 opcja `--fixture fat16` generuje [syntetyczny obraz 8 MiB](../scripts/scan_fixture.py) z 384 plikami od 511 do 4097 bajtów. Wspólny wykaz rozmiarów, typów i SHA-256 pozwala wykryć identyczne pominięcia w obu wariantach. Domyślna próbka ext4 wymaga teraz wszystkich trzech plików, w tym 22-bajtowego `another_file`. Dla tego pliku sprawdzamy format i zgodność skrótu między przebiegami, bez niezależnej wartości referencyjnej.
  - [Test syntetyczny](../tests/test_benchmark_full_scan.py) sprawdził obie tablice FAT, łańcuchy klastrów i zgodność klasyfikacji z Rust oraz bez niego dla tej samej ścieżki obrazu. Uzyskano 384 identyczne wpisy plików, 768 tras, 48 trafień testowej listy NSRL i dwa artefakty (IOC i niezgodne rozszerzenie). Test korzysta z wygenerowanych danych w pamięci. Pełny pomiar z izolacją nadal wymaga działającego Landlock na Linuksie lub obsługiwanego środowiska na innym systemie.
  - [Kontrola alertów i tras](../tests/test_benchmark_full_scan.py) wykrywa też wspólne błędy obu silników. Na FAT16 walidator wcześniej zaakceptował 1 z 2 artefaktów po usunięciu alertu GIF w pliku JPG oraz 769 zamiast 768 tras po powieleniu wpisu. Teraz odrzuca oba wyniki, sprawdza moduł i wagę alertów, rozpoznany typ, rozszerzenie oraz zgodność liczników CLI z bazą. To test walidatora w pamięci, pełne porównanie w izolacji pozostaje otwarte.
- [ ] **R7.5** Podsumować wyniki, regresje i pozostałe ścieżki Python. Oddzielić celowe pozostawienie biblioteki od braku testu. Zakończyć zakres R1–R7 bez dodawania kolejnych etapów.

## Pomiary EVTX

Poniższe wiersze uzupełnia lokalnie `python -m scripts.benchmark_evtx --backend compare --runs 5 --update-plan`. Zwykłe uruchomienie nie zmienia plików. Czas oznacza medianę dekodowania. Szczyt procesu obejmuje również weryfikację, detekcje i śledzenie alokacji. Nie jest to pomiar całego skanu.

| System | Architektura | Python | Próby | Python ms | Rust ms | Python MiB | Rust MiB |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Linux | x86_64 | 3.15.3 | 5 | 373.89 | 257.04 | 53.50 | 54.72 |
| macOS | — | — | — | — | — | — | — |
| Windows | — | — | — | — | — | — | — |

Pierwsze porównanie po [#545](https://github.com/cr3pt/analizator/pull/545) na Linuksie objęło 2286 zgodnych zdarzeń, 25 odzyskanych i 337 trafień na silnik. Dla pojedynczej reguły mediana Sigma wzrosła z 15,34 do 20,95 ms, Tau z 17,30 do 18,43 ms, a Zircolite z 17,38 do 18,86 ms. To sygnał do powtórzenia pomiaru w R4.3. W drugim porównaniu Tau i Zircolite wypadły szybciej z rozszerzeniem, a Sigma i Hayabusa wolniej. Jeden zestaw reguł nie rozstrzyga o wydajności całego silnika.

W tabeli dla Linuksa jest już pomiar po #553. Wcześniej wariant Python wyłączał funkcje rozszerzenia po jego załadowaniu, więc szczyt pamięci mógł obejmować moduł Rust. Teraz porównanie blokuje jego import w procesie Python i [sprawdza oba warianty](../tests/test_benchmark_evtx.py) przed aktualizacją planu. Nie przypisujemy różnic między uruchomieniami wyłącznie tej zmianie.

W bieżącym porównaniu R7.5 na Linuksie dekodowanie trwało o 31% krócej z Rust. Szczyt pamięci procesu był wyższy o 1,22 MiB. Mediana zagnieżdżonej korelacji spadła z 591,06 do 142,09 ms, a wyszukiwania słów z 205,23 do 16,63 ms. Dla pojedynczych reguł Hayabusa (13,42 → 19,44 ms), Tau (18,31 → 19,99 ms) i Zircolite (16,12 → 21,80 ms) Rust wypadł wolniej. Sigma zajęła po zaokrągleniu 18,22 ms w obu wariantach. To pomiary na jednej próbce. Pozostają testy na innych platformach, pełny skan oraz podsumowanie ścieżek Python.

R7.5 po #554 — walidacja danych procesu roboczego pozostaje po stronie Pythona, bo oba warianty przyjmują te same słowniki przed wyborem reguł. Na Linuksie dla 2286 zdarzeń z publicznej próbki [benchmarku EVTX](../scripts/benchmark_evtx.py) porównano naprzemiennie starą i nową funkcję `well_formed` (20 par po rozgrzewce). Mediana walidacji spadła z 3,12 do 1,38 ms z rozszerzeniem i z 2,86 do 1,25 ms bez niego. Z rozszerzeniem mediana całego dopasowania jednej reguły Hayabusa spadła z 14,88 do 12,61 ms. Każdy z czterech silników zachował 337 identycznych trafień w tej samej kolejności. [Testy walidacji](../tests/test_evtx_routes.py) sprawdzają też zliczanie błędnych rekordów przed wyborem reguł. Pomiar izoluje zmianę walidatora i nie rozstrzyga różnic między silnikami z tabeli.

R7.5 po #555 — [porównanie](../scripts/benchmark_evtx.py) i zapis do planu sprawdzają dostępność pięciu funkcji Rust. Wcześniej wystarczało załadowanie rozszerzenia z dekoderem, nawet gdy część detekcji obsługiwał Python. [Testy](../tests/test_benchmark_evtx.py) obejmują niepełne raporty i błędne flagi. Kontrola nie śledzi powrotu do Pythona dla pojedynczej wartości.

W osobnym pomiarze na Linuksie (5 prób, 2286 zdarzeń, mediany Python → wariant z Rust w ms) porównanie pól zajęło 16,51 → 4,76, wyszukiwanie słów 199,00 → 13,63, okno zliczające 18,89 → 8,70 i korelacja zagnieżdżona 619,75 → 144,53. Wolniej wypadły złożony warunek (9,33 → 11,01) oraz pojedyncza reguła Zircolite (16,17 → 22,66). Trzeba jeszcze sprawdzić powtarzalność tych różnic i wyniki na pozostałych platformach.

R7.5 po #556 — dla jednej reguły Zircolite indeks Rust nie jest uruchamiany. Oba warianty przygotowują kolumny w Pythonie. Na publicznej próbce [EVTX](../scripts/benchmark_evtx.py) 594 zdarzenia o ID 4624 miały tylko dwa układy pól. W 40 naprzemiennych parach przed i po zmianie na Linuksie mediana przygotowania kolumn z rozszerzeniem spadła z 6,40 do 3,39 ms. Dopasowanie reguły na 2286 zdarzeniach zajęło 16,78 → 14,10 ms z rozszerzeniem i 14,89 → 13,21 ms bez niego. Zachowano wszystkie 337 trafień i ich kolejność. Zysk dotyczy wspólnej części, a różnica między wariantami wymaga ostrożnej interpretacji.

[Mapa nazw](../tests/test_zircolite_strict.py) żyje przez jeden strumień. Przechowuje do 256 nazw po maksymalnie 128 znaków. Pozostałe kolumny są normalizowane przy każdym użyciu. Wartości zawsze pochodzą z bieżącego zdarzenia.

Profil R3.3 z tej samej próbki wykazał 67 624 wywołania konstruktora Node, w tym węzły szablonów. W gotowych drzewach znalazło się 65 119 węzłów. Utworzenie 67 624 prostych obiektów Node w próbie syntetycznej trwało 26,85 ms (mediana siedmiu prób). To osobny pomiar, którego nie odejmujemy od czasu dekodowania.

### R7.5 — kiedy pracuje Python

Po #557 [benchmark](../scripts/benchmark_evtx.py) w osobnym przebiegu poza pomiarem czasu liczy odpowiedzi Rust (`native_decisions`). Zarówno trafienie, jak i brak trafienia są decyzją. Wynik `None` przekazuje ocenę Pythonowi. [Kontrola raportu](../tests/test_benchmark_evtx.py) odrzuca m.in. porównanie, w którym Rust nie podjął żadnej decyzji dla danej próby porównania pól lub słów. Częściowy udział jest dopuszczalny.

Na Linuksie (5 prób, publiczny EVTX, 2286 zdarzeń) Rust rozstrzygnął 9144 z 9144 porównań pól i 2286 z 2286 wyszukiwań słów. Bez rozszerzenia oba liczniki wyniosły zero. Mediany Python → wariant z Rust wyniosły odpowiednio 15,46 → 4,60 ms i 163,18 → 11,24 ms. Pojedyncze reguły Sigma i Hayabusa w tej serii były wolniejsze z rozszerzeniem (14,85 → 18,56 ms i 15,28 → 15,77 ms). Liczniki dotyczą dwóch wydzielonych operacji, nie całej detekcji.

- **Zgodność wyników.** [Porównania pól](../rust/evtx/src/field_refs.rs) mogą wymagać konwersji typów lub obsługi Unicode w Pythonie. [Wyszukiwanie słów](../rust/evtx/src/predicates.rs) oddaje ocenę Pythonowi po napotkaniu tekstu spoza ASCII. [Testy](../tests/test_rust_field_refs.py) obejmują takie przypadki poza próbką publiczną.
- **Integracja.** Python przygotowuje reguły i pola zdarzeń. [Czytnik EWF](../src/analizator/imageio/ewf.py) korzysta z biblioteki pyewf. Użycie biblioteki jest celowe. Porównanie odczytów E01 w izolacji pozostaje osobnym wymaganiem R6.3.

Po #558 [benchmark](../scripts/benchmark_evtx.py) liczy także wykonania warunku złożonego, aktualizacje okien i łączenia identyfikatorów. W [teście](../tests/test_benchmark_evtx.py) wymuszone przepełnienie powoduje przejście do Pythona bez utraty wyniku. Takie wywołanie nie zwiększa licznika Rust.

| Operacja na publicznym EVTX | Wykonania Rust w przebiegu kontrolnym | Mediana Python | Mediana z Rust |
| --- | ---: | ---: | ---: |
| Warunek złożony | 2286 / 2286 | 12,10 ms | 10,16 ms |
| Okno zliczające | 2089 / 2089 | 20,96 ms | 9,82 ms |
| Okno nadrzędne | 1912 / 1912 aktualizacji i 1900 / 1900 łączeń | 649,51 ms | 134,25 ms |

Linux, pięć prób czasowych. Bez rozszerzenia wszystkie liczniki Rust wyniosły zero. Predykaty składowe warunku i przygotowanie wejścia okna nadrzędnego pozostają wspólne dla obu wariantów. Wyniki nie opisują całego skanu. Nadal brakuje pomiarów R6.3 i R7.2–R7.4.

## Powiązane plany i decyzje

| Dokument | Co zachowujemy w tym planie |
| --- | --- |
| [Plan projektu](PLAN.md) i [zamknięte zadania](ZAMKNIETE.md) | 187 zadań wykonanych, dwa zamknięte bez pełnego wdrożenia. T-022 łączy się z R6 i R7. |
| [Pomiary T-022](BENCHMARK.md) | Pierwsze pomiary dotyczyły 2 GiB RAW i 1 GiB ext4. Zachowujemy wnioski o IPC i ograniczeniach dysku. Zapis E01 pozostaje poza migracją czytników. |
| [Plan DFIR](ROADMAP-DFIR.md) i [walidacja](VALIDATION.md) | 58 zaznaczonych pozycji. 56 i 57 pozostają poza zakresem. Zachowujemy wymogi pochodzenia, odtwarzalności i izolacji. |
| [Plan detekcji](DETEKCJA.md#plan-rozbudowy-detekcji) | Korelacje, logowania, Sigma, Hayabusa, Chainsaw, YARA-X, Zircolite i scalanie wyników wyznaczają przypadki zgodności dla R4. |
| [Plan bezpieczeństwa](../FIX.md) i [etapy skanu](ETAPY-SKANU.md) | Bez eksportu dowodów, zmiany granic procesów ani osłabiania zabezpieczeń. Zachowujemy kolejność NSRL, punkty wznowienia i wyniki po anulowaniu. |
| [Historia migracji Rust](RUST.md) | Szczegółowe pomiary i granice implementacji. Pomiary dotyczą wskazanych wersji. |

## Aktualizacja

W każdym PR serii aktualizujemy ten sam plik. Zaznaczenie wymaga sprawdzonego wyniku i wskazania testu, pomiaru lub zmiany w repozytorium. Częściowe wdrożenie zostawia pustą kratkę i opis brakującego kryterium. Jeśli pomiar nie uzasadnia przeniesienia kodu, dokumentujemy decyzję bez pozornej optymalizacji. Zmiana statusu obowiązuje po scaleniu do `main`.
