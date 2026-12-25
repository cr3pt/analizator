# DFIR-40: koszt buforowania pliku w YARA-X

Wersja bazowa to `cf58d317fd569e517821ddd343e7a8d63fbbd07e` (DFIR-38/39).
Stary odczyt zbierał fragmenty, a potem budował drugi pełny bufor przez
`bytes.join`. Nowy odczyt wypełnia jeden rosnący bufor i przekazuje YARA-X
jeden obiekt `bytes`. Limit 64 MiB i pełnoplikowe dopasowanie bez przerw
między fragmentami pozostają bez zmian. Błąd odczytu nadal oznacza, że plik
nie został przeskanowany.

## Wynik

Linux x86-64, Python 3.15.3, YARA-X 1.25.0, pojedynczy przypisany CPU,
pięć osobnych procesów na wariant, naprzemiennie. Każdy skanuje identyczny
syntetyczny plik 64 MiB: znacznik przecina granicę odczytu 1 MiB,
drugi jest na końcu. Czas obejmuje odczyt i skan, bez tworzenia próbki
i kompilacji reguły. RSS to maksimum całego procesu.

| Wariant | Mediana maks. RSS | Mediana czasu | Zakres czasu |
| --- | ---: | ---: | ---: |
| Przed zmianą | 169 712 KiB | 131 ms | 75–584 ms |
| Po zmianie | 106 004 KiB | 54 ms | 48–62 ms |

Szczytowe RSS w tej próbie spadło o **37,5%**. Czas był zmienny,
więc nie przenosimy tego wyniku na pełny skan sprawy. Wszystkie dziesięć
uruchomień zwróciło jeden identyczny artefakt z pozycjami 1 048 574 i 67 108 843,
identyczne liczniki pokrycia i brak błędów. SHA-256 z kanonicznego wyniku:
`16bd04abd502f5dafe5d8fde98dd575f164489a3e59d36b265e1daeadabb5143`.

## Powtórzenie

W obu przebiegach użyj tego samego Pythona i wersji YARA-X. Skrypt jest
w aktualnym katalogu, a `BASE` wskazuje na osobne drzewo źródłowe wersji
bazowej. W każdym przebiegu wykonaj polecenie w świeżym procesie.

```sh
PYTHONPATH="$BASE/src" python scripts/benchmark_yara_file.py
PYTHONPATH=src python scripts/benchmark_yara_file.py
```

Porównaj najpierw `result_sha256`, potem `peak_rss_kib` i `seconds`.
To test samego czytania i skanowania pliku przez produkcyjną ścieżkę YARA-X,
nie benchmark odczytu E01, całej sprawy, innych systemów czy natywnej izolacji.
