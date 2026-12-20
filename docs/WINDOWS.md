# Analiza Windows bez eksportowania plików

Zaznacz **evtx** i **winactivity** w oknie skanowania. Analizator odczytuje dane z badanego woluminu w procesie roboczym. Wyniki zapisuje w sprawie. Do tej analizy nie potrzeba Dockera, kopii EVTX poza obrazem ani instalacji programów Hayabusa, Chainsaw lub Zircolite.

## Stosowanie reguł

W zakładce **Logowania sieciowe** wybierz **Wbudowane reguły EVTX**, **Katalog reguł** albo **Plik reguł**. Kliknij **Zastosuj reguły do sprawy**. Przejdź do widoku **Trafienia reguł EVTX** i rozwiń silnik, regułę oraz komputer. Zaznacz trafienie i wybierz **Rekordy źródłowe**, a następnie **Pokaż na osi czasu**.

Wbudowane reguły wskazują zdalne logowanie interaktywne, wyczyszczenie dziennika Security, utworzenie zadania, instalację usługi ze ścieżką tymczasową, wykrycie zagrożenia przez Defender i zdalne utworzenie wątku zarejestrowane przez Sysmon. Pozostałe zestawy wczytaj z zaufanego katalogu. Zewnętrzne reguły nie są dołączone do programu.

```sh
analizator scan --case sprawa.noindex obraz.E01 --evtx-rules builtin
analizator evtx-rules --case sprawa.noindex --rules ./reguly --show-skipped
analizator evtx-rules --case sprawa.noindex --rules ./rules_windows_merged.json --show-skipped
```

Po skanie opcja `--evtx-rules` sprawdza **wszystkie zapisane EVTX w sprawie**, również wcześniejsze obrazy. Można wielokrotnie przeliczać sprawę po aktualizacji reguł bez ponownego montowania obrazu. Zmieniona treść reguły daje osobny wynik. Klucz deduplikacji obejmuje skrót definicji i ID zdarzenia w sprawie. Odzyskane wpisy zachowują znacznik `recovered`.

| Rodzina | Obsługiwany zakres |
|---|---|
| [Hayabusa i Sigma](https://github.com/Yamato-Security/hayabusa-rules) | YAML z warunkami Sigma, porównywaniem pól (fieldref, equalsfield, endswithfield), base64offset, wide, utf16le/be, expand i korelacjami. Pola systemowe i nazwane pola zdarzenia. Wybrane aliasy, m.in. ProviderName, ComputerName i RecordID. |
| [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw) | YAML `kind: evtx`. Filtry, porównania liczbowe, grupy z and/or/not, nawiasy, all i of dla list map oraz aggregate.count z fields. Mapy oznaczają koniunkcję, listy alternatywę. Dopasowania dokładne, gwiazdka na brzegach tekstu, prefiksy i oraz ? dla dopasowania bez rozróżniania wielkości liter i regex. |
| [Zircolite](https://github.com/wagga40/Zircolite) | Tablica JSON z listą `rule` w schemacie 1 lub 2. Własny parser prostych warunków SELECT * FROM logs WHERE. Obsługuje równość, nierówność, IN, LIKE z ESCAPE, IS NULL, REGEXP, BETWEEN, NOT IN, NOT LIKE, porównania liczb i pól, COLLATE BINARY i NOCASE, nawiasy i logikę AND/OR/NOT. Tekst SQL nie jest przekazywany do bazy sprawy. |

### Korelacje i listy lokalne

Reguły Hayabusa i Sigma mogą odwoływać się do innych definicji przez nazwę lub ID w tym samym zestawie, także w kolejnych dokumentach YAML. Niejednoznaczne i brakujące odwołania trafiają do raportu pominięć. Domyślnie reguły bazowe służą tylko korelacji. Opcja `generate: true` pozwala zachować ich trafienia.

- `event_count` zlicza zdarzenia, `value_count` różne wartości pola. Działa również składnia `count(User) by IpAddress > 3` z opcjonalnym `timeframe`.
- `temporal` wymaga trafienia wszystkich reguł w oknie, a `temporal_ordered` dodatkowo zachowania kolejności. Wynik zawiera ID powiązanych rekordów.
- Okna przesuwają się według czasu zapisanych zdarzeń i obejmują obie granice. Każde kolejne dopasowanie spełniające warunek może dać wynik. Zdarzenia bez czasu są pomijane w korelacjach czasowych. Brak wymaganego pola grupy wyklucza rekord. Grupowanie obejmuje całą sprawę, więc uwzględnij Computer w group-by, gdy chcesz rozdzielić hosty.
- Agregacje Chainsaw oraz count bez okna dają jeden wynik na pasującą grupę po zakończeniu analizy. Wynik wskazuje ostatni rekord grupy. Zaktualizowana liczność lub zmieniona definicja bazowa pozwala zapisać nowy wynik. Poprzednie wyniki pozostają w sprawie.
- Dla `Name|expand: '%hosts%'` przygotuj `config/expand/hosts.txt` w katalogu zestawu lub obok wybranego pliku reguł. Wpisz po jednej wartości w wierszu. Puste wiersze i komentarze zaczynające się od # są pomijane. Brak listy powoduje pominięcie reguły. Dopuszczalny jest jeden rodzaj znacznika na wartość.
- Nowe skany zapisują dodatkowe pola systemowe, m.in. numeryczne Level, Version, Keywords i ExecutionThreadID. Starsze sprawy mogą wymagać ponownego skanowania, jeśli reguły zależą od tych pól.

Formaty tych narzędzi mają szerszą semantykę. Nie ma pełnej interpretacji Tau, zagnieżdżonych korelacji, planów correlation_plan i fulltext Zircolite, funkcji SQL, przekształceń i mapowań wszystkich pól ani pełnej zgodności dialektów regex. Obsługiwane są wartości widoczne w znormalizowanym rekordzie EVTX. Brak pola, inny alias lub typ danych może zmienić wynik. Przed wnioskowaniem o braku zdarzenia sprawdź źródło, liczbę wczytanych reguł oraz przyczyny pominięć. Limit pliku YAML wynosi 1 MiB, JSON 64 MiB. Używaj zaufanych reguł, ponieważ wyrażenia regularne mogą być kosztowne.

## Aktywność na osi czasu

- **Shimcache** pochodzi z klucza AppCompatCache w SYSTEM. Obsługiwane są rekordy 10ts z offsetem w nagłówku, m.in. Windows 10 i 11. Pozycja w pamięci podręcznej i czas modyfikacji pliku pomagają ustalić jego obecność. Sam wpis nie potwierdza uruchomienia. [Przewodnik Microsoft](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf).
- **Amcache** wykorzystuje InventoryApplicationFile i wybrane starsze rekordy Root/File. Czas na osi oznacza ostatni zapis klucza. Pole amcache_sha1 jest identyfikatorem z rejestru, nie wynikiem ponownego haszowania pliku. Zgodność ścieżki na woluminie jest wskazówką. Przy wielu kandydatach program sygnalizuje niejednoznaczność.
- **SRUM** odczytuje mapę aplikacji i SID, użycie zasobów, ruch oraz łączność z SRUDB.dat. W artefaktach wyszukaj `srum_network_total`, aby sprawdzić sumy bajtów dla identyfikatorów aplikacji i użytkownika z danej bazy. Sumy obejmują odczytane wiersze z poprawnymi licznikami, bez datowania sztucznym czasem. [Opis SRUM](https://github.com/libyal/esedb-kb).
- **Rejestr** otwiera się w podglądzie po rozpoznaniu REGF. Strona zawiera do 250 pozycji. Odczytywane są aktywne komórki. Program nie odtwarza dzienników transakcyjnych rejestru ani ESE. Sprawdź flagę dirty i ostrzeżenia skanu. Limity obejmują 128 źródeł na wolumin, 500 tys. kluczy na plik rejestru, 16 MiB na wartość oraz 200 tys. wierszy na tabelę SRUM.

## Odczyt i przeszukiwanie rekordów

Polecenie `windows-records` wypisuje JSONL na standardowe wyjście. Wskaż ścieżkę **wewnątrz** woluminu. Zastosuj `--partition` i `--volume`, jeśli wymaga tego obraz. Pomiń `--query`, aby przeglądać kolejne rekordy bez filtru.

```sh
analizator windows-records obraz.E01 --path '/$MFT' --query '.exe'
analizator windows-records obraz.E01 --path /Windows/System32/config/SYSTEM --query AppCompatCache
analizator windows-records obraz.E01 --path /Windows/System32/sru/SRUDB.dat --query BytesSent
analizator windows-records obraz.E01 --path /Windows/System32/winevt/Logs/Security.evtx --regex --query '^(4624|4625)$'
```

Wyszukiwanie ignoruje wielkość liter i sprawdza nazwy oraz wartości zdekodowanych pól. Domyślny limit wynosi 10 tys. trafień, maksymalny 100 tys. na wywołanie. Rekordy MFT zawierają wybrane metadane. Podgląd wartości binarnych REGF i ESE jest ograniczony do 2048 bajtów, tekstu do 4096 znaków. Wyszukiwanie obejmuje wyświetlaną część. W ESE odczyt obejmuje do 200 tys. wierszy na tabelę. Rekordy przekraczające 512 KiB po serializacji są pomijane z ostrzeżeniem. Wyniki konsoli mogą zawierać dane osobowe.
