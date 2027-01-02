# Analizator Rust 0.17.0

Pakiet zachowuje nazwę `analizator-evtx` i API 1. Dostępność każdej funkcji
jest sprawdzana osobno. Tryb pracy pokazuje `analizator --engine-info`.
[Plan migracji i stan zadań](PLAN-RUST.md) · [Instalacja i weryfikacja](INSTALL.md#moduł-rust)

## Wybór silnika w wersji 0.17.0

Przed pierwszym wywołaniem aplikacja sprawdza API i znaczniki ABI kompilacji.
Na CPythonie 3.15 z GIL zgodne rozszerzenie z `ENGINE_ABI` uruchamia domyślnie
również skanowanie, dekodowanie BinXML i obliczenia partiami. Brak pojedynczej
opcjonalnej funkcji pozostawia jej implementację Python. Wybór nie ponawia
rozpoczętego skanu po błędzie. Nie zmieniono izolacji ani uprawnień czytników.

## Wyniki i korelacje w wersji 0.16.0

Przy kompilacji przez Cargo ustaw `PYO3_PYTHON` na pełną ścieżkę interpretera
aplikacji. Moduł podaje ABI wybrane przez PyO3 w `RESULTS_ABI`. Na CPythonie
3.15 z GIL tylko zgodna kompilacja udostępnia funkcje kroku 3. Moduł bez
znacznika lub z innym ABI pozostawia te obliczenia w Pythonie. W tej wersji pozostałe
funkcje na 3.15 pozostają w Pythonie.

Rust grupuje czasy MACB w kolejności pierwszego wystąpienia, publikuje wyniki
przez połączenie SQLite koordynatora i wyznacza powiązania procesów, zapisów
plików i zdarzeń. Python zachowuje normalizację danych źródłowych, serializację
kluczy, opis zdarzeń i zarządzanie transakcją. Błąd publikacji przerywa zapis
razem z kursorem. Indeks tymczasowy zachowuje pierwszy wynik dla pary kolejka
i klucz. Wiersze bez klucza zachowują wszystkie wystąpienia.

## Parsery i detektory w wersji 0.15.0

Krok 2 planu przenosi kolejne obliczenia standardowych wtyczek do bezpiecznych,
ograniczonych funkcji Rust. Rejestr modułu obejmuje formaty LevelDB, Apple LZ4 i
Snappy, REGF, NTFS, journald, Slack, carving oraz routing Deep Search. Detektory
obejmują sygnały ransomware, reguły logowania, Sigma glob, żądania webowe, magazyny
poczty, decyzje TCC i rekordy utmp. Python nadal przygotowuje konfigurację i dane,
a brak funkcji natywnej jawnie wraca do istniejącej implementacji Python.

Nowe wejścia nie otwierają ścieżek, nie zapisują dowodów i odrzucają niepełne lub
nadmiernie długie bufory. Testy obejmują błędne dane i zgodność ścieżki bez modułu;
instalacja podstawowa nadal nie wymaga kompilatora Rust.

W wersji 0.15.0 na lokalnym CPython 3.15 moduł PyO3 był celowo niewłączany w runtime: wykryta
niezgodność konwersji krotek mogłaby zakończyć interpreter bez wyjątku. W tym
środowisku parsery korzystają więc z kompletnego fallbacku Python, a binarny
release build i API pozostają gotowe do ponownej walidacji na zgodnym ABI.

| Obszar | Rust | Python i inne biblioteki |
| --- | --- | --- |
| Skan | Przejście po katalogach TSK, APFS, ISO i UDF, kontrola długości strumieni, podział CPU i RAM, plan etapów NSRL, kontrola kolejności wznowienia, wybór pozostałych detektorów i granic partii wraz z kursorem | Rejestr wtyczek, wykonanie zadań, kontrola przerwania i IPC |
| EVTX | Kontrola granic aktywnych rekordów, podstawianie wartości skalarnych i fragmentów w szablonach, odczyt tablicy podstawień BinXML z typami HexValue, GuidValue i FileTime, zbieranie wartości do wyszukiwania, płaskie pola EventData, ścieżki i wartości prostych liści UserData, dziewięć pól System i wybór atrybutów Tau, typy proste, tablice liczbowe, SYSTEMTIME, formatowanie FILETIME, SID, GUID, UTF-16 | Nietypowe szablony, liście UserData z atrybutem Name lub wieloma fragmentami tekstu, typy specjalne, odzysk i konwersja drzewa na zdarzenie |
| Detekcja | Wybór kandydatów według źródła dla dużych grup, porównania literałów Sigma, korelacje obsługiwane przez rozszerzenie | Kompilacja warunków, wyrażenia regularne, porównania Unicode bez rozróżniania wielkości liter, pozostałe reguły |
| NTFS | Granice wpisów indeksu i odzysk wpisów z niewykorzystanego miejsca, weryfikacja i podmiana końcówek sektorów FILE, INDX, RSTR i RCRD, odczyt rekordów USN v2/v3, nienazwane atrybuty rezydentne MFT i rozmiary nienazwanych strumieni DATA, pola $FILE_NAME i czasy $STANDARD_INFORMATION | Interpretacja transakcji, ostrzeżenia, obsługa nietypowych i uciętych rekordów |
| Klasyfikacja | Dopasowanie sygnatur i walidacja nagłówków PE, Java, Mach-O, TAR, ARJ oraz ZIP | Definicje reguł, interpretacja rozszerzeń |
| NSRL | MD5, SHA-1 i SHA-256 dla wszystkich rozmiarów plików, przechwytywanie nagłówka, obsługa wyników zapytania i decyzja o odroczeniu, przygotowanie trzech kluczy bazy, SHA-256 ścieżek i wyszukiwanie w dużym posortowanym indeksie ścieżek odłożonych do etapu III, również mmap | Połączenie SQLite, transakcje, utrwalenie kolejki i punkty wznowienia |
| Incydent | Sortowanie i kojarzenie zapisu, usunięcia i uruchomienia pliku poza GIL | Izolacja źródła i hosta, prezentacja drzewa procesów, ocena powiązań oraz GUI |
| Obraz w RAM | Kopiowanie zakresów z wielu bloków wprost do bufora wynikowego, współdzielone zakresy odczytu i usuwanie najdawniej używanych stron | Odczyt brakujących fragmentów, izolacja procesów |
| Wyniki | Publikacja partii SQLite z deduplikacją w zakresie źródła i zachowaniem kolejności | Normalizacja artefaktu, obliczanie klucza, projekcja osi czasu i zatwierdzenie transakcji z punktem wznowienia |

Jeśli rozszerzenie jest zainstalowane, aplikacja domyślnie używa dostępnych
funkcji Rust. Instalacja podstawowa nadal działa bez kompilatora. Bufory
należą do jednego skanu. Detektory korzystają z tych samych niezmiennych
stron po stronie procesu obsługującego odczyty. Granice procesów nadal
wymagają IPC. Po błędzie zapisu cała transakcja jest wycofywana.

### R6.3 Odczyty fizyczne przez IPC

Czytnik RAW dla zakresu od 16 KiB na granicy okien i czytnik segmentów
EWF dla zakresu od 32 KiB na granicy stron używają dostępnej funkcji
Rust `join_blocks`. Kopiuje ona fragmenty bezpośrednio do wyniku. Dla
128 KiB przecinających dwa okna RAW odpada 128 KiB pośrednich wycinków.
Pojedyncze trafienie w pamięci podręcznej zwraca wycinek bez listy.
Wersja bez rozszerzenia nadal działa w Pythonie.

Linux x86_64, CPython 3.15.3, release. Dwa procesy połączone potokami,
`Channel` z ramkami ReadRequest i ReadResult oraz serwer bajtów w RAM.
W każdej z 11 serii po rozgrzewce utworzono pustą pamięć podręczną
czytnika, wykonano pierwszy odczyt i 3000 powtórzeń. Tabela pokazuje
mediany przed zmianą i po niej w µs. Zimny odczyt dotyczy pamięci
aplikacji. Liczba wywołań i bajtów IPC nie zmieniła się, a powtórzenia
nie wymagały IPC.

| Źródło i zakres (offset, długość) | Żądania i bajty odpowiedzi | Pierwszy odczyt | Powtórzenie |
| --- | --- | --- | --- |
| Syntetyczny RAW (196608, 131072) | 2 / 524288 | 7667 → 6990 | 8,95 → 4,77 |
| Syntetyczny segment (65413, 131072) | 1 / 196608 | 2777 → 3503 | 7,96 → 7,43 |
| Publiczny ext2.E01 (256, 4096) | 1 / 12122 | 419 → 646 | 0,98 → 0,68 |

Zysk dotyczy powtórzeń. Pierwsze odczyty obu segmentów były wolniejsze
w tej próbie. Wyniki obejmują fizyczne bajty bez dekodowania i bez
dyskowego I/O. Brak Landlock i pyewf uniemożliwił pomiar izolowanego
dekodera. [Testy zakresów](../tests/test_reader_spans.py) obejmują
usuwanie stron z pamięci, końcówki segmentów i niepełny odczyt.

#### Koszt odpowiedzi na pierwszy odczyt

Po pomiarach z #550 proces nadrzędny zapisuje nagłówek, wynik Base64
i końcówkę JSON bez budowania pośredniego tekstu całej odpowiedzi.
Używa standardowego kodera Base64 z Pythona, więc zmiana działa również
bez rozszerzenia. [Testy](../tests/test_ipc_pipe.py) porównują ramki bajt
po bajcie, w tym pusty odczyt i 1 MiB. Odbiornik i granice izolacji
pozostają bez zmian.

Na tych samych zakresach i wersji CPython każdy wariant wykonał 40
odczytów z pustą pamięcią aplikacji, w kolejności ABBA po jednej serii
rozgrzewkowej. Każdy odczyt i powtórzenie z pamięci porównano ze źródłem.
Mediana pierwszego odczytu RAW spadła z 7323 do 5050 µs, syntetycznego
segmentu z 1700 do 1068 µs, a fizycznych bajtów ext2.E01 z 207 do 155 µs.
Dla odpowiedzi 1 MiB szczyt dodatkowych alokacji nadawcy według
`tracemalloc` zmalał z 4 194 550 do 1 398 330 bajtów przy zapisie do
odbiornika bez buforowania. Ten pomiar nie obejmuje dekodera ani
całkowitej pamięci procesu.

### Partie NTFS i carving w wersji 0.13.15

Linux x86_64, CPython 3.15.3, moduł release, odczyt z pamięci. Mediany
dziewięciu przebiegów iteratorów z tworzeniem listy wyników i kontrolą
błędów wyniosły 22,23 ms z Rust i 26,30 ms w Pythonie dla 2048 rekordów
MFT (pierwsze 16 rekordów z publicznego ntfs.raw.gz powtórzone 128 razy).
Dla 16 384 syntetycznych rekordów USN v2 po 80 bajtów uzyskano 38,29
i 54,53 ms. Wyniki i błędy były zgodne. Zachowano obecne dekodery.
Największy zbędny koszt wystąpił w carvingu po kolejnych trafieniach.

Rust rozpoczyna szukanie następnego prefiksu pod wskazanym indeksem
w tym samym oknie. Python ponownie używa też dostępnych bajtów do
sprawdzenia końca pliku. Z wcześniejszym rozszerzeniem dalsze szukanie
w oknie wykonuje regex. Przy pięciu formatach i 256 krótkich PDF co
16 KiB w 4 MiB liczba wywołań czytnika spadła z 528 do 1, a suma
żądanych bajtów z 559 837 048 do 4 194 304. Mediana 24 naprzemiennych
pomiarów z Rust przed i po zmianie wyniosła 31,86 i 4,57 ms. Publiczny
ntfs.raw.gz bez trafień dał 35,55 i 35,77 ms, bez zauważalnego zysku.
Pomiar obejmuje wyszukiwanie zakresów bez przesyłania treści i IPC.

[Testy](../tests/test_rust_batches.py) zamykają iteratory i wznawiają
od kolejnego rekordu lub końca trafienia. Test całego procesu skanu
pozostaje w R7.4.

### UserData w wersji 0.13.14

Rust przechodzi drzewo iteracyjnie, wpisując wartości i odsyłacze do
słowników w kolejności dokumentu. Pomija pośrednią listę liści i osobne
listy dzieci dla każdego węzła. Jednego bufora ścieżki używa do końca
sekcji. Powtórzenie nazwy w innej gałęzi zachowuje kolejny indeks wartości.
Liść z atrybutem Name, złożony tekst lub nazwa niedająca się zakodować
w UTF-8 kierują całą sekcję do Pythona bez publikacji częściowych wyników.
Drzewo pozostaje potrzebne m.in. do tworzenia tekstu źródłowego zdarzenia.

Na Linuksie x86_64 (CPython 3.15.3, release) porównano funkcję `_fields`
z wersją 0.13.13 na tych samych drzewach. Dla 47 sekcji UserData z plików
Security i System mediana czasu konwersji wszystkich sekcji spadła ze 104,77
do 46,03 µs. Dla syntetycznego drzewa z ośmioma grupami po 64 liście
i ośmioma powtarzającymi się nazwami spadła z 855,21 do 324,17 µs.
Wykonano po 20 serii w zmiennej kolejności, odpowiednio po 100 i 20
powtórzeń. Testy porównały 3887 pełnych zdarzeń wraz z pozycjami w pliku
oraz rekordy i komunikaty błędów z uciętych próbek. Pomiar czasu dotyczy
tylko konwersji UserData, która występuje w niewielkiej części tych zdarzeń.

### R4.3 — wybór kandydatów EVTX

Dla grup od 32 reguł z ograniczeniami źródła Python zapamiętuje ostatni
wynik indeksu Rust w obrębie grupy i jednego wywołania skanu. Ponowne użycie
wymaga zgodności całych zbiorów usług i kategorii. Długie nazwy usług
(powyżej 256 znaków) przechodzą przez indeks bez zapamiętywania. Każde
zdarzenie nadal przechodzi pełne dopasowanie wybranych reguł.

Pomiar lokalny `python -m scripts.benchmark_evtx_routes --runs 10` korzysta
z 2286 zdarzeń publicznego pliku Security. W grupie 128 reguł jedna dotyczy
Security, pozostałe wskazują Sysmon przy tym samym EventID. Pomiar obejmuje
skan przygotowanych wierszy bez dekodowania EVTX i kompilacji reguł.
Po rozgrzewce kolejność wariantów zmienia się w każdym przebiegu. Wszystkie
dały 337 zgodnych trafień bez pominięć. Poniżej mediany w ms na Linuksie
x86_64, CPython 3.15.3, rozszerzenie 0.13.13 release.

| Silnik | 1 Python | 1 z Rust | 128 Python | 128 z Rust |
| --- | ---: | ---: | ---: | ---: |
| Hayabusa | 14,99 | 14,84 | 31,38 | 23,49 |
| Sigma | 27,43 | 26,40 | 34,62 | 21,34 |
| Tau | 31,49 | 28,36 | 44,85 | 33,20 |
| Zircolite | 20,27 | 16,61 | 22,72 | 18,87 |

Dla dużej grupy osobne próby na tym samym zestawie źródeł dały 0,13–0,23 ms
dla wywołań pustego indeksu (przybliżenie kosztu przejść Python–Rust),
0,42–1,47 ms dla indeksu 128 reguł i 0,049–0,052 ms dla ponownego
użycia wyboru. Sam warunek na przygotowanych polach zajął 1,23–2,92 ms.
Tych czasów nie należy sumować. Dla pojedynczej reguły indeks pozostaje
wyłączony. Porównanie całych skanów obejmuje też pozostałe funkcje Rust.
Wpływ samego zapamiętywania na pełny czas jest zmienny. Dla Sigma w osobnej
próbie 20 powtórzeń mediana wzrosła z 24,59 do 27,34 ms, a w 60 powtórzeniach
spadła z 21,53 do 20,91 ms. Częste zmiany źródeł ograniczają korzyść.

### Sortowanie tekstu źródłowego w wersji 0.13.13

Przy zbieraniu `source_values_v1` Rust zapisuje klucze sortowania w jednym
buforze na zdarzenie. Zapamiętuje zakresy bajtów UTF-8 i ponownie wykorzystuje
miejsce po posortowaniu każdej grupy. Bufor jest zwalniany po wywołaniu.
Kolejność równych kluczy pozostaje stabilna.

Na 2286 drzewach z `security.evtx.gz` poprzednia implementacja tworzyła
osobne ciągi dla 76 623 niepustych kluczy. Porównano oba moduły release
na tych samych drzewach w jednym procesie (Linux x86_64, CPython 3.15).
W dwóch seriach po 30 prób na wariant przy zmiennej kolejności mediana
czasu `source_values` spadła z 39,60 do 37,46 ms i z 36,41 do 34,75 ms.
Teksty były identyczne. Pomiar obejmuje tylko zbieranie tekstu zdarzeń.

### Typowane podstawienia BinXML w wersji 0.13.12

Rust dekoduje wartości szesnastkowe 32- i 64-bitowe, GUID i FILETIME
bezpośrednio w trakcie odczytu tablicy podstawień. Zwraca te same klasy
Pythona, dzięki czemu Tau zachowuje reguły normalizacji. Zbyt krótkie pola
i zagnieżdżony XML nadal obsługuje parser. Starsze rozszerzenia korzystają
z dotychczasowej funkcji `substitutions`.

Na publicznej próbce `security.evtx.gz` zmiana wyeliminowała 12 599 osobnych
wywołań `_substitution` dla tych typów. Na Linuksie x86_64 (CPython 3.15,
release) mediana czasu `decode` dla 2286 zdarzeń spadła ze 156,15 do
130,37 ms. Po rozgrzewce wykonano po 20 prób w zmiennej kolejności
z włączoną i wyłączoną funkcją `typed_substitutions`. Każdy wynik przeszedł
`verify_events` z `scripts/benchmark_evtx.py`. Czasy były zmienne i dotyczą
wyłącznie dekodowania tej próbki.

### Atrybuty systemowe Tau w wersji 0.13.11

Rust wybiera atrybuty Tau z sekcji System. Obie implementacje korzystają
z tych samych stałych nazw kluczy. Każde zdarzenie otrzymuje własny słownik.
Do wspólnej tabeli nie trafiają nazwy ani wartości z odczytanych rekordów.
Python nadal formatuje typy specjalne, w tym GUID, FILETIME i HexValue.

Na Linuksie x86_64 (CPython 3.15, release) porównano `to_event` z wersją
0.13.10 na tych samych 2286 drzewach z publicznej próbki `security.evtx.gz`.
Mediany czasu w dwóch seriach po 21 prób na wariant spadły z 98,68 do
89,00 ms oraz z 90,51 do 84,61 ms. Wyniki i ich referencyjny SHA-256
pozostały zgodne. Liczba obiektów kluczy w `tau_system` spadła z 9144 do 4.
Po konwersji `tracemalloc` pokazał 6 094 650 zamiast 6 734 730 bajtów.
Pomiar obejmuje alokacje Pythona podczas konwersji po załadowaniu modułów.
Nie mierzy całkowitego zużycia RAM procesu ani czasu skanowania obrazu.

### Pola System w wersji 0.13.10

Rust odczytuje w jednym wywołaniu EventID, EventRecordID, Level, Channel,
Computer, Version, Task, Opcode i Keywords. Wymaga pojedynczych wartości
oraz nieujemnych liczb całkowitych do 64 bitów w pierwszych trzech polach.
Brak pola, inny układ lub starszy moduł powoduje konwersję całej grupy
w Pythonie. Nadal rozróżniamy pustą wartość i brak pola.

Na Linuksie x86_64 (CPython 3.15, release) wszystkie 2286 zdarzeń
z `security.evtx.gz` użyło nowej funkcji. Dla tych samych drzew BinXML
mediany czasu `to_event` spadły ze 100,64 do 90,45 ms oraz z 97,96
do 79,07 ms w dwóch seriach po 21 prób na wariant ze zmianą kolejności.
Wyniki były identyczne. W pomiarze pełnego dekodowania po 20 prób mediana
spadła ze 137,67 do 131,42 ms. Wcześniejszy pomiar wersji roboczej
dał odwrotny wynik, więc przy tym rozrzucie nie można oszacować stałego
przyspieszenia całego dekodera.

### Formatowanie FILETIME w wersji 0.13.9

Rust formatuje czas UTC zdarzeń EVTX z lat 1970–3000, zachowując dziewięć
cyfr części ułamkowej. Wartość liczbowa czasu i sposób skracania tekstu
dla Tau pozostają bez zmian. Poza tym zakresem oraz bez nowego rozszerzenia
Python wykonuje dotychczasową konwersję, włącznie z obsługą błędów platformy.

Na Linuksie x86_64 (CPython 3.15, release) porównano w jednym procesie
metodę `FileTime.__str__` z wersji 0.13.8 i nową metodę z Rust. Po rozgrzewce
wykonano po 20 prób w zmiennej kolejności. Mediana czasu dekodowania 2286
zdarzeń z `security.evtx.gz` spadła ze 179,06 do 163,64 ms (8,6%).
Każdy wynik przeszedł `verify_events` z `scripts/benchmark_evtx.py`.
Czasy pojedynczych prób były zmienne. Wynik dotyczy tej próbki EVTX.

### Fragmenty BinXML w wersji 0.13.8

Rust buduje drzewo szablonu nadrzędnego również wtedy, gdy podstawienie
zawiera listę węzłów lub szablonów. Każdy fragment rozwija dotychczasowa
funkcja `instantiate`. Kolejność dzieci pozostaje bez zmian. Niepusty fragment
z samymi pominiętymi elementami opcjonalnymi zachowuje pusty węzeł rodzica.
Tablice skalarne, mieszane i puste nadal trafiają do Pythona.

Na publicznej próbce `security.evtx.gz` wszystkie 2286 zdarzeń zawierało
zagnieżdżony fragment. Na Linuksie x86_64 (CPython 3.15, release) mediana
czasu `decode` spadła ze 194,99 do 166,33 ms (14,7%). Po rozgrzewce wykonano
po 12 prób w zmiennej kolejności, w tym samym procesie. Porównano plan
udostępniający tylko `render` z planem obsługującym `render_fragments`.
Każdy wynik przeszedł `verify_events` z `scripts/benchmark_evtx.py`.
Pomiar dotyczy dekodowania tej próbki.

### Pola EventData w wersji 0.13.7

Rust buduje słownik pól i osobne wartości Tau dla płaskiego EventData
z unikalnymi nazwami i najwyżej jedną wartością na pole. Python nadal
formatuje typy specjalne. Gdy brakuje nazwy, nazwy się powtarzają lub
występują elementy zagnieżdżone albo wielowartościowe, Python przetwarza
całą sekcję od początku. Wyniki częściowe z Rust nie trafiają do zdarzenia.
UserData i starsze wersje rozszerzenia korzystają z dotychczasowej funkcji.

Na Linuksie x86_64 (CPython 3.15, release) mediana czasu dekodowania
2286 zdarzeń z publicznej próbki `security.evtx.gz` spadła z 255,99
do 198,16 ms (22,6%). Po rozgrzewce wykonano po 11 prób `decode`
z `scripts/benchmark_evtx.py`, naprzemiennie zmieniając kolejność wariantów
z funkcją `flat_fields` i bez niej w tym samym procesie. Każdy wynik
przeszedł `verify_events`. Wyniki dotyczą tej próbki, zależą od rozkładu pól
i obciążenia maszyny. Nie należy porównywać czasów z osobnych sesji.

### Tekst źródłowy EVTX w wersji 0.13.6

Rust zbiera wartości `source_values_v1` przed wzbogaceniem zdarzenia.
Zachowuje kolejność powtarzających się pól Data i pomija ich etykiety Name.
Python nadal formatuje listy i wartości logiczne. Przy braku funkcji w module
lub kluczu z niesparowanym surogatem działa dotychczasowe przejście w Pythonie.

Na Linux x86_64 z CPythonem 3.15 i modułem release mediana czasu dekodowania
2286 zdarzeń z publicznej próbki `security.evtx.gz` spadła z 334,71 do 293,66 ms
(12,3%). W jednym procesie po rozgrzewce wykonano po 11 pomiarów funkcji
`decode` z `scripts/benchmark_evtx.py`, zmieniając kolejność wariantów
z włączoną i wyłączoną funkcją `source_values`. Każdy wynik przeszedł
`verify_events`. Pomiar dotyczy dekodowania bez skanowania obrazu.

### Zagnieżdżone korelacje w wersji 0.13.5

Rust sprawdza powtórzenia identyfikatorów w stałej tablicy, porównując
pełne wartości także przy kolizjach. Pierwszych 127 różnych identyfikatorów
zachowuje kolejność. Ostatnie miejsce pozostaje wymienne, zgodnie z regułą
z wersji 0.12.1. Raporty mogą współdzielić niezmienne liczby z wcześniejszych
wyników bez kopiowania wszystkich list wejściowych.

Etap `nested_window` w `scripts.benchmark_evtx` podaje 1912 wyników
`value_count` do godzinnego okna `event_count`. Pomiar obejmuje tylko
drugie okno. Każdy przebieg sprawdza zgodność z Pythonem, w tym 1900
trafień i 1008 raportów z flagą `evidence_truncated`.

Na Linux x86_64 z CPython 3.15.3 mediana siedmiu przebiegów tego etapu
spadła z 476,56 ms w rozszerzeniu 0.13.4 do 149,38 ms w 0.13.5 (release).
Szczyt alokacji mierzonych przez `tracemalloc` spadł z 4,54 do 2,12 MB.
Ten pomiar nie obejmuje pamięci przydzielanej bezpośrednio przez Rust.

### Okna korelacji w wersji 0.13.4

Dla niezagnieżdżonych `event_count` i `value_count` z przedziałem czasu Rust
utrzymuje jedną kolejkę zdarzeń na grupę. Nakładające się raporty współdzielą
niezmienne identyfikatory. Po przekroczeniu 128 wystąpień raport nadal
zawiera pierwszych 127 identyfikatorów, ostatni i liczbę pominiętych.
Nietypowy czas lub tekst może wymusić przejście na Python. Wtedy program
przenosi aktywne wpisy w kolejności i przetwarza bieżący rekord tylko raz.
Zagnieżdżone korelacje zachowują pełne obiekty dowodowe w Pythonie.

Etap `count_window` benchmarku EVTX liczy różne wartości `SubjectUserSid`
w ruchomym oknie jednej godziny. Dla 2089 wejść uzyskano 1912 identycznych
wyników. W siedmiu przebiegach na Linux x86_64 z CPython 3.15.3 mediana
wyniosła 8,80 ms z Rust release i 19,02 ms w Pythonie. Szczytowe RSS całego
procesu benchmarku wyniosło odpowiednio 56,3 i 55,6 MiB.

### Złożone warunki Sigma w wersji 0.13.3

Python sprawdza składnię i wybiera selekcje. Rust kompiluje operatory
`and`, `or`, `not` i grupy `of` do instrukcji warunkowych. Każda instrukcja
wywołuje jedną selekcję i na podstawie jej wyniku wybiera następną albo
kończy ocenę. Kolejność wywołań pozostaje zgodna z wersją Python.
Duże rozwinięcia wzorców nazw wracają do pełnej oceny w Pythonie, bez
pomijania selekcji. Starsze rozszerzenia nadal korzystają z wersji Python.

Etap `compound` benchmarku EVTX używa tych samych funkcji sprawdzających
pola po obu stronach porównania. Na Linux x86_64 z CPython 3.15.3 mediana
z dziewięciu przebiegów wyniosła 10,51 ms z Rust release i 13,00 ms
w Pythonie. Oba warianty wskazały te same 674 spośród 2286 zdarzeń.
Szczytowe RSS całego procesu benchmarku wyniosło odpowiednio 56,5 i 55,3 MiB.
Pomiar czasu dotyczy jednego złożonego warunku po dekodowaniu zdarzeń.

### Słowa kluczowe Sigma w wersji 0.13.2

Rust sprawdza listy prostych słów ASCII w polach tekstowych zdarzenia.
Każde pole przeszukuje osobno, używając jednego bufora do zmiany wielkości
liter w ramach zdarzenia. Wzorce ze znakami wieloznacznymi, sekwencje
ucieczki oraz porównania wymagające obsługi Unicode pozostają w Pythonie.

Etap `keywords` polecenia `python -m scripts.benchmark_evtx --backend compare --runs 7`
sprawdza osiem nazw procesów w 2286 wcześniej zdekodowanych zdarzeniach.
Na Linux x86_64 z CPython 3.15.3 mediana wyniosła 15,45 ms z rozszerzeniem
release i 190,37 ms w Pythonie. Wszystkie decyzje były zgodne, w tym 547
trafień. Szczytowe RSS całego procesu benchmarku wyniosło odpowiednio
55,5 i 56,2 MiB. Pomiar czasu dotyczy tylko tej selekcji.

### Porównywanie pól w wersji 0.13.1

Rust sprawdza odwołania do innych pól zdarzenia w regułach Sigma i Hayabusa
(`fieldref`, `equalsfield`, `endswithfield`). Przy `all` każde wskazane pole
musi mieć przynajmniej jedną zgodną parę wartości. Python obsługuje m.in.
konwersję liczb, długie listy oraz porównania ignorujące wielkość liter
poza ASCII, gdzie Sigma i Hayabusa stosują różne zasady.

Etap `fieldref` w benchmarku EVTX mierzy cztery warunki na już odczytanych
zdarzeniach. Sprawdza każdą decyzję względem implementacji Python.
W siedmiu przebiegach na Linux x86_64 z CPython 3.15.3 mediana dla 2286
zdarzeń wyniosła 3,244 ms z rozszerzeniem release i 15,919 ms bez niego.
Szczytowe RSS całego procesu benchmarku wyniosło odpowiednio 56,4 i 55,3 MiB.

### Pomiar 0.13.0

Linux x86_64, CPython 3.15.3, kompilacja release, publiczna próbka opisana
poniżej, pięć przebiegów. Mediana dekodowania wyniosła 346,9 ms z Rust
i 417,6 ms w Pythonie. Szczytowe RSS procesu całego benchmarku wyniosło
odpowiednio 56,5 i 55,1 MiB. Obie wersje dały identyczny skrót zdarzeń.
Sama Sigma zajęła odpowiednio 24,6 i 24,0 ms. Ten pomiar nie określa
czasu pełnego skanu obrazu ani wydajności innych platform.

## Kontrola wyników

W katalogu repozytorium z zainstalowanymi zależnościami testowymi i rozszerzeniem wykonaj

```sh
python -m pytest -q tests/test_native_core.py tests/test_evtx_rust.py tests/test_rust_engine.py
python -m scripts.benchmark_evtx --backend compare --runs 5
python -m scripts.benchmark_native
```

Porównanie EVTX korzysta z publicznej próbki repozytorium. Obie ścieżki
sprawdzają skrót wejścia, kompletne wyjście z polem `timestamp_basis`,
kolejność 2286 rekordów (w tym 25 odzyskanych) oraz 337 trafień na silnik.
W pomiarze na macOS ARM64 z CPython 3.15.2 mediana dekodowania z pięciu
przebiegów wyniosła 395 ms w Pythonie i 380 ms z rozszerzeniem.

Mikrotesty sprawdzają wyniki przed pomiarem oraz po każdym przebiegu, poza
mierzonym czasem. Dla 100 000 kluczy ścieżek NSRL warianty `mmap new` obejmują
otwarcie nowego mapowania, 10 lub 10 000 zapytań (połowa trafień) i zamknięcie.
Dłuższa seria obejmuje też budowę indeksu pomocniczego. Wariant `mmap warm`
używa już przygotowanego indeksu. Nowe mapowanie nie opróżnia pamięci podręcznej
systemu. Wiersze `traced bytes` pokazują szczyt alokacji śledzonych przez
`tracemalloc` w oddzielnym przebiegu, łącznie z wynikami, bez stron mapowania
i bez pełnego pomiaru pamięci natywnej. Przy aktywnym śledzeniu są pomijane.

Przykładowe mediany z siedmiu
powtórzeń na tej samej maszynie podano w milisekundach.

| Operacja | Python | Z Rust |
| --- | ---: | ---: |
| 12 000 nagłówków | 4,57 | 0,96 |
| 10 000 wyszukań w indeksie 100 000 kluczy w pamięci | 12,66 | 1,44 |
| Te same wyszukania w mmap | 13,85 | 8,33 |
| Korekta sektorów 4000 rekordów FILE | 2,12 | 0,51 |
| Korekta sektorów 4000 stron RCRD | 5,71 | 0,86 |
| 10 000 rekordów USN v2 | 9,97 | 6,92 |
| Powiązania zapisów i uruchomień z 50 000 przygotowanych zdarzeń | 11,47 | 3,63 |
| Połączenie dwóch fragmentów bloków RAM w odczyt 8 MiB | 0,23 | 0,12 |

Wyniki dotyczą wyłącznie wymienionych operacji. Pomiar całego skanu wymaga
tego samego obrazu, ustawień, baz reguł, wersji programu i warunków cache.
Należy porównać również pokrycie, błędy odczytu, wyniki i zużycie pamięci.

## Odczyt obrazu w wersji 0.4.0

Rust obsługuje kolejkę pilnych bloków, odczyt cykliczny oraz przesuwane okno
pamięci podręcznej. Na macOS i Linuksie zwykłe pliki RAW są czytane bez GIL
bezpośrednio do bufora wynikowego, bez kopiowania bloków między procesami.
Przed i po odczycie sprawdzane są urządzenie, identyfikator pliku, rozmiar
oraz czasy modyfikacji i zmiany metadanych. Windows zachowuje odczyt procesowy.
E01/Ex01 nadal dekoduje izolowany proces. Bez rozszerzenia działa kolejka Python.

## Klasyfikacja i NSRL 0.5.0

Skaner pobiera nagłówek i skróty z jednego strumienia. Po błędzie odczytu
zachowuje dostępny nagłówek, bez powtarzania odczytu i bez częściowego skrótu.
Przed 0.14.0 dla większych plików stosowano hashlib. Na Linuksie x86-64 przy 1 MiB
pomiar samych skrótów dał 3,48 ms dla hashlib i 3,90 ms dla RustCrypto.
Przy 10 000 klasyfikacji po 1 KiB czas spadł ze 132 do 115 ms, a dla
10 000 sprawdzeń w pustej bazie SQLite z 61 do 35 ms (najlepszy z pięciu
przebiegów, CPython 3.15.3). Pomiar nie obejmuje odczytu fizycznego dysku.

## BinXML i MFT 0.6.0

Rust dekoduje także liczby zmiennoprzecinkowe, tablice liczbowe i SYSTEMTIME.
Dla rekordów FILE do 4096 bajtów sprawdza granice atrybutów po korekcie
końcówek sektorów. Gdy potrzebne jest mapowanie, występuje nazwany atrybut
lub nie można potwierdzić poprawności struktury, cały zestaw atrybutów
odczytuje Python z tego samego bufora. Większe rekordy nadal są analizowane.

Linux x86-64, CPython 3.15.3, kompilacja release, dane syntetyczne w RAM.
10 000 dekodowań jednej tablicy 64 liczb UInt32 zajęło 242 ms w 0.5.0
i 13 ms w 0.6.0 (najlepszy z pięciu przebiegów). Dla 10 000 wywołań
parse_record na rekordzie FILE o wielkości 1024 bajtów z SI, FILE_NAME
i 192 bajtami danych mediana sześciu przebiegów spadła z 97 do 70 ms
po włączeniu file_attributes. Oba warianty MFT używały korekty sektorów
w Rust. Wyniki nie opisują czasu pełnego skanu.

## Indeks NSRL i odczyt obrazów 0.7.0

Przy wyszukiwaniu w mapowanym indeksie ścieżek NSRL Rust pobiera ostatnie
do 64 kluczy w jednym wycinku (do 2 KiB). Indeks pozostaje współdzielony.
Odczyt mieszczący się w jednym bloku RAM korzysta bezpośrednio z wycinka
tego bloku. Kolejka, reguły usuwania bloków i izolacja EWF pozostają bez zmian.
Przy otwieraniu VHDX Rust wylicza CRC-32C nagłówków i tablic regionów poza GIL.
Walidację nadal prowadzi Python. Starsze rozszerzenia i instalacje bez Rust
korzystają z dotychczasowej funkcji CRC-32C.

Linux x86-64, CPython 3.15.3, release, mediany z 10 naprzemiennych par
pomiarów 0.6.0 i 0.7.0 na rozgrzanej pamięci podręcznej.

| Operacja | 0.6.0 | 0.7.0 |
| --- | ---: | ---: |
| 4096 wyszukiwań w mmap, 131072 klucze, połowa trafień | 23,39 ms | 18,16 ms |
| Otwarcie ext2.vhdx, info i zamknięcie | 6,30 ms | 0,35 ms |
| 20000 odczytów po 512 B z jednego bloku RAM | 12,11 ms | 9,48 ms |

Wyniki dotyczą tych operacji. Nie obejmują pełnego skanu ani importu bazy NSRL.

## Indeks reguł Sigma 0.9.0

Reguły są indeksowane po `product`, `category` i `service` podczas jednego
przebiegu. Dla każdego zdarzenia Rust zwraca wyłącznie pasujących kandydatów.
Python nadal wykonuje pełne dopasowanie pól, modyfikatorów i korelacji, a przy
braku rozszerzenia używana jest dotychczasowa pętla po regułach.

Linux x86-64, CPython 3.15.3, release, 300 syntetycznych zdarzeń i 1200 reguł.
Trzy pomiary bez indeksu trwały 341 ms, a z indeksem 101 ms. Wyniki reguł
pozostają identyczne. Pomiar nie obejmuje ładowania reguł ani zapisu artefaktów.

## Carving wielu formatów 0.8.0

Dla co najmniej dwóch wbudowanych formatów i okien od 4096 bajtów Rust
wyszukuje poza GIL pierwszy możliwy trzybajtowy początek nagłówka.
Python od tego miejsca sprawdza pełne sygnatury, końce plików i granice
zakresu. Krótsze okna, pojedynczy format i instalacje bez rozszerzenia
korzystają z pełnego wyszukiwania wyrażeniem regularnym.

Linux x86-64, CPython 3.15.3, release. Mediany 10 naprzemiennych par
wywołań list(carve_range(...)) na rozpakowanych buforach w RAM, wszystkie
pięć formatów, z wyłączonym i włączonym filtrem Rust.

| Próbka | Trafienia | Python | Z filtrem Rust |
| --- | ---: | ---: | ---: |
| security.evtx | 0 | 8,36 ms | 2,22 ms |
| ntfs_idx.raw | 0 | 85,03 ms | 18,76 ms |
| Dwa bloki zer po 512 KiB, między nimi PDF i GIF, na końcu ucięty PDF | 2 | 9,70 ms | 1,14 ms |

Pomiar obejmuje wyszukiwanie i walidację w pamięci, bez odczytu dysku
i zapisywania plików. Zysk zależy od rozmieszczenia prefiksów w danych.

## Nazwy i czasy NTFS w wersji 0.9.0

Rust odczytuje z `$FILE_NAME` pełne odwołanie do katalogu nadrzędnego,
nazwę UTF-16LE, przestrzeń nazw, rozmiar, flagi oraz cztery czasy.
Dla `$STANDARD_INFORMATION` przelicza czasy utworzenia, modyfikacji,
zmiany metadanych i dostępu. Zachowuje dokładność FILETIME (100 ns).
Wartość zerowa oznacza brak czasu. Ucięte nazwy są przekazywane
parserowi Python, który zgłasza dotychczasowe błędy.

Na macOS ARM64 z CPython 3.15.2 i pakietem release mediana siedmiu
prób po 10 000 wywołań w pamięci wyniosła 9,29 ms w Pythonie i 3,72 ms
w Rust dla nazwy oraz 3,90 ms i 1,26 ms dla czterech czasów.
W osobnej próbie pełnego `parse_record` na 10 000 syntetycznych rekordów
z nazwą `Zażółć.txt` i czterema bajtami danych mediana spadła z 27,91 ms
do 18,42 ms przy zachowaniu wcześniejszych funkcji Rust w obu wariantach.
Pomiar nie obejmuje odczytu obrazu ani zapisu do bazy.

## Indeks reguł Sigma w wersji 0.10.0

Reguły są indeksowane po `product`, `category` i `service` podczas jednego
przebiegu. Dla każdego zdarzenia Rust zwraca wyłącznie pasujących kandydatów.
W wersji 0.10 Python wykonywał dopasowanie pól, modyfikatorów i korelacji. Przy
braku rozszerzenia używana jest dotychczasowa pętla po regułach.

Linux x86-64, CPython 3.15.3, release, 300 syntetycznych zdarzeń i 1200 reguł.
Trzy pomiary bez indeksu trwały 341 ms, a z indeksem 101 ms. Wyniki reguł
pozostają identyczne. Pomiar nie obejmuje ładowania reguł ani zapisu artefaktów.

## Wersja 0.11.0

- BinXML korzysta z Rust do odczytu definicji szablonów, elementów, atrybutów,
  tekstu i odwołań do podstawień. Python buduje obiekty i obsługuje zagnieżdżone
  szablony oraz nietypowe tokeny. Obie ścieżki stosują te same limity parsera.
- Rust śledzi okna czasowe Sigma, kolejność dopasowań, liczby zdarzeń i różnych
  wartości. Python nadal wybiera grupy, składa dowody i obsługuje reguły bez okna.
- Dla Security 4688 i 4689 Rust uwzględnia host, czas, zakończenie procesu,
  PID i ścieżkę. Powiązania rodzica na tej podstawie wymagają weryfikacji.
  Rust sprawdza również cykle w drzewie procesów.
- NTFS obsługuje nazwane atrybuty i mapowania strumieni DATA, w tym weryfikację
  przebiegów $BadClus. Błędne mapy przechodzą do parsera zgłaszającego przyczynę.
- VHDX korzysta z surowej tablicy BAT na platformach little-endian. Rust
  oblicza zakresy danych i dziur. Odczyt i kontrola długości pozostają w Pythonie.

Testy porównawcze znajdują się w `tests/test_rust_records.py`. Przed ich
uruchomieniem należy zbudować rozszerzenie z tego samego commitu.

## Scalanie dowodów korelacji w wersji 0.12.1

Po osiągnięciu 128 identyfikatorów każdy kolejny identyfikator spoza bieżącej
listy zastępuje ostatnią pozycję. Pierwsze 127 pozostaje bez zmian. Korelacja
dziedziczy też flagę `evidence_truncated` po skróconych wynikach częściowych.
Wersja 0.12.0 usuwała najstarszy wpis, a adapter pomijał odziedziczoną flagę.
Po aktualizacji aplikacja używa Pythona do tego scalania ze starszymi kołami
i dla wartości spoza zakresu `i64`. Zapisane wcześniej wyniki pozostają bez zmian.

Na Linux x86-64 z CPython 3.15.3 mediana pięciu prób po 1000 wywołań
`Evidence.merge` wyniosła 186 ms w Pythonie i 66 ms z Rust. Każde wywołanie
scalało 30 części po 40 kolejnych identyfikatorów (0–1199) w pamięci.
