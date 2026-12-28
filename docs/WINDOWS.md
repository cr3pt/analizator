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
| [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw) | YAML `kind: evtx`. Filtry, porównania pól i liczb, int, flt, str, grupy z and/or/not, nawiasy, all i of dla pól i grup, indeksowanie tablic oraz aggregate.count z fields. Mapy oznaczają koniunkcję, listy alternatywę. Dopasowania dokładne, gwiazdka na brzegach tekstu, prefiksy i oraz ? dla dopasowania bez rozróżniania wielkości liter i regex. |
| [Zircolite](https://github.com/wagga40/Zircolite) | Tablica JSON z listą `rule` w schemacie 1–4 albo planem `correlation_plan` w wersji 2–4. Własny parser prostych warunków SELECT * FROM logs WHERE. Obsługuje równość, nierówność, IN, LIKE z ESCAPE, GLOB i NOT GLOB, IS NULL, COALESCE z wartością 0 lub 1, REGEXP, BETWEEN, NOT IN, NOT LIKE, porównania liczb i pól, COLLATE BINARY i NOCASE, nawiasy i logikę AND/OR/NOT. Tekst SQL nie jest przekazywany do bazy sprawy. |

### Korelacje i listy lokalne

Reguły Hayabusa i Sigma mogą odwoływać się do innych definicji przez nazwę lub ID w tym samym zestawie, także w kolejnych dokumentach YAML. Niejednoznaczne i brakujące odwołania trafiają do raportu pominięć. Domyślnie reguły bazowe służą tylko korelacji. Opcja `generate: true` pozwala zachować ich trafienia.

Korelacja Sigma może wskazywać inną korelację przez jej `name` lub `id`. Przykładowo reguła `event_count` grupuje nieudane logowania według `User` i osiąga próg 10 w ciągu 10 minut. Reguła `temporal_ordered` dla tego samego użytkownika może następnie wymagać udanego logowania w ciągu 10 minut od osiągnięcia progu. Okno nadrzędne zaczyna się od czasu trafienia korelacji podrzędnej. Wynik zachowuje identyfikatory źródłowych zdarzeń, również z pierwszego okna.

- Łańcuch może mieć do 32 poziomów. Cykle i reguły zależne od błędnych definicji trafiają do raportu pominięć. Opcja `generate` dotyczy bezpośrednio wskazanych reguł.
- [Aliasy pól Sigma](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md#field-name-aliases-example) w `correlation.aliases` pozwalają grupować według różnych pól źródłowych. Przykładowo `internal_ip` może oznaczać `destination.ip` dla błędu HTTP i `source.ip` dla połączenia. Każdy alias musi wystąpić w `group-by` i podać pole dla każdej referencji z `rules`. Przy aliasach obowiązuje limit 4096 par reguła–klucz grupy. Brak wartości pomija daną projekcję. Kolejny poziom otrzymuje wynikowe klucze grupy, w tym `internal_ip`. Aliasy nie służą do zmiany nazwy pola w `condition.field`.
- Pola grupowania (po rozwiązaniu aliasów) oraz pole zliczane przez `value_count` muszą być kluczami grupy każdej wskazanej korelacji. Zagnieżdżone zliczanie przyjmuje jedną korelację jako źródło i zlicza jej kolejne trafienia. Nie odczytuje metryk jako pól zdarzenia.
- Lista dowodów z łańcucha zawiera do 128 unikalnych ID. Flaga `evidence_truncated` sygnalizuje skrócenie listy na dowolnym poziomie. Skrót `correlation_chain_sha256` uwzględnia zmiany definicji pośrednich i bazowych.

- `event_count` zlicza zdarzenia, `value_count` różne wartości pola. Działa również składnia `count(User) by IpAddress > 3` z opcjonalnym `timeframe`.
- `temporal` wymaga trafienia wszystkich reguł w oknie, a `temporal_ordered` dodatkowo ściśle rosnących znaczników czasu. Wynik zawiera ID powiązanych rekordów.
- Okna przesuwają się według czasu zapisanych zdarzeń i obejmują obie granice. Każde kolejne dopasowanie spełniające warunek może dać wynik. Zdarzenia bez czasu są pomijane w korelacjach czasowych. Brak wymaganego pola grupy wyklucza rekord. Grupowanie obejmuje całą sprawę, więc uwzględnij Computer w group-by, gdy chcesz rozdzielić hosty.
- Agregacje Chainsaw oraz count bez okna dają jeden wynik na pasującą grupę po zakończeniu analizy. Wynik wskazuje ostatni rekord grupy. Zaktualizowana liczność lub zmieniona definicja bazowa pozwala zapisać nowy wynik. Poprzednie wyniki pozostają w sprawie.
- Dla `Name|expand: '%hosts%'` przygotuj `config/expand/hosts.txt` w katalogu zestawu lub obok wybranego pliku reguł. Wpisz po jednej wartości w wierszu. Puste wiersze i komentarze zaczynające się od # są pomijane. Brak listy powoduje pominięcie reguły. Dopuszczalny jest jeden rodzaj znacznika na wartość.
- Nowe skany zapisują dodatkowe pola systemowe, m.in. numeryczne Level, Version, Keywords i ExecutionThreadID. Starsze sprawy mogą wymagać ponownego skanowania, jeśli reguły zależą od tych pól.

### Hayabusa i przykłady zdarzeń

Dla reguł oznaczonych `ruletype: Hayabusa` pojedyncza selekcja może występować bez `condition`. Gdy reguła wprost wymaga konkretnego kanału Windows w jedynej wskazanej selekcji, warunek Channel ma pierwszeństwo przed opisem service. Dla pozostałych reguł nadal stosowane są filtry źródła. Rozpoznawane są m.in. kanały PowerShell Core, NTFS, DFSN, VHDMP i Terminal Services Gateway.

W regułach Hayabusy `EventData` wskazuje na `Event.EventData.Data`, także dla listy nienazwanych elementów XML. Nie pobiera wartości z `UserData`. Porównania całych pól przez `equalsfield` i `fieldref` rozróżniają wielkość liter. Porównania fragmentów przez `endswithfield` lub `fieldref` z `startswith`, `endswith` albo `contains` domyślnie zamieniają tekst na małe litery. Zwykłe reguły Sigma zachowują dotychczasowe porównania.

Modyfikator `neq` odwraca wynik porównania pojedynczej wartości, np. `Channel|contains|neq: PowerShell`. Brak pola spełnia negację zwykłego porównania z tekstem. W regułach `ruletype: Hayabusa` zapis `Channel|neq: [Security, System]` wyklucza oba kanały. Warunek `Channel|contains|all|neq: [cur, ity]` pasuje, jeśli brakuje przynajmniej jednego fragmentu. Powtórzenie `neq` nadal oznacza jedną negację. Listy z `neq` w zwykłych regułach Sigma są pomijane.

W Hayabusie `Payload|base64|contains` szuka tekstu zakodowanego bez końcowego dopełnienia. Dodanie `cased` lub `all` do tej kombinacji albo do `base64offset|contains` zmienia sposób dopasowania. [Kod Hayabusy](https://github.com/Yamato-Security/hayabusa/blob/6eb544bb2c1417e75a1a0d50e4bdd1671c87e28e/src/detections/rule/matchers/default_matcher.rs#L235-L252) przechodzi wtedy do porównania oryginalnego tekstu z obsługą symboli wieloznacznych. Na przykład `Payload|base64|contains|cased: Alpha` szuka ciągu `Alpha` z zachowaniem wielkości liter. Czwarty modyfikator tej kombinacji po usunięciu `neq` powoduje pominięcie reguły.

Zapis `CommandLine: {min_length: 100}` wymaga co najmniej 100 bajtów UTF-8 w jednej wartości pola.

W katalogu wybranego zestawu utwórz `config/regex/` i umieść w nim pliki TXT z jednym wyrażeniem regularnym na wiersz. Przykład reguły Hayabusa z filtrem wykluczeń

```yaml
title: Kontrola ścieżki usługi
ruletype: Hayabusa
detection:
  selection:
    EventID: 7045
    ImagePath:
      min_length: 10
      regexes: config/regex/services.txt
      allowlist: config/regex/allowed.txt
```

Wszystkie warunki w mapie muszą być spełnione. Wystarczy jeden pasujący wzorzec z `regexes`. Dowolne dopasowanie w `allowlist` wyklucza rekord. Przy braku pola samo `allowlist` przepuszcza rekord. Puste wiersze są pustymi wzorcami, więc pasują do dowolnego tekstu. Obowiązuje składnia Python re z dodatkową obsługą początkowego `.*(?i)`. Akceptowany jest także prefiks `./rules/config/regex/` wskazujący ten sam katalog. Program nie podąża za dowiązaniami do list. Błąd odczytu lub kompilacji powoduje pominięcie reguły. Zmiana treści użytej listy wpływa na skrót reguły po ponownym wczytaniu. Limity to 128 list na zestaw, 1 MiB i 4096 wierszy na plik oraz 4096 znaków na wzorzec.

Wbudowane aliasy UserData rozróżniają gałęzie XML na podstawie ścieżek z nowych skanów. Przy wczytywaniu katalogu reguł lub pliku program szuka obok niego konfiguracji `config/eventkey_alias.txt` względem katalogu zestawu lub katalogu zawierającego plik. Format CSV ma nagłówek `Alias,EventKey`. Nieprawidłowy plik przerywa ładowanie. Zmiana mapowania wpływa na skrót użyty do deduplikacji trafień Hayabusa i Sigma. Wybierz katalog główny zestawu, aby wczytać wspólną konfigurację.

Pojedyncze trafienia zachowują opis `details` po podstawieniu pól zdarzenia. W szablonach Hayabusy `%Data[1]%` oznacza pierwszy element. Brak wartości jest oznaczony jako `n/a`. W widoku rekordów źródłowych dla korelacji można przejść do zapisanych zdarzeń. Dla nowych liczników z oknem czasowym zapisujemy do 128 identyfikatorów, w tym pierwszy i ostatni. Pole `omitted_artifact_ids` podaje liczbę pominiętych identyfikatorów. Limit nie zmienia wyniku zliczania.

Poniższy skrypt weryfikuje ładowanie lokalnego zestawu i sprawdza każdą regułę z osadzonym przykładem XML na jej własnym przykładzie.

```sh
python3 scripts/check_hayabusa.py /ścieżka/hayabusa-rules
```

Przykłady nie zawsze mają wywołać alarm. Raport rozdziela brak trafienia, błędny XML, brak osadzonego przykładu i reguły wymagające sekwencji. Kod zakończenia dotyczy wczytania reguł. Skrypt nie uruchamia zewnętrznego silnika.

### Chainsaw i Tau

Wartości z EventData, System i UserData są rozdzielone. Nowe skany przechowują ścieżki liści UserData, dzięki czemu można odróżnić pola o tej samej nazwie w różnych gałęziach. W starszych sprawach dostępne są tylko spłaszczone nazwy. Dla starszych wpisów UserData zachowano mapowanie na EventXML. Reguły korzystające z innych gałęzi, np. LogFileCleared i RuleAndFileData, wymagają ponownego skanu. Indeksy tablic zaczynają się od zera.

W tekstowych wzorcach Tau tylko jedna gwiazdka na każdym końcu określa sposób wyszukiwania. Wzorzec `*a*b*` szuka dosłownego fragmentu `a*b`. Cudzysłowy będące częścią wartości wymuszają dokładne dopasowanie, np. zapis YAML `Name: 'i"*Foo*"'` pasuje do `*FOO*`, ale nie do `foo`. Przy prefiksie `i` Tau zamienia wzorzec na małe litery, a w przeszukiwanym tekście ignoruje wielkość liter tylko w ASCII. Dlatego `iStraße` pasuje do `STRAßE`, ale nie do `STRASSE`. Wyrażenia regularne z prefiksem `i?` mają osobne reguły.

Porównania liczbowe obsługują również liczbę po lewej stronie, np. `3 <= int(Event.System.EventID)` czy `2.5 > flt(Event.EventData.Cost)`. Filtr zagnieżdżony może wskazywać obiekt lub tablicę obiektów. Warunki jednej mapy muszą pasować do tego samego elementu tablicy. Lista map oznacza alternatywy. W przypadku EVTX nadal można użyć spłaszczonych ścieżek XML. Program nie rekonstruuje tablic obiektów z osobnych list wartości ani nie rozpakowuje automatycznie tekstu JSON w polu.

W Tau `str(N)` zachowuje tekst bez zmian. Liczby zapisuje bez wykładnika i zbędnej końcówki `.0`, a wartości logiczne jako `true` lub `false`. Filtr `str(N): 1.0` pasuje do liczby `1.0` i tekstu `"1"`. Teksty `"01"` i `"1.0"` mają inny zapis i nie pasują. Do porównań liczbowych użyj `int` lub `flt`.

W mapie pól Tau filtr `flt(Event.EventData.Cost): "<1.0e-6"` dopasuje tekst `"1e-7"`. Wartość pola jest przeliczana na liczbę zmiennoprzecinkową. Bez `flt` taki próg pasuje tylko do wartości typu zmiennoprzecinkowego. W progach tekstowych używaj kropki przed wykładnikiem. W wyrażeniu `condition` zapisz próg jako `0.000001`, ponieważ składnia liczb w tym miejscu nie obsługuje wykładnika.

W warunkach Tau porównuj `flt(N)` z liczbą zmiennoprzecinkową, np. `1.0`, a `int(N)` z całkowitą, np. `1`. Przy konwersji liczby zmiennoprzecinkowej na `int` połówki są zaokrąglane od zera, a wynik ograniczany do zakresu i64. Tekst `"2.5"` nie jest poprawną liczbą całkowitą. Dla `not (int(N) == 1)` obecne pole z tekstem `"abc"` daje trafienie, a brak pola nie daje trafienia. Operandy są sprawdzane od lewej do prawej.

Warunek `not A` wymaga, aby A zwróciło fałsz. Sam brak pola nie wystarcza do wywołania alertu. W Tau operator `or` ma wyższy priorytet niż `and`. Używaj nawiasów przy łączeniu obu operatorów. Funkcja `of(pole, 0)` wymaga braku dopasowań wśród sprawdzonych wartości. Indeks EventID ogranicza zestaw sprawdzanych reguł tylko wtedy, gdy identyfikator jest wymagany przez warunek.

Po instalacji Analizatora z obsługą YAML uruchom w katalogu projektu poniższy test z lokalnymi kopiami obu repozytoriów.

```sh
python3 scripts/check_tau.py /ścieżka/tau-engine/tests/rules /ścieżka/chainsaw/rules/evtx
```

Skrypt sprawdza oznaczone przypadki pozytywne i negatywne Tau oraz ładowanie plików Chainsaw. Rozpoznaje pięć celowo błędnych przykładów wymienionych w tests/invalid.rs. Plik `cast_flt_nested.yml` spoza tej piątki jest zgłaszany jako rozbieżność. Tak jak parser Tau, Analizator odrzuca rzutowanie całej mapy przez `flt`. Po aktualizacji zestawu sprawdź, czy lista tych przykładów się zmieniła. Wynik nie porównuje alertów z uruchomionym programem Chainsaw.

#### Pola wyników i test referencyjny

Dla pojedynczego trafienia Chainsaw pole `display_fields` w danych artefaktu zawiera wartości określone przez sekcję `fields` reguły. Obsługiwane są ścieżki bezpośrednie, tablice Data, proste wartości z obiektów JSON i pary klucz–wartość w kontenerach `kv`. Brakująca wartość, błędny kontener lub nieobsługiwana ścieżka pomija daną kolumnę. Limit wynosi 64 kolumny na regułę. Dotychczas zapisane wyniki pozostają bez zmian.

Plan może korzystać ze wszystkich zdarzeń w tabeli `logs` albo z maksymalnie 16 tabel dla odrębnych kanałów EVTX. Domyślne nazwy to `security`, `system`, `application`, `sysmon`, `powershell` i `defender`. Trzy ostatnie wskazują odpowiednie kanały Operational. W katalogu reguł można dodać plik `config/zircolite_sources.json`, np. `{"custom":"MyApp/Admin"}`. Wielkość liter kanału jest obojętna. Nakładające się źródła w jednym planie są niedozwolone. Każda tabela wymaga pola `row_id`. Analizator sprawdza numer źródła i kanał każdego dowodu. Dla nazwanych tabel lista `artifact_sources` odpowiada kolejności `artifact_ids`.

Nowy skan EVTX zapamiętuje dodatkowo wybrane atrybuty systemowe oraz różnice między standardową reprezentacją danych i reprezentacją używaną przez Chainsaw. Obejmuje to m.in. natywne liczby, szesnastkowe identyfikatory bez zer wiodących, GUID, czas z dokładnością do 100 ns oraz końcowe spacje w nazwanych polach. W starszych sprawach dostępność tych wartości zależy od wersji skanera. Pełne porównanie wymaga nowego skanu.

Aby porównać wynik z plikami referencyjnymi dostarczonymi w [testach Chainsaw](https://github.com/WithSecureOpenSource/chainsaw/tree/master/tests/evtx), uruchom w katalogu projektu poniższe polecenie.

```sh
python3 scripts/check_chainsaw_reference.py /ścieżka/chainsaw/tests/evtx
```

Skrypt odczytuje testowy plik security_sample.evtx, wykonuje regułę Any Logon i porównuje wiersze z oczekiwanym wynikiem hunt oraz wartości pól ze wzorcem JSONL. Opcja `--chainsaw /ścieżka/do/chainsaw` pozwala dodatkowo wywołać zaufaną lokalną binarkę na tej samej próbce. Skrypt nie otwiera bazy sprawy. Kod wyjścia 0 oznacza zgodność tej próbki. Pole `live_chainsaw` wskazuje, czy uruchomiono binarkę.

### Porównanie formatów na publicznym dzienniku

Użyj pliku [security_sample.evtx i wzorca Any Logon](https://github.com/WithSecureOpenSource/chainsaw/tree/4a37bb184298fd55b626effa0f98d9d48e3cef06/tests/evtx) z tej samej wersji Chainsaw. Skrypt sprawdza SHA-256 próbki przed dekodowaniem.

```sh
python3 scripts/check_evtx_public.py /ścieżka/chainsaw/tests/evtx/security_sample.evtx
```

Wśród 10 rekordów wzorzec `clo_hunt_r_any_logon.txt` wskazuje dwa logowania 4624 o numerach 31794 i 31799. Oba dotyczą konta SYSTEM i typu 5. Skrypt sprawdza numery rekordów wraz z powtórzeniami dla samego 4624 oraz dla SYSTEM z typem 5 i 10 (brak trafień). Wykonuje selekcje Hayabusa, Sigma, Tau oraz Zircolite (schemat 1 dla samego ID, 5 dla nazwy i typu). Pominięta reguła oznacza błąd także w próbie negatywnej.

Z czasu logowań wynika dodatkowy test Sigma. Para mieści się w oknie 5 s i nie mieści się w 3 s. Nadrzędna korelacja ma wskazać drugi rekord i zachować oba źródła. Te oczekiwania wyprowadzono z danych Chainsaw. Test obejmuje jeden dziennik i natywne implementacje, bez uruchamiania zewnętrznych silników i bez odczytu obrazu.

Drugą publiczną próbkę z projektu python-evtx sprawdza `python3 -m unittest tests.test_evtx_public` po instalacji projektu. W pliku `tests/data/evtx/security.evtx.gz` jest 2286 rekordów. Zdarzenie 4624 występuje 583 razy w aktywnej części dziennika i 11 razy w odzyskanych danych. Wszystkie 11 numerów występuje również wśród aktywnych logowań. Test porównuje identyfikatory artefaktów, numery rekordów i flagi odzyskania oraz sprawdza unikalność kluczy trafień. Dla konta SYSTEM oczekuje 40 logowań typu 0, 337 typu 5 i żadnego typu 10. Dla aktywnych logowań test porównuje wyniki każdego z czterech formatów ze skrótami SHA-256 list numerów rekordów wyznaczonych z XML przez `python-evtx==0.8.1`. Numery są sortowane liczbowo z zachowaniem powtórzeń. Po zainstalowaniu tej opcjonalnej biblioteki to samo polecenie sprawdzi również wzorce bezpośrednio na próbce. Dla odzyskanych rekordów punktem odniesienia pozostają pola odczytane przez parser Analizatora.

Na tej samej próbce test `test_live_ordered_aliases` łączy aktywne logowania 4624 z późniejszymi zdarzeniami 4672 na tym samym komputerze. Aliasy Sigma łączą `TargetUserName` z `SubjectUserName` i `TargetLogonId` z `SubjectLogonId`. Dla każdego 4672 test wybiera najnowsze **ściśle wcześniejsze** pasujące 4624. Przy równych czasach kilku wcześniejszych logowań rozstrzyga wyższy numer rekordu. Okno 1 s daje 147 par, a 5 s daje 253. Sprawdzane są liczby i skróty SHA-256 uporządkowanych list par z zachowaniem powtórzeń.

Opcjonalny test `test_reference_xml` odtwarza te wyniki niezależnie, porównując wszystkie kombinacje rekordów. Z XML pobiera pola grupowania, a z podstawień BinXML odczytuje surowy FILETIME w jednostkach 100 ns. Oba szablony w tej próbce mają po jednym takim polu. Zdarzenia jednoczesne nie spełniają warunku kolejności. Wcześniejsze logowanie z tej samej grupy może nadal pasować, więc wynik opisuje korelację czasową i sam w sobie nie potwierdza związku przyczynowego.

### Zircolite i wyszukiwanie pełnotekstowe

Reguły mogą porównywać minutę, godzinę, dzień miesiąca, tydzień, miesiąc lub rok z liczbą całkowitą, np. `CAST(strftime('%H', SystemTime) AS INTEGER)>=12`. Obsługiwane są daty i znaczniki ISO z datą w formacie YYYY-MM-DD. SystemTime pochodzi z osi czasu zdarzenia. SQLite uwzględnia przesunięcie strefy i oblicza wynik w UTC. Format `%W` dopuszcza tydzień 00. Osobno rozpoznawany jest wzór pySigma dla tygodnia ISO. Brak lub nierozpoznany czas daje NULL. Do obliczeń służą dwa stałe wyrażenia w prywatnej bazie w pamięci, z wartościami przekazywanymi przez parametry.

Schemat 4 wymaga `"required_sql_functions": ["sigma_cidr_contains"]` w regule, a przy korelacji także w planie. Analizator sprawdza adres IPv4 lub IPv6 względem sieci CIDR. Obsługuje generowane przez pySigma warunki wstępne LIKE, BETWEEN, instr oraz CASE dla CIDR. Dla pojedynczego hosta IPv4 rozpoznaje też porównanie IS z adresem. Błędne adresy i brak wartości dają wynik fałszywy funkcji.

Schemat 5 backendu pySigma SQLite jest obsługiwany częściowo. W `required_sql_functions` podaj funkcje użyte w zapytaniach. Dla planu podaj ten sam zestaw w regule i w `correlation_plan`. Samo CIDR nadal wymaga schematu 4. Reguły z deklaracją `presence` są pomijane, ponieważ zapis EVTX nie odróżnia niezawodnie braku pola od jawnego null.

- Parser reguł rozpoznaje generowane warunki CASE z `sigma_unicode_like` i porównaniami `sigma_casefold`, wyszukiwanie pełnotekstowe Unicode oraz zadeklarowany `regexp`. Wzorzec `Stra_e` pasuje do `Straße`, a `Stra__e` nie pasuje. Porównanie pomija wielkość liter bez normalizacji Unicode.
- Plany mogą dodatkowo stosować `sigma_exact_sum` i `sigma_numeric_cmp`. Suma całkowita poza zakresem i64 jest zapisywana jako tekst dziesiętny. Obecność wartości REAL w oknie zmienia typ wyniku na REAL. Limit tekstu liczby i wzorca Unicode wynosi 16 384 znaki, a porównywanej wartości 1 048 576 znaków. Obowiązują też wcześniejsze ograniczenia zapytań i REGEXP.

W zwykłych zapytaniach `GLOB` rozróżnia wielkość liter. Obsługuje `*`, `?`, literały pySigma `[*]`, `[?]`, `[[]`, zbiory znaków, pojedynczy zakres i negację przez `^`. Klasy zaczynające się od wykrzyknika, złożone zakresy i klauzula ESCAPE dla GLOB nie są obsługiwane.

Duże zapytania mogą zawierać grupy co najmniej ośmiu warunków `LIKE '%tekst%'` dla jednej kolumny połączonych przez `OR` w nawiasach. Analizator łączy je w jedno wyszukiwanie na grupę. Każdy fragment ma do 64 znaków przed rozkodowaniem apostrofów, bez wewnętrznych symboli wieloznacznych i ukośników odwrotnych. Limit wejścia wynosi 262 144 znaki i 32 768 tokenów. Po zgrupowaniu obowiązuje limit 2048 tokenów o łącznej długości do 16 384 znaków. Pozostałe zapytania nadal mają limit 16 384 znaków i 2048 tokenów.

Uruchom `analizator evtx-rules --case sprawa.noindex --rules zestaw.json --show-skipped`. W przypadku planu program sprawdza jego etapy na pustej bazie, a następnie analizuje zdarzenia w prywatnej bazie SQLite w pamięci. Ogranicza odczyt do zadeklarowanych kolumn i wyników wcześniejszych etapów. Tworzeniem tabel i indeksów zarządza Analizator. Program ignoruje `cleanup` i sam usuwa tabele etapów. Opcjonalne zapytanie `diagnostics` podlega tym samym ograniczeniom odczytu i wspólnemu limitowi instrukcji co plan. Pole `plan_diagnostics` w podsumowaniu i audycie zawiera niezerowe liczniki błędnych znaczników czasu (`invalid_timestamp`) i brakujących kluczy grupowania (`missing_group_key`) według reguły. Liczniki z wielu etapów są sumowane, więc to samo zdarzenie może wystąpić więcej niż raz. Zapytanie może zwrócić do 128 wierszy z kolumnami `reason` i `count`. Alert zawiera identyfikatory źródłowych artefaktów, grupę, metrykę i granice okna. Rekordem głównym jest ostatnie zdarzenie.

Plan może korzystać ze wszystkich zdarzeń w tabeli `logs` albo z maksymalnie 16 tabel dla odrębnych kanałów EVTX. Domyślne nazwy to `security`, `system`, `application`, `sysmon`, `powershell` i `defender`. Trzy ostatnie wskazują odpowiednie kanały Operational. W katalogu reguł można dodać plik `config/zircolite_sources.json`, np. `{"custom":"MyApp/Admin"}`. Wielkość liter kanału jest obojętna. Nakładające się źródła w jednym planie są niedozwolone. Każda tabela wymaga pola `row_id`. Analizator sprawdza numer źródła i kanał każdego dowodu. Dla nazwanych tabel lista `artifact_sources` odpowiada kolejności `artifact_ids`.

Nowy skan EVTX zapisuje tekst wartości BinXML przed skróceniem pól. Plan lub reguła w schemacie 3 musi deklarować `source-values-v1` dla pola `_sigma_fulltext` każdej tabeli wymagającej tekstu. Kolejność i reprezentacja wartości BinXML mogą różnić się od danych po konwersji do JSON w innych parserach. Limit tekstu jednego zdarzenia wynosi 64 KiB. Zapis tekstu zwiększa rozmiar sprawy.

W starszych sprawach lub po przekroczeniu limitu tekstu raport `missing_source_values` wskazuje liczbę niekompletnych rekordów dla danej reguły. Reguła pojedynczego zdarzenia pomija taki rekord. Plan pełnotekstowy pomija wtedy całą korelację, aby nie wyciągać wniosków z niepełnego okna. Dla starszych danych wykonaj nowy skan EVTX w osobnej sprawie.

Limity obejmują 64 etapy, 256 kolumn na plan, 512 kolumn łącznie, 10 000 dowodów na alert i 65 536 stron bazy w pamięci. Limit stron nie obejmuje całej pamięci procesu. Po przekroczeniu budżetu instrukcji SQLite analiza przerywa się i transakcja wyników jest wycofywana. Używaj zaufanych zestawów. Plany wymagające niezmapowanych źródeł lub funkcji spoza dozwolonej listy są pomijane.

#### Warunki i indeksowanie

W planach korelacji `REGEXP` przyjmuje wzorzec podany wprost, do 256 znaków. Dozwolone są m.in. zwykły tekst, klasy znaków i kotwice. Parser odrzuca m.in. powtórzenia, grupy, alternatywy i wzorce pobierane z pól zdarzenia. Wartość wejściowa może mieć do 65 536 znaków. Ograniczenia dotyczą funkcji SQLite używanej w planach. Proste reguły nadal korzystają z lokalnego parsera predykatów.

Parser prostych reguł przyjmuje do 2048 tokenów i 16 384 znaków na zapytanie. Rozpoznaje porównania LIKE między polami z sekwencją trzech funkcji REPLACE generowaną przez pySigma. Znaki procentu i podkreślenia w wartości porównywanego pola są traktowane dosłownie. Obsługiwane są nazwy z kropkami w cudzysłowach lub znakach akcentu grawisowego. Pola procesu i procesu nadrzędnego mogą korzystać z nazw plików i linii poleceń zapisanych w zdarzeniu. Nazwa oryginalnego pliku PE wymaga odpowiednich metadanych.

Indeks EventID ogranicza liczbę sprawdzanych reguł, jeżeli każda alternatywa wymaga konkretnego ID lub listy ID. Plany korelacji, warunki pełnotekstowe i reguły bez takiego ograniczenia są sprawdzane niezależnie od indeksu.

Aby porównać wyniki obu trybów na testowym dzienniku Security z repozytorium, uruchom poniższe polecenie z katalogiem zawierającym wyłącznie zestawy Zircolite.

```sh
python3 scripts/check_zircolite.py /ścieżka/do/zestawów
```

Skrypt porównuje zawartość trafień wraz z liczbą powtórzeń. Informuje o duplikatach definicji, pominiętych regułach i niepełnym pokryciu. Podaje czas dopasowania bez wczytywania reguł i parsowania dziennika. Oba przebiegi korzystają z silnika Analizatora.

Formaty tych narzędzi mają szerszą semantykę. Nie ma pełnej interpretacji Tau, wszystkich wariantów korelacji Sigma, wszystkich planów Zircolite, funkcji SQL, przekształceń i mapowań wszystkich pól ani pełnej zgodności dialektów regex. Obsługiwane są wartości widoczne w znormalizowanym rekordzie EVTX. Brak pola, inny alias lub typ danych może zmienić wynik. Przed wnioskowaniem o braku zdarzenia sprawdź źródło, liczbę wczytanych reguł oraz przyczyny pominięć. Limit pliku YAML wynosi 1 MiB, JSON 64 MiB. Używaj zaufanych reguł, ponieważ wyrażenia regularne mogą być kosztowne.

## Prefetch, skróty i Jump Lists

Skan `winactivity` czyta przydzielone pliki na woluminie. Nie otwiera celów skrótów, nie łączy się z udziałami sieciowymi i nie uruchamia zapisanych poleceń.

- **Prefetch** (`prefetch`) podaje nazwę programu, skrót Prefetch, licznik uruchomień i zachowane czasy FILETIME. Na oś trafia pierwszy czas z nagłówka, pozostałe są w `previous_runs_ns`. Obsługiwane pary wersji SCCA i przesunięcia metryk to 17/152, 23/240, 26/304, 30/304, 30/296 i 31/296. Czytnik przyjmuje dane nieskompresowane oraz MAM04 z XPRESS Huffman. Nie odtwarza listy zależności ani użytkownika.
- **LNK** (`lnk`) zwraca dostępne pola LinkInfo i StringData, w tym ścieżki, katalog roboczy i argumenty. Czasy w nagłówku opisują cel skrótu. Nie przypisujemy ich do chwili otwarcia. Dla tekstu ANSI stosujemy CP1252. Nie interpretujemy PIDL ani zawartości ExtraData.
- **Jump Lists** (`jump_list_link`) raportują osadzone LNK. Dla AutomaticDestinations wymagany jest kontener OLE z DestList i strumieniami o nazwach szesnastkowych. Dla CustomDestinations v2 wynik zawiera kategorię i przesunięcie. Pole `app_id` pochodzi z nazwy pliku. Czytnik nie rekonstruuje kolejności MRU ani czasów DestList. Przy błędzie zachowuje już odczytane wpisy i zgłasza ostrzeżenie.

Limity na plik wynoszą 1 MiB dla LNK, 4 MiB dla Prefetch przed i po dekompresji oraz 8 MiB dla Jump List z maksymalnie 4096 skrótami. Łącznie dla tych źródeł na wolumin obowiązuje 256 MiB odczytu i dekompresji, 10 000 plików i 50 000 wyników. Skan zachowuje do 50 szczegółowych ostrzeżeń. Brak wyniku przy nieobsługiwanym wariancie lub przekroczeniu limitu nie wyklucza aktywności.

Podstawy implementacji obejmują [MS-SHLLINK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/747629b3-b5be-452a-8101-b9a2ec49978c), MS-XCA, [opis Prefetch w libscca](https://github.com/libyal/libscca/tree/main/documentation) i [opis Jump Lists w dtformats](https://github.com/libyal/dtformats/tree/main/documentation). [Testy syntetyczne](../tests/test_windows_recent.py) sprawdzają układy pól, kompresję i kontenery. Pełna walidacja na obrazach z różnych wersji Windows pozostaje otwarta.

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

## Wydajność dopasowania EVTX

Silnik przygotowuje widok pól Chainsaw oraz Hayabusa dopiero po wyborze pasującej grupy reguł. Dla Zircolite konwersja czasu i tworzenie pól ECS zależą od potrzeb zapytań. Plany korelacji nadal otrzymują cały strumień zdarzeń. Indeks EventID dla Sigma obsługuje również listy identyfikatorów w pierwszej wymaganej selekcji prostej koniunkcji. Alternatywy i negacje bez obowiązkowego identyfikatora trafiają do zwykłego sprawdzania.

Po instalacji z obsługą YAML uruchom w katalogu repozytorium test z regułami wbudowanymi lub własnym zestawem.

```sh
python3 scripts/benchmark_evtx_rules.py builtin --events 1000000
python3 scripts/benchmark_evtx_rules.py /ścieżka/do/reguł --events 100000
```

Skrypt powtarza 2286 rekordów z testowego Security.evtx, przesuwając czas osi i przydzielając nowe identyfikatory artefaktów. Pola źródłowe pozostają niezmienione. Mierzy generowanie strumienia, analizę i obliczanie skrótu wyników. Odczyt obrazu, ładowanie reguł, dekodowanie EVTX i zapis do bazy sprawy są poza pomiarem. Do porównań stosuj te same pliki reguł w tym samym układzie katalogów. Porównaj liczbę zdarzeń, trafień, pominiętych reguł, braków danych oraz SHA-256 sekwencji wyników. Powtarzanie rekordów może sztucznie zwiększyć liczbę korelacji. Przy dużych planach Zircolite obowiązują limity bazy w pamięci.


## Harmonogram zadań i skróty internetowe

W zwykłym etapie `winactivity` Analizator odczytuje definicje XML z
`Windows/System32/Tasks` oraz odpowiednika w `Windows.old`. Artefakt
`scheduled_task` pokazuje m.in. polecenie, argumenty, konto, wyzwalacze i
stan włączenia. Włączone zadanie z poleceniem w profilu użytkownika,
katalogu tymczasowym lub lokalizacji sieciowej może pojawić się w **ALERTS**
jako wskazówka do weryfikacji. Definicja nie potwierdza uruchomienia.
Ten parser nie czyta binarnego formatu `.job` ani wpisów TaskCache.
Więcej: [schemat Task Scheduler](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema).

Skróty `.url` z poprawną sekcją `InternetShortcut` są zapisywane jako
`internet_shortcut`. Dla HTTP, HTTPS i FTP wynik zawiera schemat, host i
ewentualny port, bez danych logowania, ścieżki, parametrów i fragmentu
adresu. Dla innych typów wynik nie zawiera celu. Program nie otwiera
skrótów ani nie sprawdza adresów w sieci.
Więcej: [Internet Shortcuts](https://learn.microsoft.com/en-us/windows/win32/lwef/internet-shortcuts).
