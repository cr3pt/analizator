# Korelacja logowań Windows

Dla reguł Hayabusa/Sigma, Chainsaw i Zircolite użyj [lokalnej analizy Windows](WINDOWS.md). Jest dostępna bez eksportowania dzienników z obrazu.

Po skanie z włączonym detektorem `evtx` uruchom polecenie w katalogu, w którym chcesz utworzyć raport. Wskaż istniejącą sprawę. Obraz dysku nie jest już potrzebny.

```sh
analizator correlate --case sprawa.noindex --out logowania.html --json
```

W pliku HTML rozwiń adres IP, aby sprawdzić konta, hosty, typy logowania i liczbę prób. Raport działa lokalnie i zawiera dane osobowe. Program nie nadpisuje istniejącego pliku. Bez `--out` pomija eksport. Opcja `--json` wypisuje podsumowanie i alerty na standardowe wyjście.

## Zakładka Logowania sieciowe

Otwórz sprawę po skanie EVTX. Rozwiń adres IP, konto i komputer. Wybierz węzeł, a po prawej zobaczysz zdarzenia w kolejności czasu. Zaznacz rekord i kliknij **Pokaż na osi czasu**. Możesz dołączyć notatkę lub znacznik do zaznaczonego artefaktu. Zakres dat ustaw na osi czasu. Wyszukiwarka przyjmuje kilka słów, np. `alice 4624`. Przy ponad 500 ścieżkach drzewo, liczby przy węzłach i ich rekordy dotyczą bieżącej strony.

Wpisz `NTLM 4776`, aby wyświetlić [weryfikacje poświadczeń](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4776). Ścieżka prowadzi od stacji źródłowej przez konto do komputera weryfikującego. Dla konta domenowego jest to kontroler domeny. Zdarzenie nie wskazuje docelowego serwera. Kod `0x00000000` oznacza poprawne poświadczenia, inny kod oznacza błąd, a `?` brak rozpoznanego wyniku. Raport HTML grupuje te próby osobno. Pole `ntlm_validations` w podsumowaniu JSON zlicza wszystkie przyjęte próby. Nie wpływają one na sesje, alerty ani filtr wielu hostów.

Filtr **Udane logowania do wielu hostów** wybiera pary IP i konto, dla których istnieją udane logowania do co najmniej dwóch różnych hostów w widocznym okresie. Dla tych par pokazuje także odmowy i wpisy Kerberos. Zdarzenia 4768, 4769 i 4771 wskazują serwer KDC, który zarejestrował żądanie lub błąd. Nie liczymy go jako celu udanego logowania na podstawie samego biletu. Wspólne konto i adres IP nie przesądzają o tożsamości osoby ani ruchu bocznym.

Przycisk **Koreluj całą sprawę** uruchamia w tle analizę wszystkich zapisanych zdarzeń, niezależnie od filtrów widoku. Ustaw próg i okno przed uruchomieniem. **Importuj detekcje** odczytuje wybrany eksport. Wyniki są dostępne w artefaktach. W zakładce korelacji grupa **Ta sama reguła i zdarzenie** łączy trafienia różnych silników, także wbudowanej Sigmy, przy zgodnym UUID i ID artefaktu. Waga grupy jest najwyższą wagą źródłową. Powtórzenie wyniku przez kolejny silnik samo w sobie nie podnosi wagi.

## Sesje i możliwe przejścia między hostami

Po kliknięciu **Koreluj całą sprawę** wybierz widok **Zakończone sesje** lub **Możliwe przejścia między hostami**. Wybierz węzeł i wiersz po prawej. Przycisk **Rekordy źródłowe** przełącza między wynikiem a zdarzeniami, z których powstał. Zaznacz zdarzenie i wybierz **Pokaż na osi czasu**. Filtr dat wybiera sesje według końca i przejścia według czasu logowania docelowego. Rekordy źródłowe mogą wykraczać poza ten zakres.

- Sesja łączy [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) typu 3 lub 10 z [4634](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4634) na tym samym komputerze, przy zgodności konta, typu i lokalnego identyfikatora logowania. Zdarzenia 4608 i 4609 usuwają aktywne sesje hosta. Kolejne logowanie o tym samym identyfikatorze zastępuje poprzednie. Bez 4634 program nie wylicza czasu trwania. Brak wpisów o restarcie i luki w dzienniku ograniczają wiarygodność powiązań.
- Wykrycie przejścia wymaga aktywnej sesji na A, użycia jawnych poświadczeń [4648](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4648) przez jej konto i późniejszego 4624 na B. Analizator porównuje nazwę serwera docelowego, konto z domeną oraz niezerowy TargetLogonGuid z LogonGuid. W oknie musi pozostać dokładnie jedno użycie tego GUID powiązane z aktywną sesją źródłową. Wylogowanie, zamknięcie lub uruchomienie systemu oraz ponowne użycie lokalnego identyfikatora sesji usuwają z porównania wpisy 4648 zakończonych sesji. Dwa użycia tego samego GUID w nadal aktywnych sesjach wykluczają alert. Sama zbieżność adresu IP lub czasu nie wystarcza. Okno dotyczy odstępu 4648 → 4624. Próg liczby prób nie dotyczy tej reguły.
- **To hipoteza do weryfikacji.** Mechanizm może pominąć skrócone nazwy hostów, aliasy, brakujące identyfikatory i niesynchronizowane zegary. Sprawdź operacje administracyjne, źródło połączenia i czas na obu maszynach. Poprawne użycie konta serwisowego może dać taki sam układ zdarzeń.

Wyniki CLI zawierają liczniki `sessions` i `sessions_stored` oraz tablicę `completed_sessions`. Zakończone sesje trafiają do sprawy jako `logon_session` z wagą informacyjną. Liczniki `alerts` i `stored` dotyczą wyłącznie alertów. Zapis jednej analizy w bazie jest atomowy. Ponowne uruchomienie nie powiela tej samej pary lub trójki źródłowych identyfikatorów. Starsze wyniki pozostają w sprawie po dodaniu nowych dowodów.

## Interpretacja

Domyślne okno przesuwne obejmuje 300 sekund, łącznie z granicą. Próg to 5. Zmieniają je `--window` (1–86400 sekund) oraz `--threshold` (2–1000). Dla pierwszych trzech reguł każda grupa ma wspólny adres źródłowy, komputer docelowy i typ logowania 3 (sieciowe) albo 10 (zdalne interaktywne).

| Alert | Kryterium w oknie |
|---|---|
| repeated_failures | Liczba odmów 4625 dla jednego konta osiąga próg. |
| success_after_failures | Po co najmniej tylu odmowach nastąpił sukces 4624 dla tego samego konta. Sukces zeruje serię dla konta. |
| possible_spray | Liczba różnych kont z odmową osiąga próg. Nie wiadomo, czy użyto tego samego hasła. |
| multiple_hosts | Dla tego samego IP i konta liczba różnych komputerów z udanym logowaniem 4624 osiąga próg, łącznie dla typów 3 i 10. Powtórzenie ostatniego zestawu w tym samym oknie nie tworzy kolejnego alertu. |
| possible_lateral_movement | Aktywna sesja na pierwszym hoście i zgodna para 4648 oraz 4624 na dwóch hostach. |

Zweryfikuj alerty na podstawie `artifact_ids` w sprawie. Sprawdź m.in. wspólny NAT, konta usługowe i stare hasła w zadaniach. Przy jednakowym czasie kolejność wyznacza ID artefaktu. Nazwy kont obejmują dostępną domenę. Różnice nazw domen lub komputerów mogą rozdzielić serię, identyczne nazwy hostów mogą ją połączyć.

Licznik `skipped` dla Security 4776 obejmuje rekordy odzyskane, duplikaty oraz brak czasu, stacji, konta lub komputera weryfikującego. Dla 4624/4625 obejmuje inne typy logowania, rekordy odzyskane, brak czasu, konta lub hosta, niepoprawne, lokalne zwrotne i nieokreślone IP oraz duplikaty z tym samym czasem, grupą, kontem, zdarzeniem i numerem rekordu. IPv4 zapisany jako IPv6 mapped jest normalizowany.

Przy poprawnym audycie polecenie dopisuje artefakty `logon_alert` i wpis audytu. Powtórzenie z tymi samymi ustawieniami nie dopisuje alertu dla tej samej reguły i zdarzenia wyzwalającego. Zmiana parametrów tworzy osobny zestaw. Przy uszkodzeniu audytu polecenie zwraca kod 3 i pomija zapis wyników w sprawie.

## Import wyników zewnętrznych

Wskaż jeden plik JSON (tablica obiektów) lub JSONL. Program odczytuje gotowy eksport. Nie uruchamia zewnętrznych silników ani zapytań SQL z pliku.

```sh
analizator import-detections --case sprawa.noindex --engine hayabusa --input hayabusa.jsonl --json
analizator import-detections --case sprawa.noindex --engine chainsaw --input chainsaw.json --json
analizator import-detections --case sprawa.noindex --engine zircolite --input detected_events.json --json
```

Obsługiwane są [Hayabusa](https://github.com/Yamato-Security/hayabusa/blob/main/config/profiles.yaml) z RuleTitle, [Chainsaw hunt](https://github.com/WithSecureOpenSource/chainsaw/blob/master/src/cli.rs) z `kind: individual` oraz `kind: aggregate` (członkowie EVTX w `documents[]`) oraz [Zircolite](https://github.com/wagga40/Zircolite/blob/master/docs/Usage.md) z title i listą matches. Limity na plik wynoszą 16 MiB oraz 50 000 trafień. Podziel większe eksporty na kompletne dokumenty. Licznik skipped_rows obejmuje wiersze bez obsługiwanego trafienia.

Importer szuka jednego żywego rekordu o zgodnym komputerze, kanale, EventID i numerze rekordu. Takie skojarzenie wymaga sprawdzenia czasu, zwłaszcza po wyczyszczeniu dziennika. Przy braku jednoznacznego dopasowania zachowuje wynik bez czasu na osi i bez artifact_id. Oryginalny czas, jeśli dostępny jako tekst, trafia do source_time.

Każde trafienie zachowuje silnik, sumę SHA-256 eksportu i pozycję w pliku. Ponowny import identycznego pliku tym samym silnikiem pomija istniejące pozycje. Zmieniony eksport jest nowym źródłem. Dla Chainsaw pewne powtórzenia z wcześniejszego eksportu można dodatkowo pominąć (patrz poniżej). Wspólny UUID reguły i ID artefaktu dają wspólny group_key. Licznik shared_rule_event pokazuje kolejne trafienia w takiej grupie. Zachowujemy osobne artefakty external_detection. Import wykonaj po skanie EVTX, ponieważ ponowny import nie zmienia wcześniejszych powiązań.

### Regresja całej ścieżki importu

`python -m pytest -q tests/test_detection_import_case.py` sprawdza jedną zapisaną
sprawę. Obejmuje [fikcyjne próbki zgodne z profilami Hayabusa i Chainsaw](../tests/data/import-regression/)
oraz [rzeczywisty eksport Zircolite 4.11.0 z fikcyjnych danych](ZIRCOLITE-EXPORT.md).
Dwa syntetyczne pliki binarne EVTX przechodzą przez produkcyjny parser i komendę
`scan` z testowym odczytem systemu plików. Próba porównuje zapisane identyfikatory,
czasy, pozycje i skróty eksportów z audytem, sprawdza brak dopasowania przy dwóch
równorzędnych rekordach oraz ponowny import zmienionego pliku pod tą samą nazwą.
Sprawdza też, że podgląd pozostawia bajty bazy i audytu bez zmian. Nie jest to
test natywnej izolacji ani walidacja na rzeczywistych materiałach Windows.

### Ponowne dopasowanie po skanie EVTX

```sh
analizator rematch-detections --case sprawa.noindex --json
```

Użyj po dodaniu do sprawy wyników kolejnego skanu EVTX. Polecenie nie wymaga
ponownego dostępu do pliku eksportu. Dla wcześniej niepowiązanego trafienia
szuka jednego nieodzyskanego zdarzenia o zgodnych hoście, kanale, EventID,
numerze rekordu oraz dokładnym czasie źródłowym ze strefą. Podsumowania korelacji,
brak wymaganych pól i niejednoznaczność nie tworzą relacji. Bardzo stare, nietypowane
trafienia Zircolite sprzed wersjonowania parsera nie dają pewności, że zawierały
zdarzenie, a nie nagłówek alertu, więc są pomijane.

Zapis `external_detection_link` wskazuje artefakt z eksportu i zdarzenie EVTX.
Odzwierciedla stan indeksu w chwili próby. Nie modyfikuje wyniku importu ani
zdarzenia, nie dodaje zdarzenia na osi i nie zastępuje wcześniejszego powiązania.
Ponowienie nie dubluje relacji. Operacja jest odnotowana w audycie jako
`rematch_detections`.

### Liczniki importu

Podsumowanie w terminalu i w zakładce **Log** po imporcie w GUI podaje osobno:
powtórzone pozycje identycznego eksportu (`duplicates_exact`), potwierdzone
powtórzenia z innego eksportu Chainsaw (`duplicates_incremental`) oraz
wyniki bez pewnego powiązania z EVTX (`unlinked`). Licznik `linked` i licznik
`unlinked` dotyczą wyników w całym odczytanym eksporcie, także powtórzeń,
nie tylko wpisów zapisanych w tej próbie. Podsumowania alertów Zircolite
(`correlation_summaries`) nie są zdarzeniami i nie zwiększają `unlinked`;
ich członkowie są liczeni osobno.

### Zapis importu

Jeden import zapisuje wszystkie nowe trafienia w tej samej transakcji SQLite.
Błąd przed zatwierdzeniem nie pozostawia części trafień. Przy równoczesnych
importach ponowne sprawdzenie duplikatów następuje pod blokadą zapisu,
bez pomijania przyrostowej deduplikacji Chainsaw.

Razem z wynikami baza utrwala dane oczekującego wpisu audytu. Jeśli program
przerwie pracę po zatwierdzeniu bazy, ponowne otwarcie sprawy do zapisu
uzupełni wpis bez ponownego odczytu eksportu. Jeśli wpis był już dopisany,
nie zostanie zdublowany. Dziennikowany zapis sumy końcowej audytu można
dokończyć, ale uszkodzonej historii Analizator nie przepisuje i nie uznaje
oczekującego wpisu za odnotowany. Podgląd nie uruchamia odzyskiwania.

### Podgląd importu

```sh
analizator import-detections --case sprawa.noindex --engine zircolite --input detected_events.json --preview --json
```

Podgląd używa tego samego parsera, dopasowania i deduplikacji co import, ale otwiera
istniejącą bazę tylko do odczytu. Nie migruje bazy ani nie dopisuje audytu.
`linked` liczy wykryte powiązania, `would_store` nowe pozycje, które można by
zapisać, a `skipped_reasons` podaje jedną przyczynę na wiersz bez obsłużonego trafienia.
`stored` ma zawsze wartość 0. Wynik może się zmienić, jeśli później dojdą wyniki
skanu lub inny import. Uszkodzony audyt zwraca kod 3 i `would_store: 0`.
Bazę przestawioną przez inne narzędzie na tryb WAL podgląd odrzuca, aby SQLite
nie musiał tworzyć plików pomocniczych; standardowe sprawy Analizatora używają
dziennika wycofywania.

### Pochodzenie importu

Nowe artefakty, wyjście `--json` i wpis audytu przechowują ten sam SHA-256
surowych bajtów eksportu, wybrany silnik, `parser_version` Analizatora i
`export_profile` rozpoznany z zawartości (nie z rozszerzenia). Dla Hayabusy
i Chainsaw profile to `json-array` i `jsonl`. Dla Zircolite: `grouped-json`
oraz `legacy-grouped-jsonl` dla wcześniej obsługiwanych obiektów z listą `matches`
w osobnych wierszach. Ten drugi profil nie oznacza obsługi spłaszczonego NDJSON.
[Semantyka korelacji Zircolite](ZIRCOLITE-EXPORT.md) jest osobna.

`engine_version` ma wartość `null`: obsługiwane profile nie zapewniają
wiarygodnego pola z wersją programu generującego plik. Wersja parsera opisuje
interpretację formatu, a nie wersję zewnętrznego narzędzia. Te metadane nie
zmieniają tożsamości trafień i nie są dopisywane wstecz do starszych zapisów.

### Porównanie różnych identyfikatorów reguł

W zakładce **Korelacje** wybierz **Wczytaj mapę reguł…** i wskaż lokalny plik JSON. Używaj
mapy, którą wcześniej sprawdziłeś pod kątem równoważności warunków. Przykład z fikcyjnymi ID:

```json
{
  "version": 1,
  "groups": [{
    "id": "nazwa-porownania",
    "rules": [
      {"engine": "hayabusa", "rule_id": "id-reguly-A"},
      {"engine": "chainsaw", "rule_id": "id-reguly-B"}
    ]
  }]
}
```

Dostępne silniki importu: `hayabusa`, `chainsaw`, `zircolite`. Każde połączenie silnika i ID
może należeć tylko do jednej grupy. Identyfikatory inne niż UUID rozróżniają wielkość liter.
Nowe grupy wymagają różnych ID z co najmniej dwóch silników i zgodnego odnośnika do tego samego
nieodzyskanego zdarzenia EVTX w bieżącej sprawie. Przy porównaniu sprawdzane są też czas, host,
kanał, EventID i numer rekordu. Sam tytuł ani znacznik czasu nie wystarcza do połączenia.
Żadne trafienie nie jest usuwane ani zmieniane. Mapa działa tylko w bieżącym widoku i nie jest
zapisywana do sprawy. Zwykłe grupowanie po identycznym UUID działa nadal bez mapy.

### Agregaty Chainsaw

Importer zapisuje oddzielne trafienie dla każdego obsługiwanego członka EVTX z eksportu
`hunt --json` lub `--jsonl`. Rekord zachowuje pozycję wiersza i członka, ścieżkę dokumentu
z eksportu, czas członka i oddzielny czas agregatu. Zgłoszenie kilku członków nie oznacza
kilku niezależnych alertów. Format odpowiada [Chainsaw v2.18.1](https://github.com/WithSecureOpenSource/chainsaw/blob/a9501263afe05c6ecc7bb9d04e492f9492dfadb4/src/hunt.rs#L83-L130).

Członka można powiązać z osią czasu tylko wtedy, gdy host, kanał, EventID, numer rekordu
i jego własny czas z `Event.System.TimeCreated_attributes.SystemTime` wskazują dokładnie jeden
nieodzyskany wpis. Brak czasu, brak zgodności lub kilka pasujących wpisów oznacza trafienie
bez powiązania. Czas całego agregatu nie zastępuje czasu zdarzenia. Brak ID reguły nie jest
uzupełniany tytułem. Ponowny import tego samego pliku nie tworzy duplikatów.

### Ponowny import zmienionego eksportu Chainsaw

Można ponownie wskazać ten sam plik po dopisaniu trafień, także w zmienionej kolejności.
Importer pomija znane trafienie tylko wtedy, gdy zgadzają się niezerowy UUID reguły, rodzaj
i poziom trafienia oraz ten sam rekord sprawy, powiązany z EVTX na podstawie własnego,
dokładnego czasu i danych zdarzenia. Jeśli brakuje UUID lub pewnego odnośnika albo ta sama
tożsamość występuje wielokrotnie w jednym eksporcie, wpisy są zachowywane osobno.
Nazwa pliku nie służy do porównania.

Pierwotne artefakty zachowują swoje pochodzenie. Audyt zapisuje sumę ponownie importowanego
eksportu i osobne liczniki `duplicates_exact` (identyczna zawartość i pozycja) oraz
`duplicates_incremental` (pewne powtórzenie w zmienionym eksporcie). Pozostałe silniki
zachowują dotychczasowe zasady importu.

## Zestaw reguł zapisany przy wyniku EVTX

Nowe trafienia mają pole `ruleset: {id, sha256}`, tak samo jak odpowiedź
`analizator evtx-rules` i odpowiadający jej wpis audytu. Po zastosowaniu reguł przez
`scan --evtx-rules` ten sam identyfikator i skrót są w wyniku JSON i audycie
`scan_done` jako `evtx_ruleset`. Pole `rules_sha256` polecenia `evtx-rules`
pozostaje dostępne dla dotychczasowych odbiorców.

Identyfikator `evtx-sha256:…` odnosi się do efektywnego zestawu załadowanych reguł:
skrót powstaje z posortowanych odcisków reguł obliczonych przez moduł ładujący.
Nie jest sumą bajtów katalogu ani identyfikatorem konkretnego uruchomienia.
Reguły pominięte nie są częścią zestawu; informacje o nich mają własne liczniki.
Zmiana nazwy pliku lub formatowania bez zmiany załadowanych reguł nie zmienia skrótu.

Przy ponownym dopasowaniu to samo trafienie zachowuje zestaw, z którym zapisano je
po raz pierwszy. Nowe trafienia oznaczane są bieżącym zestawem, a każde uruchomienie
zachowuje własny wpis audytu. Wyników starszych wersji bez pola `ruleset` nie
uzupełniamy na podstawie dzisiejszych plików.

## Powody pomijania reguł EVTX

`analizator evtx-rules` zwraca `skipped_categories_schema: 1` i liczniki
`skipped_categories`, także w audycie uruchomienia. Zliczają po jednej
głównej przyczynie na pominiętą pozycję z dotychczasowego `skipped`; suma
liczników jest równa `skipped`. Opcja `--show-skipped` zachowuje opis
`reasons` i dodaje mapę pozycji na kod `reason_codes`. Przy skanie z
`--evtx-rules` wyniki JSON i wpis `scan_done` zawierają
`evtx_rule_skips: {schema, categories}`.

Kody wersji 1:

- `inactive_rule`, `duplicate_rule`: reguła nieaktywna lub duplikat.
- `unsupported_source`, `unsupported_feature`: nieobsługiwane źródło lub konstrukcja.
- `invalid_rule`, `invalid_file_format`, `input_unreadable`: niepoprawna reguła, błędny format pliku lub brak odczytu.
- `resource_limit`, `dependency_unavailable`, `correlation_dependency`: limit, niespełniona zależność zestawu lub nierozwiązane odwołanie korelacji.

Porównuj wyniki w tej samej wersji schematu. Puste liczniki nie potwierdzają
pokrycia danych. Brak wartości źródłowych i wadliwe zdarzenia są liczone osobno
i nie zmieniają powyższych kategorii.

## Audyt pokrycia LogonTracer i YARA-X

### LogonTracer

Punktem odniesienia jest [lista EVENT_ID](https://github.com/JPCERTCC/LogonTracer/blob/638c1a4e6095cbf530ada057e7403ff8636f601c/logontracer.py#L202) i [obsługa EVTX](https://github.com/JPCERTCC/LogonTracer/blob/638c1a4e6095cbf530ada057e7403ff8636f601c/logontracer.py#L4293-L4565). Spośród 18 identyfikatorów z listy pięć trafia do widoku ścieżek. Polecenie `correlate` uwzględnia dwa w grafie logowań i jeden w osobnym zestawieniu NTLM. To porównanie zakresów wejścia. Nie mierzy skuteczności detekcji.

| Zdarzenia Security | Pokrycie w Analizatorze |
| --- | --- |
| 4624, 4625 | Widok i krawędzie dla typów 3 i 10. Wymagane konto, host, czas i poprawny adres IP inny niż pętla zwrotna i adres nieokreślony. Typ 5 jest poza grafem. |
| 4768, 4769 | Widok Kerberos, bez krawędzi udanego logowania. Widok dodatkowo przyjmuje 4771 spoza listy. |
| 4776 | Osobna ścieżka NTLM z pola Workstation. Nazwa stacji nie zastępuje adresu IP. |
| 4672, 4720, 4726, 4728, 4729, 4732, 4733, 4756, 4757 | Uprawnienia, konta i członkostwa nie wzbogacają grafu. |
| 4719, 4662, 5137, 5141 | Zmiany audytu i operacje katalogowe poza grafem. |
| 1102 | Osobna obsługa w LogonTracer poza listą 18. W Analizatorze osobna reguła `builtin` dla wyczyszczenia dziennika. |

[Model widoku](../src/analizator/gui/logon_model.py) i [korelator](../src/analizator/detect/logons.py) rozróżniają powtórzenia na podstawie ścieżki, czasu i numeru rekordu. Przy braku numeru nie usuwają powtórzeń tą metodą. Korelator wymaga uporządkowania po czasie. Reguły EVTX mogą niezależnie wykrywać zdarzenia poza grafem. Lokalne progi i sesje nie odtwarzają [rankingu PageRank i modelu HMM](https://github.com/JPCERTCC/LogonTracer/blob/638c1a4e6095cbf530ada057e7403ff8636f601c/logontracer.py#L2914-L3020).

#### Porównanie wejść grafu na publicznym dzienniku

[Test na security.evtx z python-evtx](../tests/test_evtx_public.py) sprawdza 583 aktywne logowania 4624. Wszystkie 39 zdarzeń typu 3 mają w polu IP znak `-`. Brak zdarzeń typu 10. Graf i widok ścieżek Analizatora nie tworzą z tych logowań żadnej krawędzi.

W rekordach 755 i 756 (typ 2) występują konto i nazwa stacji przy braku IP. [Kod LogonTracer](https://github.com/JPCERTCC/LogonTracer/blob/638c1a4e6095cbf530ada057e7403ff8636f601c/logontracer.py#L4440-L4510) dopuszcza wtedy nazwę stacji jako źródło. Analizator pomija oba rekordy w grafie sieciowym. Opcjonalny dekoder python-evtx sprawdza pola tych rekordów w XML. To porównanie kryteriów wejściowych z kodem, bez uruchamiania Neo4j, rankingu ani modelu LogonTracer.

### YARA

Analizator używa [interfejsu Python YARA-X](https://github.com/VirusTotal/yara-x/blob/0425d7e633c2435ca91b8c23ae584909e169b124/py/README.md). [API klasycznej YARA](https://github.com/VirusTotal/yara/blob/4d25502506a3681f85ca7f281324878654512484/libyara/include/yara/rules.h) obejmuje też skanowanie procesu. Poniższe ścieżki pracują na bajtach pliku lub zrzutu. Trafienie w pliku EVTX nie wskazuje automatycznie konkretnego zdarzenia.

| Ścieżka | Zakres i ograniczenia |
| --- | --- |
| [Pliki](../src/analizator/plugins/standard/yara_scan.py) | Przydzielone, niepuste pliki. Domyślnie do 64 MiB włącznie. Większe są pomijane z komunikatem. Pierwsze 20 lokalizacji w kolejności wzorców na regułę, z flagą `matches_truncated` od 21. lokalizacji. |
| [Pamięć](../src/analizator/memory/scan.py) | Bloki 16 MiB z zakładką 4096 B. Początki w końcowej zakładce przechodzą do następnego bloku. Ostatni blok obejmuje też końcówkę. Reguła bez lokalizacji może dać wynik w każdym bloku. |

Dla każdej reguły i bloku pamięci lista `matches` zawiera do 20 lokalizacji o najniższych adresach. Pole `phys` wskazuje pierwszą z nich lub początek bloku dla reguły bez lokalizacji. Flaga `matches_truncated` jest prawdziwa, gdy po wyłączeniu trafień przekazanych do następnego bloku pozostaje ponad 20 lokalizacji. W starszych wynikach bez tej flagi nie wiadomo, czy lista 20 lokalizacji jest pełna. Zakładka nie gwarantuje wykrycia warunków wymagających danych z oddalonych bloków.

#### DFIR-38 i DFIR-39: co rzeczywiście sprawdzono na dysku

`scan --yara … --json` oraz wpis audytu `scan_done` zawierają `yara_coverage`
(schemat 1). Konsola wyświetla to samo rozróżnienie bez JSON-a. To dane wykonania,
nie alert i nie stan całego obrazu. Starsze uruchomienia bez tego pola nie mają
potwierdzonego zakresu. Trafienie `yara_match` podaje `scan_range` w bajtach pliku
i osobno `matches_truncated`; skrócenie listy **nie** oznacza, że ucięto skan.

- `files_scanned` i `bytes_scanned` to wyłącznie całe logiczne pliki zaakceptowane
  przez YARA-X, również gdy nie miały trafień. Limit wynosi 64 MiB **włącznie**.
- `files_skipped_size`, `files_read_error` i `files_engine_error` to osobne
  powody braku wyniku. Bajty z niedokończonego odczytu lub błędu silnika są w
  `bytes_read_not_scanned`, nie w sprawdzonym zakresie. Te pominięcia i błędy
  oznaczają wynik częściowy.
- `archive_members: not_scanned`: kontener jest sprawdzany wyłącznie jako
  surowy plik (o ile mieści się w limicie); zawartość nie jest rozpakowywana.
  Odczyt wszystkich bajtów ZIP-a nie jest analizą jego plików wewnętrznych.
  Skan nie uruchamia rozpakowywania ani limitów używanych przy eksporcie archiwów.
- `unallocated_space: not_scanned`: nie skanujemy surowych nieprzydzielonych
  obszarów. `files_skipped_unallocated` zlicza tylko widoczne na liście
  wpisy plików oznaczone jako nieprzydzielone, nie klastry ani ich bajty.
  Puste przydzielone pliki mają osobny licznik `files_skipped_empty`.

W [próbie DFIR-38](../tests/test_yara_disk_coverage.py) YARA-X 1.25.0 otrzymał
syntetyczny plik 64 MiB z jednym markerem przecinającym granicę odczytu 1 MiB,
drugim przy końcu pliku oraz regułą zależną od `filesize`. Dokładne offsety i
długości były takie same jak w bezpośrednim wywołaniu API na tych samych bajtach.
Plik 64 MiB + 1 B nie został odczytany. Test CLI na syntetycznym systemie plików
oddziela 21 lokalizacji z listą obciętą do 20, skompresowany człon ZIP,
nieprzydzielony wpis i krótki odczyt. To nie jest natywny test piaskownicy
ani potwierdzenie zgodności reguł pamięciowych analizowanych blokami.

### Powtórzenie audytu

```sh
python3 -m unittest tests.test_native_coverage tests.test_evtx_public
python3 -m pytest -q tests/test_yara.py
```

[Test](../tests/test_native_coverage.py) używa syntetycznych rekordów i atrap wyników z przykładu `foobar`. Sprawdza granice list, przesunięcia, deduplikację i zakres widoków. Nie wymaga obrazu ani eksportu. Test XML wymaga opcjonalnego `python-evtx==0.8.1`. Testy [YARA-X](../tests/test_yara.py) wymagają pakietu `yara-x` i pytest. Bez tych opcjonalnych silników odpowiednie testy zostaną pominięte.

Na YARA-X 1.25.0 sprawdzono skompilowaną regułę `foobar` na tym samym ciągu bajtów w pliku i w warstwie pamięci z przesunięciem plikowym 512 B i bazą fizyczną 4 GiB. Cztery lokalizacje obejmują początek zakładki i wzorzec przecinający granicę 16 MiB. Test porównuje dokładne przesunięcia, jednokrotne zgłoszenie trafień i wynik po wznowieniu skanu. Osobne przypadki dla 20 i 21 wystąpień sprawdzają flagę skrócenia w obu skanerach.

## Walidacja sprawy wielohostowej

`python -m pytest -q tests/test_multihost_case.py` generuje osobne syntetyczne pliki
`Security.evtx` dla trzech lub czterech hostów. Test używa dekodera EVTX, poleceń `scan`
i `correlate`, bazy SQLite oraz dziennika audytu. Dane plików podaje testowy adapter
systemu plików, bez uruchamiania natywnego workera i bez dostępu do komputerów.

- Gdy istnieje jedno pasujące aktywne źródło, alert odsyła do trzech właściwych rekordów.
  Logowanie innego hosta z tym samym kontem, czasem i GUID nie tworzy drugiego alertu.
- Gdy dwie aktywne sesje na różnych hostach pasują do jednego zdarzenia docelowego,
  test oczekuje braku alertu. Powtórny skan tego samego pliku nie usuwa oryginałów
  ani nie sprawia, że różne źródła z tym samym numerem rekordu stają się jednym.
- Ponowne polecenie `correlate` nie dopisuje alertu ani sesji drugi raz; pliki źródłowe
  pozostają niezmienione.

Ta próba potwierdza przejście od odczytu plików do wyniku w sprawie. Nie potwierdza,
że dany typ logowania lub konfiguracja Windows wytwarza komplet takich zdarzeń.
[Publiczny dziennik referencyjny](../tests/test_evtx_public.py) ma osobne próby zgodności
dekodera, ale nie jest dodatnim wzorcem tej reguły. Pozostaje porównanie z autoryzowanymi,
zarejestrowanymi logami z obu końców tego samego połączenia, z niezależnie znanym
powiązaniem zdarzeń. Bez tego alert pozostaje wskazówką do sprawdzenia, nie dowodem przejścia.

## Plan rozbudowy detekcji

1. **Korelacja** — dostępnych jest pięć reguł i rekonstrukcja zakończonych sesji. Próba syntetyczna od plików do sprawy jest gotowa; pozostaje dodatni wzorzec z rzeczywistych logów obu hostów. Sam typ 3 nie rozstrzyga protokołu.
2. **Graf logowań** — dostępne drzewo w GUI, filtr dat, zdarzenia Kerberos i przejście do osi czasu. Widoki sesji i możliwych przejść prowadzą do rekordów źródłowych.
3. **Sigma** — dodano `cidr` dla IPv4 i IPv6 oraz `base64` dla tekstu UTF-8 z rozróżnianiem wielkości liter. Dostępne są także agregacje i korelacje czasowe w obsługiwanym podzbiorze. Dalsza praca to porównanie pokrycia na szerszym zestawie reguł. Polecenie correlate działa niezależnie od Sigma.
4. **Hayabusa i Chainsaw** — działają lokalne podzbiory filtrów i import podstawowych profili. Lokalny Chainsaw ma obsługę wybranych agregacji. Importer Chainsaw odczytuje także członków agregatów EVTX, niezależnie od lokalnej obsługi reguł.
5. **YARA-X** — zakres dyskowy i skrócone listy są raportowane osobno. Rozpakowywanie archiwów i skan nieprzydzielonej przestrzeni pozostają poza tym trybem.
6. **Zircolite** — działa lokalny podzbiór zapytań i planów korelacji, a import obsługuje podsumowania i osobne zdarzenia składowe w [domyślnym profilu grouped JSON](ZIRCOLITE-EXPORT.md). Zapisywane są profil eksportu i wersja parsera. Nieznana wersja silnika pozostaje nieznana. Dalej: szersze porównanie wybranych profili na danych referencyjnych, nie domyślanie odnośników w formatach bez pewnego lokalizatora.
7. **Scalanie wyników** — dostępne grupy w GUI dla wspólnej reguły i zdarzenia. Dla importowanych trafień o różnych ID dostępna jest jawna mapa reguł; nie wnioskujemy o równoważności bez mapy.
