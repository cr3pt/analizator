# Co robi każdy etap skanu dysku?

Nazwy poniżej odpowiadają wierszom w oknie **Postęp skanów**. Plan zależy od
wybranego trybu, profilu woluminu, detektorów i baz. W oknie [Postęp skanów](OBSLUGA.md#okno-postępu-skanów)
zadania są ułożone według etapów skanu. W obrębie etapu zachowują kolejność planu.
Poniższy katalog opisuje detektory według ich przeznaczenia. Mechanizmy analizy RAM, wyszukiwanie tekstu
oraz analiza wybranego pliku w VM nie są etapami tego skanu.

## macho

`macho` szuka programów i bibliotek w formacie **Mach-O** (macOS, a także inne
platformy Apple). Nie wybiera ich po rozszerzeniu: odczytuje pierwsze **8 bajtów**
przydzielonych zwykłych plików o rozmiarze co najmniej 28 bajtów. Dlatego ten etap
może przejść dużą część drzewa nawet na woluminie NTFS z Windowsem. **Kandydaci**
to pliki przekazane do sprawdzenia, nie rozpoznane binaria i nie alerty.

Gdy nagłówek pasuje, parser odczytuje strukturę binarium i zapisuje m.in.
architekturę (również poszczególne warianty binarium uniwersalnego), typ pliku,
biblioteki, ścieżki ich wyszukiwania oraz dane osadzonego podpisu.
Wskazuje m.in. nieobecny lub uszkodzony podpis, podpis ad hoc, ryzykowne
uprawnienia, brak Hardened Runtime i oznaczenie wykonywalnego stosu.
Poziom alertu zależy również od położenia pliku. Zwykłe informacyjne
trafienia w ścieżkach systemowych są pomijane.

To analiza statyczna. Analizator **nie uruchamia pliku, nie weryfikuje zaufania
do podpisu ani ważności poświadczenia notaryzacji**. Brak podpisu lub ryzykowne
uprawnienie to wskazówka do sprawdzenia, nie dowód złośliwości.
Dla typowego obrazu Windows, gdy nie szukasz plików z platform Apple,
możesz wyłączyć sam detektor `macho` (w CLI: `--no-macho`). Nie wyłącza
to pozostałych detektorów ani YARA i ClamAV.

## Otwarcie, detekcja ogólna i zapis

| Etap | Co robi |
|---|---|
| Otwórz dowód (`open_source`) | Otwiera obraz do odczytu i ustala wybraną partycję oraz widok. Nie jest to liczenie sumy kontrolnej całego obrazu przy rejestracji dowodu. |
| Sygnatury plików (`signatures`) | Porównuje typ rozpoznany z nagłówka z rozszerzeniem. Wskazuje też mylące nazwy, np. dokument z końcowym rozszerzeniem wykonywalnym, lub skrót LNK nazwany jak sąsiedni katalog. Nie jest to skan antywirusowy. |
| Ransomware (`ransomware`) | Szuka śladów skutków ataku, np. notatek z żądaniem okupu oraz grup plików ze zmienionymi rozszerzeniami. Nie potwierdza zaszyfrowania ani rodziny malware. |
| ClamAV (`clamav`) | Sprawdza zawartość plików silnikiem ClamAV z wybranymi sygnaturami. Brak trafienia nie potwierdza bezpieczeństwa; ostrzeżenia wskazują m.in. przekroczone limity. |
| YARA (`yara`) | Dopasowuje wybrany zestaw reguł do zawartości pliku. Trafienie oznacza spełnienie reguły, nie automatyczny werdykt „złośliwy”. |
| Hasze i baza referencyjna (`hashes`) | Liczy skróty kwalifikujących się plików i porównuje je z wybraną bazą, np. NSRL. Zgodność potwierdza dopasowanie do wpisu, nie gwarantuje bezpieczeństwa. |
| Zapis wyniku skanu (`finalize`) | Domyka wynik i zapisuje podsumowanie w audycie sprawy. Ukończone niezależne etapy mogą zapisać trafienia i punkty wznowienia wcześniej. |

## macOS i platformy Apple

| Etap | Co robi |
|---|---|
| `launchd` | Odczytuje konfigurację LaunchAgents i LaunchDaemons, w tym uruchamiany program, argumenty i przesłanki automatycznego startu. |
| `quarantine` | Odczytuje ślady pochodzenia pobranych plików z bazy kwarantanny i atrybutów macOS. Obejmuje też atrybuty źródła i odsyłacza na obsługiwanych systemach plików Linuksa. |
| `tcc` | Odczytuje przyznane i odrzucone uprawnienia prywatności z systemowych i użytkowych baz TCC. Pozwala sprawdzić, która aplikacja otrzymała dostęp do danej usługi. |
| `dsstore` | Czyta nazwy zachowane przez Finder w `.DS_Store`. Nazwa nieobecna obecnie w katalogu może wskazywać plik przeniesiony lub usunięty. |
| `macho` | Analizuje programy i biblioteki Apple. Szczegóły: [macho](#macho). |
| `profiles` | Inwentaryzuje profile konfiguracyjne i zarządzane preferencje. Wskazuje obecność podpisu profilu, nie potwierdza jego ważności. |
| `btm` | Odczytuje pozycje logowania i działania w tle oraz obsługiwane listy ostatnich elementów macOS. |
| `system` | Czyta historię instalacji i wybrane ustawienia, m.in. automatyczne logowanie, polecenia przy logowaniu i wylogowaniu, zaporę aplikacyjną oraz konfigurację Time Machine. |
| `fsevents` | Odczytuje ścieżki i flagi zmian z `.fseventsd`. Te rekordy nie mają własnego czasu: znacznik artefaktu pochodzi z czasu modyfikacji pliku dziennika. |
| `knowledgec` | Odczytuje zdarzenia CoreDuet z `knowledgeC.db`, np. użycie aplikacji, fokus okna i stan blokady. |
| `biome` | Odczytuje obsługiwane strumienie SEGB, znaczniki czasu i dostępne ciągi znaków. Nie interpretuje wszystkich pól każdego strumienia. |
| `unifiedlog` | Czyta dzienniki `.tracev3`; gdy ma potrzebne dane pomocnicze, odtwarza komunikaty i czas zdarzenia. |
| `messages` | Odczytuje historię iMessage i SMS, dane rozmówców oraz powiązania z załącznikami z `chat.db`. |
| `notes` | Odczytuje obsługiwane rekordy Apple Notes: tytuł, daty i dostępny tekst notatki. |
| `keychain` | Odczytuje metadane klasycznych plików pęku kluczy, np. nazwę konta, usługę i daty. Nie odszyfrowuje haseł ani nie analizuje `keychain-2.db`. |
| `spotlight` | Odczytuje metadane z indeksu Spotlight, m.in. nazwy, odtworzone ścieżki i zachowane daty. Indeks nie jest pełnym wykazem zawartości woluminu. |
| `apfsmeta` | Wykazuje klony APFS, pliki rzadkie i firmlinki łączące ścieżki z różnych woluminów. Jest to analiza metadanych, nie zawartości wszystkich plików. |
| `trash` | Czyta kosz macOS. Jeśli zachowały się dane funkcji „Odłóż”, pokazuje pierwotną ścieżkę elementu. |

## Windows i NTFS

| Etap | Co robi |
|---|---|
| MFT (`mft`) | Czyta główną tabelę plików NTFS. Odtwarza dostępne nazwy i ścieżki usuniętych rekordów oraz wskazuje rozbieżności czasów, które warto wyjaśnić. Nie odzyskuje automatycznie zawartości. |
| Dziennik USN (`usnjrnl`) | Odczytuje dziennik zmian NTFS, m.in. nazwy, identyfikatory i przyczyny zmian. Brak wpisu nie wyklucza zdarzenia: dziennik ma ograniczoną retencję. |
| Dziennik transakcji NTFS (`logfile`) | Odczytuje dostępne strony `$LogFile`, operacje na strukturach NTFS i zachowane nazwy. Nie każda operacja ma możliwy do ustalenia czas. |
| `recyclebin` | Odczytuje metadane kosza Windows: pierwotną ścieżkę, czas usunięcia, rozmiar i obecność odpowiadającego pliku z treścią. |
| `pagefile` | Szuka wybranych ciągów znaków i nagłówków PE w `pagefile.sys` i `swapfile.sys`. Sam plik stronicowania nie pozwala przypisać każdego trafienia do procesu. |
| `ntfsindex` | Czyta indeksy NTFS dotyczące m.in. identyfikatorów obiektów, punktów ponownej analizy, limitów i zabezpieczeń. Zachowane resztki nieaktywnych wpisów są oznaczane osobno. |
| `winactivity` | Odczytuje m.in. Prefetch, Shimcache, Amcache, SRUM, skróty LNK i URL, listy skoków oraz definicje Harmonogramu zadań. Sama definicja lub skrót nie dowodzi wykonania. |
| EVTX (`evtx`) | Odczytuje zdarzenia z dzienników Windows. Wskazuje znane typy zdarzeń i rozróżnia zapisane zdarzenia aktywne od odzyskanych. |
| Reguły EVTX (`evtx_rules`) | Stosuje skonfigurowane reguły do zdarzeń Windows już zapisanych w sprawie. To etap po odczycie EVTX; nie czyta ponownie dzienników i nie wymaga woluminu NTFS. |
| `minidump` | Odczytuje metadane znalezionych zrzutów procesów MDMP, np. listę modułów; zwraca uwagę na możliwe zrzuty LSASS. Nie jest to pełna analiza pamięci RAM. |

## Linux, dzienniki i dane aplikacji

| Etap | Co robi |
|---|---|
| `authlog` | Wyodrębnia zdarzenia uwierzytelniania z logów tekstowych, m.in. SSH, sudo i su. |
| `journal` | Odczytuje binarne dzienniki systemd, klasyfikując także rozpoznane zdarzenia uwierzytelniania. |
| `syslog` | Odczytuje ogólne logi tekstowe, m.in. wpisy kernela, usług, zapory i crona. Nie zastępuje `authlog`. |
| `logins` | Odczytuje `utmp`, `wtmp`, `btmp` i `lastlog` Linuksa, m.in. sesje, nieudane logowania i czas ostatniego logowania. |
| `packages` | Odczytuje logi instalacji, aktualizacji i usuwania pakietów (m.in. dpkg, APT, Yum, DNF oraz log instalatora macOS). |
| `shellhistory` | Odczytuje historię poleceń Bash i Zsh. Gdy oba detektory są włączone, łączy w jednym etapie także `cron`. Wpis w historii nie potwierdza powodzenia polecenia. |
| `cron` | Odczytuje zaplanowane zadania systemu i użytkowników. Jest osobnym wierszem, gdy `shellhistory` jest wyłączony. |
| `browsers` | Odczytuje historię odwiedzin i pobrań z obsługiwanych profili Safari, Chromium i Firefox. |
| `webstorage` | Czyta Local Storage, Session Storage i IndexedDB przeglądarek Chromium oraz aplikacji Electron. Może ujawnić nadpisane wpisy zachowane w logach LevelDB. |
| `mail` | Rozpoznaje i kataloguje magazyny poczty, np. PST, OST, OLM, mbox i katalogi pojedynczych wiadomości. Właściwy odczyt wiadomości następuje w podglądzie, na żądanie. |

## SERVERS

| Etap | Co robi |
|---|---|
| `mysql` | Czyta obsługiwane logi i inne ślady MySQL/MariaDB, m.in. binlogi oraz zdarzenia serwera. Nie wykonuje zapisanych instrukcji SQL. |
| Logi PostgreSQL (`postgresql`) | Czyta w znanych lokalizacjach logi CSV, JSON oraz standardowe logi tekstowe. Zachowuje metadane zdarzeń i kod SQLSTATE, nie treść SQL ani komunikatów. |
| Logi Redis (`redis`) | Czyta klasyczne logi serwera i Sentinel (Linux/macOS) oraz obsługiwane rotacje. Zachowuje rolę, PID, poziom i kategorię, nie treść komunikatu. |
| Logi SSH (`ssh`) | Czyta dedykowane logi OpenSSH, w tym `ProgramData/ssh/logs/sshd.log` na Windows. Rozróżnia sukces, odmowę, nieznanego użytkownika i inne obsługiwane zdarzenia. Unixowe logi ogólne nadal czyta `authlog` lub `journal`, a zdarzenia Windows z dziennika systemowego należą do EVTX. |
| Logi IIS (`iis`) | Czyta logi witryn w układzie W3C z katalogów `LogFiles/W3SVC*`, także typowe rotacje. Zapisuje m.in. metodę, ścieżkę bez zapytania, kod odpowiedzi i czas UTC. |
| Logi Apache (`apache`) | Czyta domyślne warianty Common/Combined, typowy log vhostów i nagłówki tekstowych logów błędów w konwencjonalnych lokalizacjach. |
| Logi NGINX (`nginx`) | Czyta domyślne logi dostępu Combined i nagłówki tekstowych logów błędów w konwencjonalnych lokalizacjach. |
| Logi Exchange (`exchange`) | Czyta wybrane układy CSV Exchange Server on-premises: Message Tracking, metadane protokołu SMTP i HTTP Proxy. Nie czyta treści SMTP ani baz EDB. |

Świeży skan w GUI nie zaznacza grupy SERVERS automatycznie. Możesz wybrać
jeden parser, zestaw właściwy dla roli albo **Logi serwerowe**. Zapisany
wybór zachowujemy; **Wszystkie** nadal włącza widoczne etapy. W CLI
dotychczasowe przełączniki `--no-…` pozostają bez zmian.

EVTX identyfikuje Sysmon po zgodnym kanale i dostawcy. Typ zdarzenia oraz
ograniczone pola procesu (m.in. ProcessGuid, PID i nazwa pliku) są dostępne
w artefakcie i jego podsumowaniu. ProcessGuid pomaga powiązać zdarzenia tego
samego procesu bez polegania na ponownie używanym PID. Nie jest to dowód
autentyczności pliku ani automatyczny werdykt o każdym zdarzeniu. Podstawowe
dane EVTX, reguły Sigma i status odzyskanych rekordów pozostają dostępne.

Źródła formatów: [PostgreSQL](https://www.postgresql.org/docs/18/runtime-config-logging.html),
[OpenSSH na Windows](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/enable-openssh-verbose-logging)
i [Sysmon](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events).

## Jak czytać postęp

- **W toku · pula: do N procesów** to przydział dla etapu, nie pomiar zajętych
  w danej chwili rdzeni. **Przejrzane wpisy**, **kandydaci** i **artefakty**
  to trzy różne liczniki. Etap może robić postęp, nie zapisując nowego trafienia.
- Etap może wypisać zero trafień, bo na woluminie nie ma odpowiednich struktur.
  Nie jest to wynik „bezpieczny”. Zależne etapy nadal czekają na dane wejściowe,
  a niezależne mogą nakładać się w granicach wspólnego budżetu CPU i RAM.
- W skanie wstępnym niektóre etapy pojawiają się dwukrotnie: **ETAP II – analiza plików o nieznanym pochodzeniu (brak w bazie NSRL)**
  i **ETAP III – analiza plików o znanym pochodzeniu (istnieją w bazie NSRL)**. To ten sam detektor na dwóch rozłącznych grupach
  wejściowych, po klasyfikacji NSRL, nie dwukrotny skan tego samego pliku.
- Czasy etapów i ich zapis: [Czas etapów skanu](SKAN.md#czas-etapów-skanu).

## Zakres logów usług serwerowych

Detektory z grupy **Aplikacje** analizują pliki w konwencjonalnych
lokalizacjach i rozpoznawanych formatach, także zwykłe rotacje gzip/bzip2.
Nie wczytują konfiguracji usług do ustalania dowolnych ścieżek czy formatów.
IIS nie obejmuje HTTPERR ani centralnego logowania. Nie obsługujemy dowolnego
Apache `LogFormat`, NGINX `log_format` ani dowolnego schematu Exchange.
Tekstowy wpis błędu bez strefy zachowuje czas źródłowy, ale nie jest umieszczany
na osi UTC pod wymyśloną godziną.

Wyniki są lokalnymi artefaktami sprawy. Czytnik pomija wartości parametrów,
nagłówki autoryzacji, cookies, treść SMTP i surowy wolny tekst błędów.
Limity pliku, rozpakowanych danych, linii i wyników są raportowane, jeśli
ograniczą odczyt. Brak wyniku nie wyklucza niestandardowego logu lub usługi.

Punkty odniesienia: [IIS W3C](https://learn.microsoft.com/windows/desktop/Http/w3c-logging),
[Apache HTTP Server](https://httpd.apache.org/docs/2.4/logs.html),
[NGINX](https://nginx.org/en/docs/http/ngx_http_log_module.html),
[Exchange Message Tracking](https://learn.microsoft.com/en-us/exchange/mail-flow/transport-logs/message-tracking)
i [Exchange Protocol Logging](https://learn.microsoft.com/en-us/exchange/mail-flow/connectors/protocol-logging).

### Pokrycie dzienników i historii przeglądarek

Skan nie kończy odczytu dozwolonego formatu po osiągnięciu domyślnej liczby
zdarzeń. EVTX, systemd journal, FSEvents, tracev3 i logi serwerowe są czytane
porcjami. Wymogi formatu i bezpieczny rozmiar pojedynczej struktury nadal
obowiązują: nieodczytane wpisy i zbyt duże struktury zgłaszają ostrzeżenia,
z nazwą pliku oraz wierszem lub pozycją, gdzie parser potrafi ją wskazać.
Skrócenie zapisywanego pola odróżniamy od ograniczenia liczby sprawdzonych wpisów.

Skan przeglądarek nie ma już ogólnego progu liczby wierszy historii ani
liczby wpisów magazynu Chromium. Analizatory SQLite (przeglądarki, DEEP SEARCH
oraz Messages, Notes, KnowledgeC, TCC i kwarantanna macOS) nie ograniczają
rozmiaru głównej bazy ani powiązanego WAL. Odczytują strony z dowodu bez zapisu
i uwzględniają tylko ramki WAL do ostatniej transakcji z prawidłową sumą
kontrolną. Brak lub błąd odczytu potrzebnego WAL jest raportowany, a analiza
samej bazy nie potwierdza pełnego pokrycia. Nadal obowiązują oddzielne limity
wartości ESE, podglądu pliku i zasobów procesu. Przekierowania pobrania Chromium są
zapisywane w kolejnych powiązanych artefaktach zamiast obcinania listy.
Wcześniejszy wynik nie jest uzupełniany przez samą aktualizację: ponów
dotknięte etapy w zachowanej sprawie, jeśli były analizowane starszą wersją.

### Zakres odczytu po usunięciu progów liczbowych

| Źródło | Zmiana w skanie |
| --- | --- |
| Logi serwerowe i Unix | Parser otrzymuje także wiersze powyżej 64 KiB i 512 KiB. Dotyczy też obsługiwanych rotacji gzip i bzip2. |
| SSH, PostgreSQL, Exchange | Długość komunikatu SSH, liczba linii i rozmiar pola CSV nie decydują o pominięciu wpisu. Nadal wymagana jest poprawna składnia. |
| Historia i pobrania Safari | Odczyt XML i binarnych plist bez progu 256 MiB. |
| KnowledgeC i Notes | Zapytania nie kończą się po milionie zdarzeń ani po 200 tys. notatek. |
| Listy BTM i SFL | Przetwarzane są także elementy po pozycji 2000. Nadal obowiązują zabezpieczenia dekodera archiwów. |
| Indeksy NTFS, Shimcache, Amcache, SRUM | Skan nie kończy analizy ani łączenia ścieżek na 200 tys. wpisów. Wieloznaczne ścieżki pozostają oznaczone. |
| Pliki stronicowania | Skan zwraca wszystkie rozpoznane wartości wraz z licznikami oraz nagłówki PE, także po pozycji 5000. |
| Mach-O FAT | Liczbę części weryfikuje się względem rozmiaru pliku i zakresów części. Nakładające się części są odrzucane. |

Przy dużych zbiorach koszt pamięciowy rośnie m.in. z długością rekordu,
liczbą unikatowych ciągów w pliku stronicowania i liczbą ścieżek w korelacji.
Limity zasobów procesów, walidacja struktur, rozmiary pól wynikowych i zasady
podglądu pozostają odrębne. Po przerwaniu etapu sprawdź stan skanu i ostrzeżenia.
