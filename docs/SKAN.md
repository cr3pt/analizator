# Obrazy i skanowanie

[Dokumentacja](README.md) · [Pierwsza sprawa](OBSLUGA.md) · [Detektory skanu](FORMATY.md#detektory-skanu)

## Dyski maszyn wirtualnych

W kreatorze „Otwórz dowód” wybierz plik obrazu. Analizator rozpoznaje format po sygnaturze
i odczytuje dysk bez montowania oraz bez konwersji do RAW. Polecenia CLI działają tak samo,
np. `analizator partitions dysk.vdi` i `analizator ls dysk.vmdk --partition 1`.

| Źródło | Obsługiwany obraz |
| --- | --- |
| VirtualBox | VDI 1.1, stały lub dynamiczny |
| VMware | Jednoplikowy VMDK monolithicSparse lub streamOptimized |
| Microsoft / Hyper-V | VHD i VHDX, stałe lub dynamiczne, VHDX z pustym dziennikiem |
| QEMU / KVM | QCOW2 v2 i v3, aktywny stan dysku bez zewnętrznego pliku danych |
| Parallels | Samodzielny dysk rozszerzalny HDS v2, klasyczny lub rozszerzony |

Wybierz kompletny, samodzielny dysk. Analizator nie składa łańcuchów migawek ani
wieloplikowych VMDK. Nie otwieraj pojedynczego segmentu ani dysku różnicowego jako całego
dysku. W przypadku pakietu Parallels sprawdź układ w DiskDescriptor.xml przed wybraniem
pliku HDS. Sam plik HDS może nie zawierać informacji o zależnościach od innych plików.
W razie potrzeby przygotuj scalony eksport na kopii roboczej. Zachowaj oryginały.
Suma kontrolna dysku logicznego obejmuje bajty widoczne w maszynie wirtualnej.

## Szybki podgląd i rejestracja obrazu

Jeśli chcesz najpierw obejrzeć pliki, uruchom kreator bez otwartej sprawy.
Wybierz plik obrazu bez dodatkowego zrzutu RAM, wskaż partycję i na stronie
**Analiza** zaznacz **Szybki podgląd poza sprawą (tylko odczyt)**.
Kreator wymaga uzupełnienia pól sprawy, ale w tym trybie jej nie tworzy ani nie otwiera.
Podgląd pomija dziennik audytu, liczenie sum całego obrazu, skan i indeksowanie.

Aby zarejestrować dowód, pozostaw opcję podglądu wyłączoną.
Program odczyta cały logiczny dysk, nawet gdy wyłączysz skanowanie.
Pasek postępu pokazuje procent przetworzonych danych, rozmiar i średnią prędkość.
W terminalu polecenie `analizator hash obraz.E01 --progress` wypisuje postęp na stderr.
Porównanie z zapisanymi sumami następuje po zakończeniu odczytu.

Podczas otwierania partycji można anulować operację. Czasy etapów trafiają do zakładki
**Dziennik** po zamknięciu kreatora. Licznik IPC obejmuje bajty przesłane do procesu
odczytującego obraz, w tym ponowne odczyty. Dla E01 obejmuje dane skompresowane,
więc jego wartość może się różnić od rozmiaru odczytanych danych logicznych.

## Etapy przeznaczone dla innego systemu

Przed skanem Analizator sprawdza typ systemu plików i kilka charakterystycznych
ścieżek na **wybranym woluminie**. To wskazówka, nie dowód systemu operacyjnego.
Sam NTFS nie wystarcza do rozpoznania Windows, a sam APFS nie oznacza macOS.
Gdy systemu nie rozpoznano lub znaleziono ślady kilku systemów, program nie
proponuje pomijania etapów na podstawie systemu operacyjnego. Nadal może
wskazać etapy zależne od konkretnego systemu plików, np. MFT na APFS.

W ustawieniach skanu etapy są pogrupowane tematycznie. Domyślna lista obejmuje
rozpoznany system, wspólne detektory, metadane właściwego systemu plików oraz
aplikacje takie jak przeglądarki, magazyny poczty i MySQL. Zgodność może obejmować
więcej niż jeden system: detektor wspólny ma jeden przełącznik i jest uruchamiany
tylko raz na daną fazę. Żeby ręcznie włączyć dodatkowe etapy, zaznacz
**Pokaż etapy spoza profilu tego woluminu**. Przy nieznanym lub mieszanym systemie
nie ukrywamy grup na podstawie systemu operacyjnego.

Okno wymienia każdy zaznaczony niepasujący etap i jego przeznaczenie.
**Tak, skanuj mimo to** zachowuje wybór, **Nie, pomiń wymienione etapy**
pomija tylko pozycje z listy, a **Wróć do ustawień** nie rozpoczyna skanu.
YARA, ClamAV, NSRL i inne etapy niezależne od platformy pozostają bez zmian.
Wznowienie z identycznymi ustawieniami nie wymaga ponownego potwierdzenia.

## Wbudowane zestawy skanowania

W kreatorze i ustawieniach skanu możesz wybrać gotowy zestaw dla
rozpoznanego systemu lub roli serwera. Wybór zaznacza detektory, ale nie
uruchamia skanu i nie zmienia ustawień NSRL, YARA, ClamAV ani trybu
pełnego/wstępnego. W zarządzaniu zestawami możesz skopiować gotowy zestaw
i edytować kopię. Własne zestawy i ustawienia zapisanych skanów pozostają bez zmian.

| Zestaw | Co wyróżnia ten zestaw |
|---|---|
| Windows DFIR | EVTX, ślady uruchamiania programów, metadane NTFS, kosz, zrzuty awarii i ślady przeglądarek. Sygnatury plików oznaczają m.in. nazwy typu `CV.pdf .cmd` niezależnie od ClamAV. |
| macOS DFIR | Elementy autostartu, kwarantanna, TCC, Mach-O, profile, FSEvents, dziennik systemowy i metadane APFS. |
| Linux DFIR | Journal, logi uwierzytelniania i systemowe, logowania, historia powłoki, cron oraz ślady pakietów i przeglądarek. |
| Windows: serwer IIS | Logi WWW IIS (W3C), EVTX, ślady uruchamiania programów, metadane NTFS i wykrywanie skutków ransomware. |
| Windows: serwer Exchange | Logi Exchange (Message Tracking, SMTP i wspierane logi HTTP Proxy) oraz IIS. Szuka też lokalnych magazynów poczty; nie czyta bazy EDB. |
| Windows: kontroler domeny AD | Dzienniki EVTX i artefakty hosta, w tym ślady uruchamiania programów i NTFS. Nie analizuje bazy `NTDS.dit` ani struktury zasad GPO i nie włącza dodatkowego pakietu reguł EVTX. |
| Linux: serwer WWW | Logi Apache i NGINX oraz artefakty logowania, dzienników i powłoki. |
| Linux: serwer baz danych (MySQL/MariaDB) | Logi i wspierane metadane MySQL/MariaDB oraz artefakty Linuksa. Nie obejmuje innych silników bazodanowych. |
| Serwer PostgreSQL / Redis / SSH | Włącza parser wybranej usługi i wspólne etapy dopasowane do systemu. |
| Logi serwerowe | IIS, Exchange, Apache, NGINX, MySQL/MariaDB, PostgreSQL, Redis i SSH oraz dostępne logi systemowe; zestaw ogranicza wybór do platformy źródła. |
| Szybkie skanowanie | Sygnatury plików i ślady skutków ransomware. To skan, nie podgląd dowodu bez skanowania. |

Etapy wymagające konkretnego systemu plików, np. MFT na NTFS, nie są
automatycznie dołączane na niezgodnym woluminie. Sygnatury plików sprawdzają
nazwy widoczne na woluminie. Aby sprawdzić wpisy wewnątrz archiwum, wybierz
na nim **Analizuj plik w VM…**. [Szczegóły etapów i obsługiwanych logów](ETAPY-SKANU.md).

## Własne zestawy skanowania

Otwórz **Analiza → Zestawy skanowania…**, wybierz **Nowy zestaw**, podaj nazwę
i zaznacz detektory. Pole **Proponuj na tych systemach** określa, gdzie
zestaw pojawi się na liście w kreatorze i ustawieniach skanu. Można wskazać
kilka systemów; brak zaznaczenia oznacza wszystkie. Jeśli systemu nie udało
się rozpoznać, lista proponuje wszystkie zapisane zestawy.

Lista **Sprawdź, w których zestawach jest używany detektor** pozwala przejrzeć
jego przypisania. Ten sam detektor może należeć do dowolnej liczby zestawów.
Zestawy są lokalnymi ustawieniami Analizatora, nie są częścią dowodu.
Wybranie zestawu w ustawieniach zmienia zaznaczenie detektorów, ale nie
uruchamia skanu, nie zmienia wcześniej zapisanego skanu ani nie zmienia baz
NSRL, YARA, ClamAV lub trybu pełnego/wstępnego. Jeśli zestaw zawiera etapy z
innej platformy niż aktualny wolumin, nadal obowiązuje potwierdzenie zakresu.

## Czas etapów skanu

[Opis każdego etapu i liczników w oknie Postęp](ETAPY-SKANU.md).

W oknie **Postęp skanów** przy etapie widać orientacyjny czas od jego rozpoczęcia.
Po zakończeniu skanu dysku otwórz **Artefakty → Zapisane skany**, aby sprawdzić
czas próby od rozpoczęcia otwierania dowodu do zapisu wyniku oraz czasy
poszczególnych etapów zachowane w audycie sprawy.
Dwa równoległe etapy mogą pracować jednocześnie, więc ich czasów nie należy sumować.
Podsumowanie dotyczy jednej próby, również przy wznowieniu. Etapy już zapisane
w poprzedniej próbie są oznaczone jako **Z punktu wznowienia**, bez przypisywania im
zerowej długości. W starszych skanach i w próbach bez ukończonego wpisu audytu
nie ma zapisanego podsumowania czasów.

Jeśli skan zgłosi problem z odczytem lub niepełną analizę, treść ostrzeżenia
zostaje w zweryfikowanym audycie sprawy. Po ponownym otwarciu sprawy widać ją
w **Zapisanych skanach**, a w raporcie HTML, PDF lub JSON trafia do osobnej
sekcji, niezależnej od limitu wyświetlanych artefaktów. Starsze wyniki mogą
mieć tylko liczbę ostrzeżeń; ich brak nie dowodzi pełnego pokrycia.
**Lista hashy** nie pomija już plików ze względu na wielkość z domysłu.
Jeżeli nie da się odczytać całego zakresu, CSV zawiera tylko otrzymane
skróty, a wynik polecenia jest częściowy; wpis audytu przechowuje przyczyny.


Nie ucinamy wyników według liczby zdarzeń w bazie Wiadomości macOS,
historii instalacji, obsługiwanym dzienniku NTFS ani obsługiwanych logach
uniksowych. Większe zestawy są przetwarzane partiami. Niektóre formaty
wymagają bufora pojedynczej struktury (np. całej bazy SQLite) albo
nie mają pełnej obsługi (np. wielostronicowy rekord `$LogFile`).
W takich przypadkach wynik wskazuje plik lub zakres, którego dotyczy
ostrzeżenie. Niepełna rekonstrukcja ścieżki z MFT nie ogranicza analizy
pozostałych rekordów. Aby uzupełnić wyniki ze starszych skanów, zachowaj
sprawę i ponów dotknięte etapy; aktualizacja nie zmienia poprzednich wyników.

## Schemat skanowania z NSRL

Etap I tworzy dwie kolejki. Detektory plikowe pobierają najpierw pliki spoza
NSRL i wyjątki (etap II), a później odłożone pliki znane z NSRL (etap III).
Oba przebiegi zapisują wyniki w tej samej sprawie. [Opis etapów i wyjątków](OBSLUGA.md#trzy-etapy-skanowania-z-nsrl).

![Dwie kolejki plików z etapu I, wspólne wyniki sprawy i opcjonalny DEEP SEARCH](skan-nsrl.svg)

Przy włączonym odraczaniu plików znanych z NSRL YARA i ClamAV mogą rozpocząć
analizę zapisanej partii podczas hashowania kolejnych plików. Wznowienie
skanu lub ograniczone zasoby mogą wymagać wykonania etapów po kolei.

## Ponowne użycie skrótów plików

Gdy skan zaczyna od NSRL, haszowanie i zachowanie nagłówka zwykłego pliku
odbywają się w jednym odczycie. Wszystkie czytelne zaalokowane pliki są
haszowane bez limitu rozmiaru, małymi porcjami. Puste pliki mają skrót, lecz
nie trafiają do kolejki znanych. Nie zmienia to limitów rozmiaru w modułach
analizy. Punkty wznowienia skanów rozpoczętych ze starym limitem nie są
używane w nowym trybie: aby sprawdzić pokrycie bez limitu, uruchom zwykły
skan ponownie bez usuwania sprawy.
ClamAV i parser launchd korzystają w swoich wynikach z zapisanego SHA-256
tego samego pliku z bieżącego skanu lub poprawnie wznowionego punktu
kontrolnego. Jeśli nie ma pasującego skrótu, używają już odczytanych danych.
Nie wyłącza to wewnętrznych sprawdzeń ClamAV ani tworzenia oddzielnych
skrótów dla elementów archiwum i rekordów wewnątrz pliku.

**Kopiuj SHA-256** korzysta z historii sprawy bez odczytu zawartości, jeśli
zapis jednoznacznie dotyczy wskazanego pliku i można zweryfikować zestaw
otwartych segmentów, partycję, wolumin i migawkę. W przeciwnym razie oblicza
skrót wskazanego pliku w izolowanym procesie.

Brak lub nieprawidłowy zapis dla pliku oznaczonego jako zhaszowany to błąd
integralności, a nie zwykły brak wyniku. Skan NSRL zgłasza go od razu
w **ALERTS** i zatrzymuje się przed użyciem niespójnej listy. Polecenie
**Kopiuj SHA-256** dodatkowo odmawia kopiowania, jeśli zapisane skróty tego
samego pliku i widoku dowodu są sprzeczne. Jeżeli pliku nie można odczytać
w czasie haszowania, skan zgłasza osobny alert o odczycie, nie uznaje pliku
za znany i nie przerywa sprawdzania pozostałych plików. Zapisuje do 32 alertów
o danym rodzaju usterki oraz informację o błędach w podsumowaniu.

## DEEP SEARCH

Po zapisie wyników etapu II GUI proponuje otwarcie lokalnego asystenta LLM,
a następnie rozpoczęcie etapu III z plikami odłożonymi w etapie I. Możesz odmówić
i wznowić ten etap później z menu przycisku **Skanuj**, także po ponownym
otwarciu programu na tym samym komputerze. Jeśli program zamknął się tuż
po zapisie pierwszych wyników, menu odzyska etap z punktu kontrolnego oraz
wcześniej zapisanych lokalnych ustawień skanu. Po zmianie dowodu, wybranego
widoku lub baz program nie kontynuuje dawnego skanu. Propozycja nie wysyła niczego do LLM bez odrębnej zgody.

W CLI standardowy skan przechodzi do odłożonych plików bez okna przeglądu.
Jeśli kolejka jest pusta, skaner kończy etap III bez uruchamiania detektorów na plikach.

Po zakończeniu skanu standardowego GUI może najpierw zaproponować
uzupełnienie pominiętych modułów. Dla tego samego źródła program proponuje
osobno **Etap 4: DEEP SEARCH…**. Uruchomienie wymaga potwierdzenia. Możesz
też wybrać ten etap później pod **Skanuj** lub **Analiza**. Obie pozycje są
widoczne, ale nie można uruchomić etapu bez ukończenia poprzedniego dla danego
woluminu. Gdy nie ma odłożonego etapu NSRL, do uruchomienia DEEP SEARCH
wystarcza zapisany wynik skanu standardowego. Ostrzeżenia o pokryciu pozostają
w raporcie i nie są dowodem zakończenia poszczególnych detektorów bez błędów.

W terminalu uruchom `analizator scan --case sprawa.noindex obraz.E01 --partition 2 --deep-search`
(z tą samą partycją, woluminem i migawką co wcześniej). Program sprawdza
zapis standardowego skanu w zweryfikowanym audycie tej sprawy. Jeżeli ten
zapis zawiera odcisk źródła, sprawdza też, czy źródło się nie zmieniło.

DEEP SEARCH czyta nagłówki przydzielonych plików w jednym przebiegu, niezależnie
od nazwy i rozszerzenia. Nie uruchamia całego standardowego zestawu ponownie.
Dla obsługiwanych formatów analizuje też pliki w zwykłych lokalizacjach, jeżeli audyt
nie potwierdza, że odpowiedni etap ukończono bez ostrzeżeń na tym samym źródle,
partycji, woluminie i migawce. Szybki skan i skan częściowy same w sobie nie
potwierdzają tego pokrycia. Starszy zapis bez odcisku źródła lub stanów etapów
nie wyklucza plików. Pole `deep_standard_covered` wymienia etapy uznane za
ukończone. Jeżeli plik jest ponownie sprawdzany po częściowym skanie, niektóre
artefakty mogą się powtórzyć.

DEEP SEARCH rozpoznaje:

- **Bazy historii Chromium, Firefoksa i Safari poza typowymi profilami**:
  sprawdza schemat SQLite. Wyniki mają źródło `browser.deep_search`. Przy kopii
  program nie zgaduje użytkownika ani profilu na podstawie ścieżki.
- **Przemianowane dzienniki EVTX**: potwierdza nagłówek i odczytuje zdarzenia
  tym samym parserem co zwykły etap EVTX. Zapisuje je jako `windows.evtx`
  z oznaczeniem `discovery: deep_signature`. Reguły EVTX możesz uruchomić
  osobno także na tych zdarzeniach. Znalezienie tej samej kopii w innej
  ścieżce nie świadczy o wystąpieniu kolejnego zdarzenia.
- **Przeniesione dzienniki `systemd`**: rozpoznaje [format binarny dziennika](https://systemd.io/JOURNAL_FILE_FORMAT/)
  poza standardowymi katalogami. Zdarzenia pozostają w źródle `linux.journal`,
  razem z dotychczasową klasyfikacją m.in. logowań SSH i `sudo`. Odczyt
  nie obejmuje całego pliku naraz: parser odczytuje go blokami bez domyślnego progu
  liczby wpisów. Tekstowy eksport dziennika nie jest tym formatem.
- **Przemianowane kopie SRUM**: odróżnia je od innych baz ESE po tabeli
  mapowania identyfikatorów i schemacie tabel użycia zasobów. Odczytuje
  wspierane rekordy ruchu sieciowego, aktywności aplikacji i połączeń jako
  `windows.activity`, z oznaczeniem `discovery: deep_signature`. Standardowy
  `SRUDB.dat` może być odczytany przez DEEP SEARCH, jeśli brak potwierdzonego
  etapu Aktywność Windows. DEEP SEARCH pomija bazy ponad 512 MiB i ogranicza
  łączny odczyt na bazę do 512 MiB (8 MiB na rozpoznanie
  katalogu). Nie odtwarza dzienników ESE.
- **Hivy rejestru REGF i ich kopie, także w typowych miejscach**: sprawdza pierwszy blok i
  klucz główny. Zapisuje ścieżkę, nazwę klucza głównego, jego czas modyfikacji
  i stan spójności nagłówka jako `windows.registry.deep_search`. Nie wyciąga
  wartości rejestru ani nie odtwarza dzienników transakcji.

Microsoft dokumentuje [raporty z SRUM](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/powercfg-command-line-options#srumutil),
[eksport dzienników](https://learn.microsoft.com/en-us/windows/win32/wes/saving-events-to-a-log-file)
oraz [pliki i kopie rejestru](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-files).

To może wymagać wielu małych odczytów, ale nie jest powtórnym czytaniem
treści całego dysku. SQLite i WAL są odczytywane stronami bez limitu
rozmiaru pliku; brak lub błędny odczyt WAL jest odnotowywany.
DEEP SEARCH nie rozpakowuje archiwów ani nie analizuje nieprzydzielonego miejsca.

## Uzupełnienie skanu

Jeśli pełny skan lub skan wstępny zakończy się bez błędów, a niektóre
detektory były wyłączone, Analizator zapyta, czy chcesz je uruchomić.
Okno grupuje brakujące etapy, także z innych systemów. Nie proponuje jednak
odczytu metadanych NTFS na APFS ani APFS na NTFS. Po wybraniu **Tak** wystartują
tylko wymienione detektory, bez ponownego haszowania ani ponawiania YARA i ClamAV. Wyniki
pierwszego skanu pozostają w sprawie. Okno nie pojawia się po przerwaniu
skanu, przy wynikach częściowych, po zmianie nośnika ani po samym
uzupełnieniu. Jeżeli uzupełnienie zostanie przerwane, można wznowić je z
zachowanymi ustawieniami na tym samym woluminie.

## Gdy ClamAV nie jest gotowy

Jeśli GUI nie może przygotować ClamAV przed skanem, wyświetla przyczynę.
Po kliknięciu OK uruchamia w tej samej sprawie skan pozostałymi detektorami.
To wynik częściowy: podsumowanie i audyt zawierają `skipped_detectors.clamav`.
Jeśli ClamAV był jedynym detektorem, skan się nie uruchamia. Zwykłe wywołanie
CLI z `--clamav` nadal zgłasza błąd zamiast samodzielnie pomijać detektor.

## Wznawianie skanu dysku i pamięci

Po przerwaniu uruchom **Skanuj** w tej samej sprawie, z tym samym źródłem,
partycją, widokiem i ustawieniami. GUI podstawi ostatnie opcje niedokończonego
skanu. W CLI powtórz to samo polecenie `scan` albo `memory scan`
bez `--rescan`. Program odczyta punkty z `case.db` i odnotuje wznowienie
w dzienniku audytu.

- Pamięć: zapis po bloku, gdy od ostatniego zapisu minęło 30 s lub
  przetworzono co najmniej 256 MiB. Wstępne haszowanie zrzutu musi się
  zakończyć w jednym przebiegu.
- Dysk: zapis po ukończeniu detektora. Haszowanie i porównanie z NSRL
  zapisują także pozycję w trakcie etapu, również w trybie równoległym.
  Dotyczy to też sygnatur nagłówków, identyfikacji binariów, YARA i ClamAV.
  Kolejny punkt powstaje po przetworzeniu pliku lub partii po upływie około
  15 s, nie w środku odczytu pliku.
- Przy wznowieniu skaner ponownie przechodzi metadane do zapisanej pozycji,
  aby zweryfikować kolejność. Nie czyta ponownie zawartości plików z zapisanych
  partii danego etapu. Niedokończony etap bez wewnętrznego punktu wznowienia
  powtarza się od początku; inne zapisane etapy pozostają ukończone.
  Przy skanie równoległym ukończony etap zapisuje wyniki i swój stan,
  nawet jeśli wcześniejszy etap nadal działa. Po anulowaniu wraca tylko
  niezapisana część pracy. Zależne fazy (np. reguły EVTX po odczycie zdarzeń)
  nadal czekają na swoje dane wejściowe.

W obsługiwanym skanie równoległym pierwszy ogólny odczyt drzewa przekazuje
wpisy od razu do analizy i odkłada w RAM wspólny katalog metadanych (do 256 MiB).
Kolejne pule detektorów i haszowanie mogą odbierać te same wpisy bez ponownego
odczytu drzewa. Jednoprocesowe etapy korzystają z katalogu, jeżeli jest już
kompletny. Gdy katalog się nie mieści, pominięty zostaje tylko ten mechanizm
przyspieszenia: pozostała część jest ponownie wyliczana po sprawdzeniu
dotychczasowego początku listy. Wybrane detektory ścieżek i metadanych
systemowych nadal wykonują własne, wyspecjalizowane odczyty.

Gdy NSRL działa na początku nowego skanu, po zapisie pierwszych partii
nierozpoznanych plików mogą wystartować YARA i ClamAV. Na obsługiwanych
źródłach od 1 GiB program przydziela wspólny budżet procesów i pamięci.
Jeśli nie zmieszczą się obie pule, może rozpocząć od samego YARA.
Przy wznowieniu i bez wystarczających zasobów detektory czekają na koniec
klasyfikacji. Każdy zachowuje własny punkt wznowienia.

Jeśli nie uda się odczytać pliku, skaner zapisuje błąd w historii pliku
i zachowuje częściowy status skanu także po wznowieniu. Potwierdzony błąd
odczytu nie blokuje kolejnych punktów wznowienia ani przekazywania partii
do detektorów. Brak odpowiedzi dla pliku nadal blokuje zatwierdzenie partii.

Pamięć podręczna działa w obrębie jednego skanu, okna obrazu i segmentu.
Gdy procesy żądają częściowo pokrywających się zakresów, skaner może
uzupełnić z obrazu tylko brakujące bajty. Błędy i niepełne odczyty nie
trafiają do pamięci podręcznej. W trybie równoległym program rezerwuje
do 1/16 dostępnej pamięci, najwyżej 1 GiB. Statystyki `scan_read_cache`
podają liczbę trafień i liczbę ponownie wykorzystanych bajtów.
Program nie zapisuje bloków obrazu w bazie sprawy.

Po klasyfikacji EVTX i minidump
czytają kolejki dopasowanych plików, także przemianowanych; przeglądarki
dostają kandydatów z rozpoznanych profili i sprawdzają schemat SQLite.
Brak dostępnej klasyfikacji przy starszym lub przerwanym skanie uruchamia
dotychczasową ścieżkę, a wcześniejszy wspólny punkt wznowienia pozostaje
obsługiwany. Nie wszystkie formaty mają jednoznaczny nagłówek:
parsery tekstowych logów nadal potwierdzają znane układy i lokalizacje.

**Niezgodne typy plików** pokazują na żywo i po zapisaniu rozbieżności
rozszerzenia i treści oraz mylące nazwy. Osobna lista nie zastępuje YARA,
ClamAV ani haszowania: włączone silniki nadal przeglądają plik w granicach
własnych limitów i reguł pokrycia.

### Historia skanowania pliku

Z menu pliku wybierz **Historia skanowania pliku…**. Można też odczytać
historię bez otwierania nośnika:

```sh
analizator file-history --case sprawa.noindex --path /Users/ik/Downloads/CV.rar
```

W `case.db` zapisujemy kolejne próby, metadane odczytanych wpisów,
typ rozpoznany z nagłówka i zaobserwowane przekazania do detektorów.
Dla obsługiwanych silników odróżniamy przydzielenie, sprawdzenie,
pominięcie i błąd. Przydział ani brak trafienia nie potwierdzają
sprawdzenia; przy starszej sprawie lub nieobsługiwanym etapie część
historii może być nieznana. Sprawdzenie zewnętrznego archiwum przez
ClamAV nie potwierdza pełnego pokrycia zawartości. Dane nie obejmują
bajtów nagłówków ani treści. Po awarii niezakończony przebieg nie jest
oznaczany jako ukończony. Ponowienie skanu zachowuje poprzednie próby. Skan tylko EVTX, minidump
lub profili przeglądarek może wykorzystać wcześniejszy zakończony
przebieg klasyfikacji tej samej wersji rozpoznawania i niezmienionego
nośnika, partycji, woluminu i migawki.

Skan historii Safari, Firefoksa i Chromium przechodzi przez wszystkie
obsługiwane wiersze. Pliki Safari `History.plist` i `Downloads.plist` są
czytane bezpośrednio z obrazu, także powyżej 256 MiB. Rozmiar listy po
zdekodowaniu nadal zależy od zawartości pliku i dostępnej pamięci.

Logi tekstowe Unix i serwerów są odczytywane porcjami. Skan analizuje również
długie wiersze i wielowierszowe rekordy CSV PostgreSQL. Treść zapisana
w artefakcie może być krótsza od analizowanego wiersza. W przypadku logów
PostgreSQL i Exchange skaner zachowuje wybrane metadane, bez surowych
zapytań SQL czy treści wiadomości.

Najedź na tekst postępu skanu dysku, aby sprawdzić użycie CPU (100% na rdzeń),
sumę RSS procesów, wpisy na sekundę i transfer obrazu pomiędzy procesami (IPC).
Transfer IPC może różnić się od fizycznego transferu dysku. W terminalu użyj
`scan --progress`. Czas sprawdzania sygnatur jest szacowany osobno.

Używaj niezmienionych obrazów. Program rozpoznaje pliki po ścieżce i metadanych
systemu plików. Zmiana źródła lub ustawień może rozpocząć osobny skan.
Po zakończeniu program usuwa punkt wznowienia. Kolejne skany (także **Rescan**) dopisują
nowe znaleziska. Identyczne sygnatury plików, dopasowania YARA lub ClamAV oraz
jednoznacznie zlokalizowane rekordy EVTX i artefakty minidump nie są dopisywane ponownie z tego samego
ustalonego obrazu, partycji, woluminu i migawki. Pozostałe artefakty mogą wyglądać
identycznie, a mimo to opisywać osobne zdarzenia, więc program ich nie scala.
Wcześniejsze wpisy, ich identyfikatory i notatki pozostają bez zmian. Starsze wpisy bez
jednoznacznego przypisania do źródła nie są używane do odrzucania nowych znalezisk.
Jeśli powtórne trafienie pokazane na żywo nie utworzyło nowego wiersza, jego nowa
notatka zostaje w **Szkicach notatek**, nie jest przypisywana automatycznie.
Licznik w podsumowaniu obejmuje wyniki zaobserwowane podczas skanu, nie tylko dopisane wiersze.

### Rescan

Przycisk **Rescan** na górnym pasku uruchamia skan od początku po potwierdzeniu.
Na karcie **Pamięć** lub gdy nie ma otwartego dysku, dotyczy zrzutu pamięci.
W pozostałych przypadkach otwiera ustawienia skanu bieżącego dysku.
Zrzut można też wybrać przez **Analiza → Skanuj zrzut pamięci od początku...**.

W terminalu dodaj `--rescan` do `scan` lub `memory scan`. Program zeruje postęp
tylko dla wybranego źródła i ustawień. Wcześniejsze wyniki pozostają w sprawie,
więc wpisy mogą się powtarzać. Po przerwaniu nowego skanu wznów go bez tej flagi.

### Ponowne odczyty EVTX

Historia sprawy zachowuje wszystkie wpisy. Przy ocenie reguł EVTX, korelacji logowań
i dopasowaniu importowanych trafień program wybiera najstarszy zapis identycznego
zdarzenia z tego samego miejsca w pliku. Porównuje identyfikator źródła skanu
(oparty na ścieżce i metadanych obrazu, partycji, woluminie i migawce), ścieżkę
pliku, numer inode, położenie rekordu w bajtach, czas i treść. Zmiana zestawu
detektorów sama w sobie nie tworzy nowego źródła.

Starsze wpisy bez danych o pochodzeniu pozostają osobne. Powtórny skan starszej
sprawy może więc nadal zawyżać liczniki. Sam numer EventRecordID nie wystarcza
do rozpoznania powtórzenia.

## Równoległy skan pamięci

Dodanie zrzutu w GUI uruchamia skan w tle. Polecenie `memory scan` używa tego samego
mechanizmu. Po aktualizacji odśwież zależności instalacji, w tym `psutil`.

Przed skanem program odczytuje dostępną pamięć i przeznacza 80% na sumę limitów
procesów analizujących. Dzieli budżet równo, z dokładnością do bajtu. Pamięć jest
zajmowana w miarę potrzeb. GUI, koordynator i baza sprawy mają osobny narzut.
Domyślnie działa o jeden wątek analizy mniej niż dostępnych procesorów logicznych,
co najmniej jeden. Dla małych plików lub przy małej ilości RAM program nie uruchamia
więcej procesów niż potrzeba na bloki po 16 MiB i ogranicza współbieżność tak, aby
na proces przypadało co najmniej 384 MiB, o ile pozwala na to budżet.

Każdy wątek obsługuje własny proces analizujący w izolacji. Program zapisuje wyniki
w kolejności bloków, zachowuje wspólny limit trafień i pozwala zmienić liczbę wątków
przy wznowieniu. Liczba wątków i budżet trafiają do dziennika audytu.

## Wyniki częściowe

Polecenia `scan --json` i `evtx-rules` podają pole `status` również w dzienniku audytu.
Wartość `complete` oznacza brak zgłoszonych ostrzeżeń w wybranym zakresie.
Wartość `partial` oznacza ostrzeżenia skanu, pominięte reguły lub brak danych
potrzebnych do oceny reguł. Pole `missing_source_values` zawiera liczniki według
ścieżek reguł EVTX. Jedno zdarzenie może mieć znaczenie dla kilku reguł.
Skan dysku z ostrzeżeniami pokazuje w GUI „wyniki częściowe”.
Za krótki odczyt nagłówka w etapie Sygnatury zgłasza ostrzeżenie zamiast
uznawać plik za nierozpoznany. Za krótki odczyt `pagefile.sys` lub
`swapfile.sys` przerywa analizę tego pliku bez publikowania jego podsumowania;
pozostałe pliki i detektory nadal są przetwarzane.

Domyślnie zakończony skan z ostrzeżeniami zachowuje kod wyjścia 0.
Opcja `--fail-on-partial` w obu poleceniach zwraca w takim przypadku kod 4
po zapisaniu wyników. Brak obsługiwanych reguł nadal skutkuje kodem 1.
Przed ponowieniem skanu sprawdź ostrzeżenia i zapisane już artefakty.

## Carving przestrzeni nieprzydzielonej

Domyślnie `carve` na NTFS sprawdza dwa źródła. Klaster musi być wolny w mapie
woluminu `$Bitmap` i poza zakresami przydzielonymi do widocznych plików oraz
katalogów. Przy rozbieżności program wyklucza klaster. Na pozostałych systemach
obsługiwanych przez pytsk3 nadal korzysta z zakresów plików i katalogów.

Błędy przejścia po katalogach lub odczytu zakresów, niepełna mapa NTFS albo
rozmiar systemu plików większy od dostępnego obszaru zatrzymują wyznaczanie
wolnej przestrzeni przed wyszukiwaniem sygnatur. Opcja `--all` obejmuje cały
wybrany obszar, także dane aktualnie przydzielone.

## Odzyskiwanie usuniętych plików NTFS

Przed odczytem treści polecenie `recover` sprawdza przydział klastrów głównego
strumienia danych w pliku systemowym `$Bitmap`. Gdy choć jeden z nich jest
zajęty lub nie można zweryfikować mapowania, program pomija cały plik.
Przyczyna trafia do pola `error` w manifeście. Dane rezydentne w rekordzie
MFT oraz jawne obszary rzadkie nie wymagają sprawdzania klastrów danych.

Mapa pokazuje stan w chwili wykonania obrazu. Zajęty klaster sygnalizuje ryzyko
odczytu innych danych. Wolny klaster mógł zostać nadpisany i ponownie zwolniony.
Suma kontrolna odzyskanych bajtów nie potwierdza ich zgodności z pierwotnym plikiem.

## Diagnostyka

W zakładce **Dziennik** włącz **Tryb szczegółowy (verbose)**, aby śledzić przebieg zadań.
**Zapisz log diagnostyczny...** zapisuje ostatnie 10 000 zdarzeń sesji, także przy wyłączonym
podglądzie szczegółowym. Opcja **Zapisz w sprawie po błędzie skanu** tworzy po niepowodzeniu
zadania w tle nowy plik `analizator-failure-*.log` w katalogu sprawy. Domyślnie jest wyłączona.

CLI obsługuje `-v` / `--verbose` (stderr) i `--log-file` (zapis na bieżąco). Flagi globalne
podaj przed poleceniem. Dla `scan` i `gui` możesz też podać je po nazwie polecenia.

```bash
analizator scan ubuntu.vdi --case sprawa.noindex -v --log-file sprawa.noindex/skan.log
analizator --verbose partitions ubuntu.vdi
```

Wybierz istniejący katalog i nową nazwę pliku. Zdarzenia zawierają czas UTC, etapy, liczniki
odczytu, limity, próbkowane zużycie pamięci i wyniki procesów. Zrzut pomija surowe polecenia,
ścieżki dowodów, treść plików i dane uwierzytelniające. Przed udostępnieniem sprawdź zawartość.
Dziennik audytu sprawy jest prowadzony oddzielnie.

### Co potwierdza historia detektora

Prawidłowy nagłówek EVTX i poprawnie odczytany pusty dziennik mogą
zakończyć się stanem **sprawdzono**, bez trafień. Podobnie prawidłowy,
pusty schemat historii przeglądarki. Zwykła baza SQLite bez odpowiedniego
schematu jest **pominięta**, a krótki odczyt lub ostrzeżenie parsera
oznacza niepełne pokrycie, nie ujemny wynik. Wpis bez końcowego
potwierdzenia nie dowodzi, że skan nadal pracuje.

Wybrane parsery serwerowe korzystają z listy z ukończonej klasyfikacji;
ścieżka jest wskazówką dla formatu tekstowego, nie potwierdzeniem treści.
Gzip i bzip2 są rozpoznawane po bajtach, nie po rozszerzeniu.
MySQL/MariaDB może otrzymać binlog po jego sygnaturze także po zmianie
nazwy. Log bez potwierdzonych rekordów nie jest automatycznie uznawany
za poprawnie przeanalizowany. Rozpoznanie plików dodaje TAR z nagłówkiem
ustar i poprawną sumą kontrolną, ARJ oraz pusty ZIP; VM nadal osobno
weryfikuje obsługiwany format przed analizą.
