# Analizator

Analizator to narzędzie do informatyki śledczej i reagowania na incydenty (DFIR).
Odczytuje obrazy dysków i zrzuty pamięci, a wyniki zapisuje w katalogu sprawy.
W polskim lub angielskim interfejsie możesz przejść od podejrzanego pliku do zdarzeń
na osi czasu, dodać notatkę i przygotować raport HTML lub PDF. Te same zadania
możesz wykonywać w terminalu.

[Pierwsza sprawa](docs/OBSLUGA.md) · [Instalacja](docs/INSTALL.md) · [Akwizycja](docs/ACQUISITION.md) · [Pakowanie](docs/PACKAGING.md) · [Licencje](docs/LICENCJE.md)

![Panel incydentu w sprawie demonstracyjnej APFS z podziałem na wagi i techniki ATT&CK](docs/screenshots/incydent.png)

*Przykład z syntetycznego obrazu macOS. Spośród 614 artefaktów detektory przypisały sześciu wysoką wagę. Każde takie wskazanie wymaga weryfikacji.*

## Wymagania i zakres analizy

- Python 3.15+, macOS 27+ na Apple Silicon, Linux z Landlockiem lub Windows 10/11 z AppContainerem.
- Obrazy RAW/dd, E01, DMG, sparseimage, sparsebundle oraz [dyski maszyn wirtualnych](#dyski-maszyn-wirtualnych). Obsługa obejmuje m.in. APFS, HFS+, NTFS, ext4 i FAT.
- Zrzuty RAM, w tym RAW, LiME, ELF core i zrzuty Windows. Analiza pamięci może korzystać z osobno zainstalowanego Volatility 3.
- Analiza korzysta z lokalnych danych. Pobieranie reguł wymaga sieci. Opcjonalny asystent LLM przekazuje wybrany kontekst lokalnej usłudze za zgodą użytkownika.

## Instalacja i pierwszy start

Na macOS i Linuksie poniższe polecenia pokazują plan, instalują program bez pobierania baz i uruchamiają kreator.

```bash
git clone https://github.com/cr3pt/analizator
cd analizator
./install.sh --dry-run --no-rules
./install.sh --no-rules
analizator
```

W Windows użyj [instalatora PowerShell](docs/INSTALL.md) z opcją `-NoRules`.
Domyślna instalacja pobiera też bazy NSRL (około 24 GB przed rozpakowaniem).
Opcja `--no-rules` pomija też ClamAV. Na Ubuntu użyj `./install.sh --rules clamav`,
aby zainstalować lub zaktualizować silnik i pobrać tylko jego sygnatury.
Zobacz [instrukcję dla Ubuntu](docs/INSTALL.md#clamav-na-ubuntu-i-debianie).

Możesz później wybrać źródła w menu **Analiza → Reguły i bazy**.

## Pierwszy skan w terminalu

Przykład dotyczy [syntetycznego obrazu macOS](scripts/macos_image/README.md).
Dla własnego obrazu najpierw sprawdź numer partycji. Tutaj APFS znajduje się na drugiej.

```bash
analizator partitions macos_synthetic.E01
analizator hash macos_synthetic.E01 --case APFS-Demo.noindex --examiner Demo
analizator scan macos_synthetic.E01 --partition 2 --volume 0 --case APFS-Demo.noindex --examiner Demo
analizator report --case APFS-Demo.noindex --out APFS-Demo.noindex/raport.html --examiner Demo
analizator audit-verify APFS-Demo.noindex/audit.jsonl
```

[Instrukcja ze zrzutami ekranu](docs/OBSLUGA.md) opisuje wybór detektorów, przegląd wyników, analizę RAM i kontrolę raportu.

## Licencje

Główny kod jest objęty [Apache 2.0](LICENSE). Moduł `volbridge` ma odrębną
[Volatility Software License 1.0](src/analizator/volbridge/LICENSE).
Przed udostępnieniem pakietu lub wyników reguł sprawdź [warunki i otwarte kwestie](docs/LICENCJE.md).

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

## Ochrona materiału dowodowego

- Zadania GUI wymagają instalacji Analizatora w środowisku używanego interpretera. Uruchamiają się z opcją `-I`. Samo ustawienie `PYTHONPATH` nie wystarczy.
- Na Linuksie uruchamiaj procesy analizy jako zwykły użytkownik bez uprawnień roota.
- W systemach POSIX nowe katalogi spraw są prywatne (0700), pliki mają domyślnie 0600, a zakończone obrazy tylko do odczytu 0400. Uprawnienia istniejących spraw pozostają bez zmian.
- Na macOS wybierz katalog docelowy z końcówką `.noindex`. Domyślnie rozpakowane pliki trafią do sąsiedniego katalogu `<archiwum>.unpack.noindex`. Opcja CLI `--allow-indexing` pozwala świadomie zaakceptować indeksowanie. Sam sufiks nie gwarantuje wyłączenia podglądów systemowych.
- Usługa LLM pod adresem lokalnym może przechowywać lub przekazywać dane dalej. Przed każdym wysłaniem kontekstu sprawy GUI wymaga zgody. W CLI służy do tego flaga `--send-case-context`, np. `analizator llm summary --case sprawa.noindex --send-case-context`.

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

## Wznawianie skanu dysku i pamięci

Po przerwaniu uruchom ponownie ten sam skan w GUI lub powtórz polecenie
`scan` albo `memory scan` z tą samą sprawą, ścieżką i ustawieniami.
Program automatycznie odczyta postęp z `case.db` i odnotuje wznowienie w dzienniku audytu.

- Pamięć — zapis po bloku, gdy od ostatniego zapisu minęło 30 s lub przetworzono
  co najmniej 256 MiB. Wstępne obliczanie skrótów zrzutu musi się zakończyć w jednym przebiegu.
- Dysk — zapis po ukończeniu detektora, a w trakcie etapu `signatures` dodatkowo
  co około 15 s po obsłużeniu wpisu. Przy wznowieniu program porównuje skrót
  metadanych i kolejności przetworzonych wpisów przed odczytem kolejnych nagłówków.
  Pozostałe przerwane detektory i porównywanie skrótów startują od początku etapu.

Podczas liczenia wpisów skaner buduje w RAM wspólny indeks metadanych.
Szacowany budżet to najmniejsza z wartości 384 MiB, 20% limitu procesu roboczego
i 80% dostępnej pamięci. Gdy indeks się nie mieści lub wystąpi błąd przejścia,
detektory ponownie czytają drzewo katalogów. Pliki bez rozszerzenia pomija wyłącznie
kontrola zgodności rozszerzenia z nagłówkiem.

Najedź na tekst postępu skanu dysku, aby sprawdzić użycie CPU (100% na rdzeń),
sumę RSS procesów, wpisy na sekundę i transfer obrazu pomiędzy procesami (IPC).
Transfer IPC może różnić się od fizycznego transferu dysku. W terminalu użyj
`scan --progress`. Czas sprawdzania sygnatur jest szacowany osobno.

Używaj niezmienionych obrazów. Program rozpoznaje pliki po ścieżce i metadanych
systemu plików. Zmiana źródła lub ustawień może rozpocząć osobny skan.
Po zakończeniu program usuwa punkt wznowienia. Kolejne pełne skany dodają wyniki do sprawy.

### Rescan

Przycisk **Rescan** na górnym pasku uruchamia skan od początku po potwierdzeniu.
Na karcie **Pamięć** lub gdy nie ma otwartego dysku, dotyczy zrzutu pamięci.
W pozostałych przypadkach otwiera ustawienia skanu bieżącego dysku.
Zrzut można też wybrać przez **Analiza → Skanuj zrzut pamięci od początku...**.

W terminalu dodaj `--rescan` do `scan` lub `memory scan`. Program zeruje postęp
tylko dla wybranego źródła i ustawień. Wcześniejsze wyniki pozostają w sprawie,
więc wpisy mogą się powtarzać. Po przerwaniu nowego skanu wznów go bez tej flagi.

## Testy
```
pytest -m "integration or not integration"
ruff check .
mypy
python -P scripts/landlock_smoke.py   # tylko Linux
```
CI w GitHub Actions uruchamia sie tylko recznie (zakladka Actions, workflow `ci`).
Walidacja na prawdziwych bibliotekach i obrazach: `docs/VALIDATION.md`.

## Przeglądanie dowodów

- Na karcie Pliki wyszukuj fragment nazwy lub ścieżki w całym wolumenie. Wyszukiwanie
  w treści wymaga sprawy. Działa w tle, zapisuje trafienia w artefaktach i obejmuje
  UTF-8 oraz UTF-16LE. Limit to 1 GiB na plik, 100 trafień na plik i 10 000 łącznie.
- Kolor katalogu oznacza jego bezpośrednią zawartość. Szary oznacza pusty katalog,
  niebieski same podkatalogi, zielony same pliki, fioletowy oba rodzaje.
  Domyślny kolor pozostaje przy braku danych. Metadane zawierają typ z sygnatury.
- Kliknij nagłówek kolumny, aby filtrować. W podglądzie bazy filtr dotyczy bieżącej
  strony. W drzewie katalogi pozostają widoczne, aby nadal można było je rozwinąć.
- Ctrl+F (na macOS Cmd+F) szuka w widocznym podglądzie. Tryby całego pliku
  przeszukują surowe bajty UTF-8 albo hex. Kolejne trafienia otwierają odpowiedni wiersz Hex.
- Kopiuj komórkę lub użyj Ctrl+C / Cmd+C na zaznaczeniu. Eksport pliku lub folderu
  otworzysz z menu podręcznego. Na karcie Artefakty zaznacz wiersz i wybierz Eksportuj JSON.
  W terminalu użyj `analizator export-artifact 42 --case sprawa.noindex --out wynik.json`.

Autor: Cr3pT[MM] 2026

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

## Rozszerzona oś czasu (Super Timeline)

Karta łączy datowane artefakty całej sprawy, w tym pamięć i dzienniki, ze zdarzeniami
MACB z jednego wybranego eksportu dysku. Przy otwieraniu sprawy program wybiera
ostatnio zmodyfikowany eksport. Możesz zmienić plik albo wybrać same artefakty.
Przycisk budowania osi tworzy nowy eksport dla otwartego wolumenu.

Kopie artefaktów w eksporcie są pomijane. Tabela pokazuje aktualne wpisy bazy po
odświeżeniu sprawy. Osobny licznik wskazuje, ile artefaktów nie miało daty. Użyj
kolumn pochodzenia, modułu, ważności i ATT&CK oraz filtra czasu. ID wskazuje rekord
w sprawie, do którego można dodać notatkę lub tag.

## Panel incydentu

Liczniki obejmują całą sprawę, również artefakty bez daty. Kliknij poziom ważności,
wybierz moduł lub technikę ATT&CK i zawęź tabelę tekstem. Domyślnie najpierw widać
najwyższą wagę przypisaną przez detektory, a w jej obrębie najnowsze wpisy.
Wybierz datowany wpis i kliknij **Pokaż na osi czasu**, aby przejść do jego ID.
Filtry osi pozostają aktywne. Każdy zapisany artefakt jest liczony osobno,
również po ponownym skanowaniu. Waga znaleziska sama nie potwierdza incydentu.

## Korelacje

Otwórz **Korelacje**, aby pogrupować artefakty całej sprawy według wspólnego
SHA-256, identyfikatora binarnego, URL, ścieżki lub polecenia. GUID procesu
porównywany jest w obrębie nazwy komputera, a PID między wtyczkami dla tej samej
ścieżki zrzutu. Grupa wymaga różnych typów źródeł albo tego samego SHA-256
pod różnymi ścieżkami. Powtórne skany mogą zwiększyć liczebność grupy.

Wybierz grupę, sprawdź pola w dolnej tabeli i przejdź z datowanego wpisu na oś czasu.
Wspólna wartość może wystąpić na wielu komputerach lub w różnych okresach.
Zweryfikuj źródło i czas przed wyciągnięciem wniosków. Grupy są wyliczane
lokalnie po otwarciu zakładki i nie zmieniają zapisanych artefaktów.

## Ciekawe pliki i Złośliwe pliki

Otwórz wolumin i wybierz **Ciekawe pliki** obok raportu. W tle powstaje lista
przydzielonych plików z bieżącej partycji, woluminu lub migawki. Obejmuje do
200 000 dopasowań. Zakładki z licznikami pojawiają się tylko dla znalezionych
kategorii. Filtry korzystają z nazw i rozszerzeń. Na przykład plik
`places.sqlite` może pojawić się w historii przeglądarek i bazach danych.
DoubleExt obejmuje też legalne nazwy wieloczłonowe.

Dwuklik otwiera podgląd. Zaznacz plik do 32 MiB i wybierz **Analiza statyczna**,
żeby policzyć SHA-256 i sprawdzić zawartość. Skrypty dokumentu i makra nie są
uruchamiane. Wynik można przeszukiwać klawiszem Enter i kopiować. Odczyt
obiektów PDF obejmuje m.in. skrypty JavaScript i nazwy załączników. W dokumentach
Office sprawdzane są m.in. powiązania zewnętrzne, VBA i osadzone obiekty.
Sprawdź komunikaty o błędach, limitach i brakujących narzędziach.

- `python -m pip install '.[gui,documents]'` instaluje dodatki pypdf i oletools
  (olevba, oleid, mraptor, rtfobj). Opcja `.[all]` również je zawiera.
- Ustaw `ANALIZATOR_DOCUMENT_TOOLS` na bezwzględną ścieżkę zaufanego katalogu
  ze skryptami `pdfid.py`, `pdf-parser.py` i `oledump.py`. Używaj zweryfikowanych
  kopii narzędzi. Nie wskazuj katalogu z badanymi plikami.
- Lista załączników przez `pdfdetach -list` wymaga Popplera. Na Linuksie
  program korzysta z bubblewrap i prlimit w /usr/bin, a na macOS z sandbox-exec
  i Popplera z Homebrew. Przy braku izolacji narzędzie jest pomijane z komunikatem.
  Na Windows pozostaje analiza obiektów PDF przez pypdf.
- Opcjonalny ClamAV korzysta z lokalnej biblioteki i bazy systemowej lub
  zainstalowanej w Analizatorze. Nie wysyła plików do sieci.

**Do sprawdzenia** grupuje sygnały wymagające oceny. **Złośliwe pliki**
pojawiają się przy trafieniach ClamAV o wysokiej wadze albo zgodności z listą
szkodliwych skrótów w sprawie. Dwuklik pokazuje szczegóły. Przycisk wyszukania
na bieżącym woluminie wymaga sprawdzenia źródła, bo ścieżki mogą się powtarzać.
Ręczne analizy są tymczasowe. Zmiana woluminu usuwa je z widoku. Wyniki pełnych
skanów zapisane w sprawie są wczytywane niezależnie od wybranej partycji.

## Historia przeglądarek

Wybierz **Ciekawe pliki → HISTORIA PRZEGLĄDAREK**. Dwuklik w bazę albo
**Wizyty i pobrania** otwiera przeszukiwalną tabelę z maksymalnie 50 000
rekordów wybranego pliku. **Podgląd** otwiera sam plik. Można to zrobić
bez ponownego skanowania sprawy. Odczyt ręczny nie dopisuje zdarzeń do bazy sprawy.

Obsługiwane są bazy SQLite Chromium, Firefoksa i Safari, starszy plik
History.plist i kontenery History w WebCache Windows. Skan rozpoznaje też
profile Windows. Dla baz SQLite do 256 MiB parser uwzględnia zatwierdzone
ramki dostępnego pliku WAL do 64 MiB na kopii w pamięci. Dzienniki transakcyjne
ESE nie są odtwarzane. Dla starszego index.dat dostępny jest podgląd pliku.

## Eksport wyników pamięci

Wybierz wiersz w zakładce **Pamięć** i kliknij **Eksportuj znaleziska**.
Pełny rekord JSON zawiera zapisane pola artefaktu bez skrótu z tabeli.
Eksport wszystkich znalezisk obejmuje jeden zrzut, niezależnie od filtrów,
w tym powiązania, wyniki YARA i Volatility. Eksport BIN dotyczy dokładnych
trafień wyszukiwania z pozycją i długością. Odczytuje zrzut w celu weryfikacji
SHA-256 i może potrwać. Nie rekonstruuje całych plików z samych nagłówków.

## Opisy ATT&CK

Najedź na identyfikator w tabeli lub w selektorze technik panelu incydentu.
Wbudowane wskazówki po polsku działają bez internetu. Aby pobrać opisy i listy
platform dla dodatkowych technik, zaktualizuj katalog attack-enterprise w oknie
reguł. Wcześniej zbudowane katalogi mogą nie zawierać opisów.

## Powrót do analizy

Otwórz tę samą sprawę (.noindex). Artefakty i trafienia pełnego wyszukiwania są w pliku case.db.
Po zamknięciu lub zmianie sprawy program zapamiętuje ostatnią kartę, źródło, filtry i sortowanie
głównych tabel. Nie zapisuje w ustawieniach hasła do obrazu.

- **Ciekawe pliki** budują indeks przy pierwszym otwarciu zarejestrowanego woluminu.
  Indeksowanie uruchamia się też w tle po udanym skanie dysku w GUI, jeśli ten sam wolumin
  jest nadal aktywny i nie trwa inna analiza dokumentów. Pierwsze przejście wymaga odczytu
  nagłówków plików. W starszej sprawie może być potrzebne ponowne policzenie SHA-256.
- **Indeks sprawy** działa również po odłączeniu obrazu. Wybierz zapisany wolumin i wpisz
  frazę. SQLite FTS5 przeszukuje ścieżki i pierwsze 64 KiB wybranych plików tekstowych
  (m.in. TXT, MD, LOG, CSV, JSON, XML, HTML). Bez FTS5 program szuka podciągu przez SQL.
  Filtry kolumn dotyczą bieżącej strony 500 wpisów. Zaznacz plik, by zobaczyć metadane,
  zapisany raport lub historię. Odczyt pozostałej treści i eksport oryginału wymagają obrazu.
- **Pliki → Zawartość plików** wyszukuje w obrazie z limitami 1 GiB na plik i 10 000 trafień.
  Identyczne zapytanie korzysta z zapisanych identyfikatorów, także dla zera trafień.
  Stare trafienia bez powiązania z zapytaniem pozostają w Artefaktach. Ponowne uruchomienie
  wyszukiwania z CLI czyta obraz. Ręczna analiza statyczna odświeża raport.
- **Przebuduj indeks** sprawdza SHA-256 i tworzy nową bazę plików. Przerwanie nie zastępuje
  poprzedniej bazy. **Rescan** dotyczy skanowania artefaktów. Przy zwykłym otwarciu program
  sprawdza zapisany SHA-256, ścieżkę, metadane segmentów, partycję, wolumin i migawkę,
  bez ponownego haszowania wszystkich danych.

Pliki volume-*.sqlite i analysis.sqlite w katalogu sprawy zawierają dane pochodne, w tym
fragmenty treści, raporty, korelacje i zapytania. Nie są szyfrowane przez program. Chroń
i archiwizuj cały katalog jak materiał dowodowy, również gdy obraz źródłowy jest zaszyfrowany.

## Dokumentacja projektu

[Stan prac](docs/STATE.md) · [Plan](docs/PLAN.md) · [Specyfikacja](docs/SPEC.md) · [Walidacja](docs/VALIDATION.md)
