# Analizator

Analizator to narzędzie do informatyki śledczej i reagowania na incydenty (DFIR).
Odczytuje obrazy dysków i zrzuty pamięci, a wyniki zapisuje w katalogu sprawy.
W polskim lub angielskim interfejsie możesz przejść od podejrzanego pliku do zdarzeń
na osi czasu, dodać notatkę i przygotować raport HTML lub PDF. Te same zadania
możesz wykonywać w terminalu.

[Pierwsza sprawa](docs/OBSLUGA.md) · [Instalacja](docs/INSTALL.md) · [Akwizycja](docs/ACQUISITION.md) · [Katalog detektorów i formatów](docs/KATALOG.md) · [Pełna dokumentacja](docs/README.md)

![Panel incydentu w sprawie demonstracyjnej APFS z podziałem na wagi i techniki ATT&CK](docs/screenshots/incydent.png)

*Przykład z syntetycznego obrazu macOS. Spośród 614 artefaktów detektory przypisały sześciu wysoką wagę. Każde takie wskazanie wymaga weryfikacji.*

## Wymagania i zakres analizy

- Python 3.15+, macOS 27+ na Apple Silicon, Linux z Landlockiem lub Windows 10/11 z AppContainerem.
- Obrazy RAW/dd, E01, DMG, sparseimage, sparsebundle oraz [dyski maszyn wirtualnych](docs/SKAN.md#dyski-maszyn-wirtualnych). Obsługa obejmuje m.in. APFS, HFS+, NTFS, ext4 i FAT.
- Zrzuty RAM, w tym RAW, LiME, ELF core i zrzuty Windows. Analiza pamięci może korzystać z osobno zainstalowanego Volatility 3.
- Analiza korzysta z lokalnych danych. Pobieranie reguł wymaga sieci. Opcjonalny asystent LLM przekazuje wybrany kontekst lokalnej usłudze za zgodą użytkownika.

## Zabezpieczenie fizycznego hosta

**Najpierw wykonaj i zweryfikuj obrazy wszystkich dysków objętych sprawą, potem zrzut RAM.**
Nie restartuj hosta przed zrzutem. Jeżeli grozi utrata danych ulotnych, zabezpiecz RAM wcześniej
i udokumentuj odstępstwo. [Tryb dowodowy CLI](docs/ACQUISITION.md) obejmuje obrazy RAW
w Linuksie, Windows i macOS, klonowanie w Linuksie oraz zrzuty RAM na USB w Linuksie i Windows (WinPmem).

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

[Instrukcja ze zrzutami ekranu](docs/OBSLUGA.md) opisuje wybór detektorów, przegląd wyników, analizę RAM i kontrolę raportu. [Wnioski analityka](docs/WNIOSKI-RAPORT.md) można zapisać osobno od alertów narzędzia.

## Jak przebiega skan z NSRL

Przy włączonej opcji **Skanuj pliki znane z NSRL dopiero po nierozpoznanych**
Analizator podczas jednego odczytu pliku liczy trzy skróty i zachowuje w RAM
do 512 bajtów nagłówka. Po porównaniu skrótów z bazą rozpoznaje typ z tych
bajtów. W historii sprawy zapisuje SHA-256, wynik porównania i typ pliku.

```mermaid
flowchart TD
    A[Plik] --> B[MD5, SHA-1, SHA-256 i nagłówek]
    B --> C{Wyłącznie znany dobry plik?}
    C -->|Tak| D[Odłóż do drugiego przebiegu]
    C -->|Nie| E[Rozpoznaj typ z nagłówka]
    D --> F[Zapisz typ i skrót znanego pliku]
    E --> G[Zapisz wyniki i punkt wznowienia]
    G --> H[YARA i ClamAV dla zatwierdzonej partii]
    G --> I[Po klasyfikacji kolejki EVTX, minidump i innych parserów]
    H --> J[Zakończ pierwszy przebieg]
    I --> J
    J --> K[Analiza odłożonych plików]
    F --> K
```

Na początku nowego skanu YARA i ClamAV mogą pracować równolegle z hashowaniem
kolejnych plików. Zależy to od źródła, liczby rdzeni i dostępnego RAM.
Przy wznowieniu lub mniejszym budżecie zasobów program może wykonać etapy
kolejno. Puste pliki i dopasowania do list ostrzegawczych pozostają w pierwszym
przebiegu. Analizy całego woluminu zachowują pełny kontekst.

Procesy skanujące korzystają ze wspólnej pamięci podręcznej obrazu w RAM.
Identyczne żądanie odczytu może zostać obsłużone bez ponownego sięgania do
źródła. Po usunięciu bloku z pamięci, przy innym zakresie bajtów lub po
ponownym uruchomieniu programu detektor może odczytać dane ponownie.
[Szczegóły skanowania i wznawiania](docs/SKAN.md).

## Praca ze sprawą

- [Podgląd obrazu przed rejestracją](docs/SKAN.md#szybki-podgląd-i-rejestracja-obrazu) i [wznawianie skanu](docs/SKAN.md#wznawianie-skanu-dysku-i-pamięci)
- [Przeglądanie wyników](docs/WYNIKI.md) i [powrót do sprawy bez obrazu](docs/WYNIKI.md#powrót-do-analizy)
- [Tryb verbose i zapis logów](docs/SKAN.md#diagnostyka)

## Ochrona materiału dowodowego

- Zadania GUI wymagają instalacji Analizatora w środowisku używanego interpretera. Uruchamiają się z opcją `-I`. Samo ustawienie `PYTHONPATH` nie wystarczy.
- Na Linuksie uruchamiaj procesy analizy jako zwykły użytkownik bez uprawnień roota.
- W systemach POSIX nowe katalogi spraw są prywatne (0700), pliki mają domyślnie 0600, a zakończone obrazy tylko do odczytu 0400. Uprawnienia istniejących spraw pozostają bez zmian.
- Na macOS wybierz katalog docelowy z końcówką `.noindex`. Domyślnie rozpakowane pliki trafią do sąsiedniego katalogu `<archiwum>.unpack.noindex`. Opcja CLI `--allow-indexing` pozwala świadomie zaakceptować indeksowanie. Sam sufiks nie gwarantuje wyłączenia podglądów systemowych.
- Usługa LLM pod adresem lokalnym może przechowywać lub przekazywać dane dalej. Przed każdym wysłaniem kontekstu sprawy GUI wymaga zgody. W CLI służy do tego flaga `--send-case-context`, np. `analizator llm summary --case sprawa.noindex --send-case-context`.

## Licencje

Główny kod jest objęty [Apache 2.0](LICENSE). Moduł `volbridge` ma odrębną
[Volatility Software License 1.0](src/analizator/volbridge/LICENSE).
Przed udostępnieniem pakietu lub wyników reguł sprawdź [warunki i otwarte kwestie](docs/LICENCJE.md).

## Testy
```
pytest -m "integration or not integration"
ruff check .
mypy
python -P scripts/landlock_smoke.py   # tylko Linux
```

[Walidacja na rzeczywistych obrazach](docs/VALIDATION.md) · [Budowanie pakietów](docs/PACKAGING.md) · [Stan projektu](docs/STATE.md)
