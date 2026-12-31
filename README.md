# Analizator

Analizator to narzędzie do informatyki śledczej i reagowania na incydenty (DFIR).
Odczytuje obrazy dysków i zrzuty pamięci, a wyniki zapisuje w katalogu sprawy.
W polskim lub angielskim interfejsie możesz przejść od podejrzanego pliku do zdarzeń
na osi czasu, dodać notatkę i przygotować raport HTML lub PDF. Te same zadania
możesz wykonywać w terminalu.

[Schemat skanowania z NSRL](#jak-przebiega-skan-z-nsrl) · [Pierwsza sprawa](docs/OBSLUGA.md) · [Instalacja](docs/INSTALL.md) · [Akwizycja](docs/ACQUISITION.md) · [Katalog detektorów i formatów](docs/KATALOG.md) · [Plan migracji Rust](docs/PLAN-RUST.md) · [Pełna dokumentacja](docs/README.md)

![Panel incydentu w sprawie demonstracyjnej APFS z podziałem na wagi i techniki ATT&CK](docs/screenshots/incydent.png)

*Przykład z syntetycznego obrazu macOS. Spośród 614 artefaktów detektory przypisały sześciu wysoką wagę. Każde takie wskazanie wymaga weryfikacji.*

## Jak przebiega skan z NSRL

Przy wybranej bazie NSRL i domyślnie zaznaczonej opcji **Analizuj pliki znane
z NSRL w etapie III** skaner dzieli pliki na dwie grupy już w etapie I.
**Etap III pobiera odłożone pliki z etapu I. Wyniki etapu II pozostają w sprawie.**

![Etap I rozdziela pliki między etapy II i III. Oba zapisują wyniki w tej samej sprawie. Po skanie standardowym możesz wybrać DEEP SEARCH.](docs/skan-nsrl.svg)

1. **ETAP I – analiza obrazu.** Podczas jednego odczytu pliku skaner oblicza
   MD5, SHA-1 i SHA-256 oraz zachowuje w pamięci do 512 bajtów nagłówka.
   Porównuje skróty z bazą, określa typ pliku i zapisuje w historii sprawy
   SHA-256, wynik porównania i typ. Pliki znane z NSRL odkłada do etapu III.
2. **ETAP II – analiza plików o nieznanym pochodzeniu (brak w bazie NSRL).**
   W tej grupie pozostają też pliki puste, trafienia z list ostrzegawczych
   i pliki z błędami odczytu. Błędy są raportowane. Moduły wymagające
   kontekstu całego woluminu analizują go raz. Po zapisie wyników możesz
   je przejrzeć i opcjonalnie otworzyć lokalnego asystenta LLM.
   Wysłanie zapytania wymaga osobnego potwierdzenia.
3. **ETAP III – analiza plików o znanym pochodzeniu (istnieją w bazie NSRL).**
   W oknie programu wybierz rozpoczęcie teraz lub wróć później przez **Skanuj**.
   Detektory plikowe analizują odłożoną grupę i dodają wyniki do tej samej sprawy.
   Przy pustej kolejce etap kończy się bez ponownego skanowania plików.

**Po skanie standardowym** program może zaproponować uzupełnienie pominiętych
modułów, a następnie **Etap 4 – DEEP SEARCH** dla tego samego źródła.
Pogłębione wyszukiwanie wymaga potwierdzenia. Możesz do niego wrócić przez
**Skanuj** lub **Analiza** po zakończeniu wymaganych etapów.

Etapy opisują przepływ plików. W nowym skanie YARA i ClamAV mogą już analizować
zapisane partie etapu II, gdy etap I jeszcze oblicza skróty kolejnych plików.
Przy wznowieniu lub mniejszej ilości zasobów skaner może pracować kolejno.

Procesy skanujące korzystają ze wspólnej pamięci podręcznej obrazu w RAM.
Przy częściowo pokrywających się odczytach skaner pobiera tylko brakujące
fragmenty, jeśli pozostałe bajty są jeszcze w pamięci. Po wznowieniu skanu
lub usunięciu bloku z RAM może być potrzebny ponowny odczyt.
[Szczegóły skanowania i wznawiania](docs/SKAN.md#schemat-skanowania-z-nsrl).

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
