# analizator

Otwarte narzedzie DFIR w stylu Autopsy / FTK Imager: tylko odczyt, offline, priorytet macOS i APFS.
Stan projektu: `docs/STATE.md`; zadania: `docs/PLAN.md`; specyfikacja: `docs/SPEC.md`.

## Wymagania
- Python 3.15+
- Host: macOS 27+ (Apple Silicon) lub Linux z Landlockiem. Windows jako host jest odlozony.
- Opcjonalnie: `pytsk3` (NTFS, ext4, FAT, HFS+; dla Pythona 3.15 kompiluje sie ze zrodel), `libfsapfs-python` (APFS), `yara-x` (YARA), `libewf-python` (E01), `pyliblzfse` (DMG z kompresja LZFSE), `PySide6` (GUI). Obrazy: RAW/dd, E01, DMG (UDIF), .sparsebundle.

## Instalacja
Instalator wykrywa system, architekture i menedzer pakietow, pokazuje plan i pyta o zgode (szczegoly: `docs/INSTALL.md`):
```
git clone https://github.com/cr3pt/analizator
cd analizator
./install.sh --dry-run
./install.sh
```
Windows (niewspierany host, dowody blokowane do czasu sandboxa): `.\install.ps1 -DryRun`.
Do rozwoju: `./install.sh --dev` (albo `uv sync --python 3.15 --all-extras`). Pakowanie: `docs/PACKAGING.md`.

## Uzycie (przyklady)
```
analizator hash obraz.dd --case sprawa.noindex
analizator partitions obraz.dd
analizator ls obraz.dd -r
analizator ls mac.dd --partition 2 --volume 0 -r   # APFS: wolumen w kontenerze
analizator scan obraz.dd --case sprawa.noindex [--hashdb h.db] [--yara reguly/] [--no-<detektor>]
analizator search obraz.dd --case sprawa.noindex --text haslo -i --regex '\d{4}-\d{4}'
analizator timeline obraz.dd --case sprawa.noindex
analizator report --case sprawa.noindex --out raport.pdf    # albo raport.html
analizator acquire /dev/sdX --out dowod.E01 --format e01 --case sprawa.noindex   # albo RAW; docs/ACQUISITION.md
analizator collect /Volumes/Dane --out dane.tar --case sprawa.noindex   # akwizycja logiczna
analizator sigma --case sprawa.noindex --out reguly.yml       # reguly Sigma (IOC) z wynikow medium/high
analizator gui obraz.dd --case sprawa.noindex
```
Na macOS katalog sprawy musi konczyc sie na `.noindex` (wylaczenie Spotlight, SPEC §4.3).

## GUI (bez terminala)
`analizator` bez argumentow (albo `analizator gui`) otwiera okno PySide6. Pasek narzedzi prowadzi przez cala sprawe:
New case (dokleja `.noindex`) albo Open case, Add image (hash do sprawy; dla szyfrowanego DMG pyta o haslo i podstawe prawna),
wybor partycji i wolumenu APFS po lewej, drzewo plikow z podgladem Hex/Text/Metadata, Scan (wybor detektorow, baza hashy, YARA,
pasek postepu, Anuluj), Timeline (filtr tekstu, zakres dat, strefa czasowa), Tag/Note/Bookmark, Report (HTML/PDF) i Verify audit.
Kazda zmiana sprawy to ta sama komenda CLI uruchomiona w tle (zakladka Log pokazuje jej odpowiednik), wiec audyt jest identyczny.
Okna wyboru plikow sa Qt, nie systemowe (bez podgladu Quick Look dowodow).

Kreator "Open evidence (wizard)" (otwiera sie sam, gdy GUI startuje bez obrazu i sprawy) prowadzi krok po kroku:
1. Sprawa: nowa (dokleja `.noindex`, katalog musi byc pusty) albo istniejaca (`case.db`; na macOS nazwa z `.noindex`), badacz.
2. Dowod: dowod juz w sprawie, plik obrazu (format rozpoznany z naglowka) albo urzadzenie do akwizycji
   (RAW/E01, nowy plik, naglowki E01; macOS `/dev/rdiskN`, Linux `/dev/sdX`).
3. Szyfrowanie: haslo DMG albo haslo/klucz odzyskiwania FileVault z podstawa prawna (sekret nie trafia do audytu).
4. Partycja i wolumen APFS: lista z workera, domyslnie najwieksza; Dalej otwiera system plikow na probe.
5. Analiza: strefa czasowa (`--tz`), skan z wyborem detektorow/bazy hashy/YARA, os czasu.
6. Podsumowanie z komendami CLI; Zakoncz uruchamia je po kolei i zatrzymuje sie na pierwszym bledzie.
Kazdy krok sprawdza pola przed przejsciem dalej i pokazuje, co poprawic.

## Testy
```
pytest -m "integration or not integration"
ruff check .
mypy
python -P scripts/landlock_smoke.py   # tylko Linux
```
CI w GitHub Actions uruchamia sie tylko recznie (zakladka Actions, workflow `ci`).
Walidacja na prawdziwych bibliotekach i obrazach: `docs/VALIDATION.md`.
