# analizator

Otwarte narzedzie DFIR w stylu Autopsy / FTK Imager: tylko odczyt, offline, priorytet macOS i APFS.
Stan projektu: `docs/STATE.md`; zadania: `docs/PLAN.md`; specyfikacja: `docs/SPEC.md`.

## Wymagania
- Python 3.15+
- Host: macOS 27+ (Apple Silicon) lub Linux z Landlockiem. Windows jako host jest odlozony.
- Opcjonalnie: `pytsk3` (NTFS, ext4, FAT, HFS+; dla Pythona 3.15 kompiluje sie ze zrodel), `libfsapfs-python` (APFS), `yara-x` (YARA), `libewf-python` (E01), `pyliblzfse` (DMG z kompresja LZFSE), `PySide6` (GUI). Obrazy: RAW/dd, E01, DMG (UDIF), .sparsebundle.

## Instalacja
Jako narzedzie: `pipx install "analizator[all]"` (albo `uv tool install "analizator[all]"`); szczegoly: `docs/PACKAGING.md`.

Do rozwoju:
```
python3.15 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,all]"
```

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

## Testy
```
pytest -m "integration or not integration"
ruff check .
mypy
python -P scripts/landlock_smoke.py   # tylko Linux
```
CI w GitHub Actions uruchamia sie tylko recznie (zakladka Actions, workflow `ci`).
Walidacja na prawdziwych bibliotekach i obrazach: `docs/VALIDATION.md`.
