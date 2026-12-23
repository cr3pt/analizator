# Budowanie i dystrybucja

Przed wydaniem sprawdź [licencje i ograniczenia dystrybucji](LICENCJE.md).
W katalogu `.dist-info/licenses/` pliku wheel powinny być `LICENSE` i `src/analizator/volbridge/LICENSE`.
Sprawdź też oba pola `License-File` w `METADATA` i zawartość sdist, który zawiera dodatkowo dane testowe.

## Python: wheel, sdist, pipx (T-021a, gotowe)
- Wersja: jedno zrodlo `src/analizator/__init__.py` (`[tool.hatch.version]`).
- Budowanie: `uv build` (albo `python -m build`) -> `dist/analizator-<wersja>.tar.gz` i `-py3-none-any.whl`.
- Instalacja jako narzedzie: `pipx install ".[all]"` lub `uv tool install ".[all]"`
  (z pliku: `pipx install "dist/analizator-<wersja>-py3-none-any.whl[fs,yara]"`).
- Extras: `fs` (pytsk3; dla 3.15 kompilacja ze zrodel, na macOS potrzebne Xcode CLT), `apfs`, `e01`,
  `yara`, `gui`, `dmg` (pyliblzfse: DMG z LZFSE), `crypto`, `expose` i `documents` wchodzą w skład `all`. Osobno wybierz `7z` lub `dev` (testy).
- Kontrola: `scripts/smoke_install.sh [python] [extras]` buduje paczki, instaluje wheel w czystym venv,
  uruchamia CLI poza drzewem zrodel (`--version`, `ls`, `scan` w workerze z sandboxem na ext4).
  Wynik 2026-12-07 (Linux, Python 3.15.2, extras `fs`): OK, `signatures: 1`.

## AppImage (T-021d, gotowe)
- `scripts/appimage/build.sh [wyjscie.AppImage] [extras]` (domyslnie `dist/analizator-<wersja>-<arch>.AppImage`, `all`):
  Przypięty Python 3.15.3 z python-build-standalone; wybór innego wydania wymaga pełnej wersji
  w `ANALIZATOR_APPIMAGE_PYTHON`. Zależności aplikacji są instalowane z `uv.lock` z weryfikacją
  sum pakietów, a appimagetool i runtime mają przypięte sumy dla x86_64 oraz aarch64. Zmiana
  po stronie dostawcy przerywa budowę przed uruchomieniem narzędzia. `AppRun` stosuje
  `python -I -m analizator`; przy budowaniu nie potrzeba FUSE. Obok obrazu powstaje plik `.sha256`.
  To nie jest w pełni hermetyczna budowa: zależności narzędzi użytych do budowania pakietów ze źródeł
  nie są częścią blokady zależności aplikacji.
- `scripts/appimage/smoke.sh plik.AppImage`: `scan` na ext4 w workerze (Landlock+seccomp) poza drzewem zrodel.
  Wynik 2026-12-15 (x86_64, Python 3.15.3, extras `all`): OK, ~300 MB, budowa ~35 s.
- Uruchamianie bez FUSE: `APPIMAGE_EXTRACT_AND_RUN=1 ./analizator-...AppImage ...`. GUI potrzebuje bibliotek
  hosta (EGL/GL, xkbcommon, fontconfig, dbus), jak przy instalacji z pip.

## Instalatory (T-041)
- `install.sh` (macOS, Linux) i `install.ps1` (Windows): `docs/INSTALL.md`.
- Windows korzysta z instalatora PowerShell. MSI pozostaje w planach.
