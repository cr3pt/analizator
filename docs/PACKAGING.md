# PACKAGING (T-021)

## Python: wheel, sdist, pipx (T-021a, gotowe)
- Wersja: jedno zrodlo `src/analizator/__init__.py` (`[tool.hatch.version]`).
- Budowanie: `uv build` (albo `python -m build`) -> `dist/analizator-<wersja>.tar.gz` i `-py3-none-any.whl`.
- Instalacja jako narzedzie: `pipx install "analizator[all]"` lub `uv tool install "analizator[all]"`
  (z pliku: `pipx install "dist/analizator-<wersja>-py3-none-any.whl[fs,yara]"`).
- Extras: `fs` (pytsk3; dla 3.15 kompilacja ze zrodel, na macOS potrzebne Xcode CLT), `apfs`, `e01`,
  `yara`, `gui`, `dmg` (pyliblzfse: DMG z LZFSE), `all` = wszystkie, `dev` = testy.
- Kontrola: `scripts/smoke_install.sh [python] [extras]` buduje paczki, instaluje wheel w czystym venv,
  uruchamia CLI poza drzewem zrodel (`--version`, `ls`, `scan` w workerze z sandboxem na ext4).
  Wynik 2026-12-07 (Linux, Python 3.15.2, extras `fs`): OK, `signatures: 1`.

## Instalatory (T-041)
- `install.sh` (macOS, Linux) i `install.ps1` (Windows): `docs/INSTALL.md`.

## Plan dalszych krokow
- T-021b Homebrew: formula `virtualenv_install_with_resources`, `depends_on "python@3.15"`, zasoby
  pytsk3/libfsapfs-python/libewf-python ze zrodel; test `brew install --build-from-source` i
  `brew audit --strict` tylko na macOS.
- T-021c macOS .app: aplikacja z PySide6 (PyInstaller lub briefcase), App Sandbox + hardened runtime
  (entitlements: tylko odczyt plikow wybranych przez uzytkownika, bez sieci), podpis Developer ID,
  `notarytool` + `stapler`; Full Disk Access opisany w dokumentacji (nie da sie go nadac programowo).
  Wymaga Maca i konta Apple Developer.
- T-021d AppImage (Linux): python-appimage lub appimagetool z osadzonym Pythonem 3.15 i extras `all`.
- MSI (Windows): odlozone razem z Windows.
