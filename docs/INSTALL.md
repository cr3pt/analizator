# INSTALL (T-041)

Instalatory instaluja z lokalnego klonu repozytorium (pakiet nie jest na PyPI, repo jest prywatne).
Zawsze: wykrycie srodowiska -> plan z dokladnymi komendami -> zgoda (`t`) -> wykonanie -> sprawdzenie.
`--dry-run` / `-DryRun` tylko wypisuje plan. Bez terminala trzeba podac `--yes` / `-Yes`.

## macOS i Linux: `./install.sh`
```
git clone https://github.com/cr3pt/analizator
cd analizator
./install.sh --dry-run
./install.sh
```
Opcje: `--extras fs,apfs,...` (domyslnie `all`), `--no-gui`, `--dev` (`.venv` w repo + extras `dev`),
`--source KATALOG`, `--no-system` (tylko wypisz brakujace pakiety), `--uv-method auto|brew|pkg|pipx|script`, `--yes`.

Wykrywa: system i wersje, architekture (arm64/x86_64, Rosetta 2 na Apple Silicon), menedzer pakietow
(brew, apt, dnf, pacman, zypper; Alpine odrzucany: brak kol musl), uv, kompilator C (na macOS Xcode CLT),
Landlock (`/sys/kernel/security/lsm`; po instalacji prawdziwa proba ABI).

Instaluje tylko brakujace elementy:
- pakiety systemowe (jedyny krok z `sudo`): kompilator, gdy potrzebny (`dmg` -> pyliblzfse ma tylko zrodla;
  inne extras maja kola dla x86_64/arm64), biblioteki Qt dla GUI (glib, EGL/GL, fontconfig, dbus, xkbcommon, xcb-*),
  curl gdy brak narzedzia do pobrania uv. Na macOS zamiast tego `xcode-select --install` (okno Apple, potem ponowne uruchomienie);
- uv: brew (macOS) / pacman, dnf (Linux) / oficjalny instalator astral.sh do `~/.local/bin` bez zmian w plikach powloki / pipx;
- Python 3.15 przez `uv python install` (Python systemowy nietkniety);
- `uv tool install "analizator[extras] @ <repo>"` (izolowany venv, skrot `~/.local/bin/analizator`);
- `uv tool update-shell` tylko gdy `~/.local/bin` nie ma w PATH.

Nie robi: nie wylacza SIP, Gatekeepera ani zabezpieczen jadra, nie nadaje Full Disk Access (tylko instrukcja:
Ustawienia systemowe > Prywatnosc i ochrona > Pelny dostep do dysku > Terminal; potrzebne tylko do zywego systemu i /dev/rdiskN).

Gdy uv zainstaluje przedpremierowego Pythona (stary uv), instalator ostrzega: `uv self update` albo `brew upgrade uv`.
Siec z blokada astral.sh: `--uv-method pipx` (Python pobierany z wydan python-build-standalone na GitHubie;
lustro: zmienna `UV_PYTHON_INSTALL_MIRROR`).

## Windows: `.\install.ps1`
```
powershell -ExecutionPolicy Bypass -File .\install.ps1 -DryRun
powershell -ExecutionPolicy Bypass -File .\install.ps1
```
Samo `.\install.ps1` zwykle konczy sie bledem „running scripts is disabled on this system” (domyslna ExecutionPolicy
Restricted, a plik z pobranego ZIP-a ma znacznik Zone.Identifier). `-ExecutionPolicy Bypass` dotyczy tylko tego
jednego uruchomienia i niczego nie zmienia w ustawieniach systemu.
Po instalacji uv (winget/scoop/astral.sh) instalator odswieza PATH z rejestru i szuka `uv.exe` w znanych miejscach
(`%LOCALAPPDATA%\Microsoft\WinGet\Links` i `Packages`, `~\.local\bin`, `~\scoop\shims`), a dalsze kroki wywoluje
pelna sciezka, wiec nie trzeba otwierac nowej powloki.
Opcje: `-Extras`, `-NoGui`, `-Dev`, `-Source`, `-UvMethod auto|winget|scoop|script`, `-Yes`.
Bez administratora; uv z winget (`--scope user`), scoop albo astral.sh. Domyslne extras bez `dmg` (wymaga MSVC Build Tools).
Parsery dowodow dzialaja w sandboxie AppContainer (T-012e3d, PR #100); przy pierwszym uruchomieniu worker dopisuje
ACE odczytu dla profilu `analizator.worker` do katalogow Pythona i venv. `--unsafe-no-sandbox` jest na Windows odrzucany.
`-Dev` bez `cl.exe` ostrzega: lz4 (extra dev) nie ma kola cp315 dla Windows i wymaga MSVC Build Tools.

## Sprawdzone (2026-12-12)
- Ubuntu 24.04 (kontener, zwykly uzytkownik + sudo): pelna instalacja `all` z pakietami apt, uv przez pipx; `analizator --version`,
  Landlock ABI 7, `QApplication` offscreen z PySide6 dziala. Brakujace po instalacji biblioteki dotycza tylko QtWebEngine/Multimedia (nieuzywane).
- Fedora 43 i Arch (kontenery): wykrycie dnf/pacman i plan pakietow; instalacja `--no-system` (repozytoria dystrybucji niedostepne z sandboxa).
- openSUSE: tylko plan (nazwy pakietow niesprawdzone). Debian 13: repozytoria niedostepne z sandboxa, nazwy jak w Ubuntu 24.04.
- install.ps1: pwsh 7.5 na Linuksie z `AI_FORCE_WINDOWS=1` (plan, bledy, instalacja uv tool, uv z winget poza PATH).
  Windows 11 / PowerShell 5.1 (Marcin, 2026-12-13): krok 2 padal na „'uv' is not recognized” po winget; naprawione.
- macOS: testy z atrapami (`tests/test_install_sh.py`); na prawdziwym Macu do sprawdzenia przez Marcina.
