# Instalacja Analizatora

Instalatory korzystają z lokalnego klonu repozytorium. Pokazują plan, pytają o zgodę i sprawdzają wynik.
Opcje `--dry-run` i `-DryRun` wyświetlają plan bez instalowania. W trybie bez terminala użyj `--yes` lub `-Yes`.

**Przed pobraniem** zdecyduj, czy potrzebujesz wszystkich baz. Sam NSRL zajmuje około 24 GB transferu i znacznie więcej miejsca podczas importu.
Do [pierwszej sprawy](OBSLUGA.md) wystarczy `./install.sh --no-rules` lub na Windows `.\install.ps1 -NoRules`.
Te opcje pomijają reguły i bazy. Pobranie Pythona i pakietów nadal może wymagać internetu.

Po instalacji sprawdź `analizator --version` i `analizator --help`. Jeśli powłoka nie znajduje polecenia, otwórz nowy terminal i sprawdź, czy katalog z `uv tool dir --bin` jest w PATH.
Uruchom `analizator gui`, aby sprawdzić dostępność interfejsu.

## Moduł Rust

W standardowej instalacji z zaufanej kopii źródeł `install.sh` i `install.ps1`
wybierają w podanej kolejności:

1. Lokalny plik `.whl` wskazany przez `ANALIZATOR_RUST_WHEEL`. Błąd instalacji
   jawnie wskazanego pakietu zatrzymuje instalację.
2. Jeden dołączony pakiet `analizator_evtx-0.17.0-cp315-cp315-*.whl` w
   `rust/evtx/dist`. Na Windows wybór obejmuje pakiety dla Windows.
   Wydawca powinien przygotować oddzielną paczkę na każdą platformę i architekturę.
   Przed instalacją sprawdź pochodzenie pakietu. Koła nie są zapisane w Git.
3. Jeżeli nie wybrano pakietu, a Cargo jest dostępne, budowę lokalną z
   `rust/evtx` (Rust 1.85 lub nowszy, możliwe pobieranie zależności).
4. Instalację Python bez kompilatora, również po błędzie automatycznej
   instalacji rozszerzenia. `ANALIZATOR_RUST=off` pomija automatyczny wybór.

Na maszynie budującej uruchom z katalogu repozytorium
`uv build --wheel --python 3.15 --out-dir rust/evtx/dist rust/evtx`.
W środowisku deweloperskim po synchronizacji użyj `uv pip install ./rust/evtx`.

Na każdej platformie `analizator --engine-info` pokazuje wybrany silnik.
Wersja 0.17 wymaga CPython 3.15 z GIL i zgodnego ABI. Starszy moduł 0.16
może obsługiwać wyniki i korelacje. Pozostałe instalacje używają Pythona.

[Zakres migracji i odtwarzanie pomiarów](RUST.md)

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

Instalator przygotowuje następujące składniki (APT może też zaktualizować ClamAV).
- pakiety systemowe (jedyny krok z `sudo`): kompilator, gdy potrzebny (`dmg` -> pyliblzfse ma tylko zrodla;
  inne extras maja kola dla x86_64/arm64), biblioteki Qt dla GUI (glib, EGL/GL, fontconfig, dbus, xkbcommon, xcb-*),
  curl gdy brak narzedzia do pobrania uv. Na macOS zamiast tego `xcode-select --install` (okno Apple, potem ponowne uruchomienie);
- uv: brew (macOS) / pacman, dnf (Linux) / oficjalny instalator astral.sh do `~/.local/bin` bez zmian w plikach powloki / pipx;
- Python 3.15 przez `uv python install` (Python systemowy nietkniety);
- `uv tool install "analizator[extras] @ <repo>"` (izolowany venv, skrot `~/.local/bin/analizator`);
- `uv tool update-shell` tylko gdy `~/.local/bin` nie ma w PATH.

Archiwa 7z i RAR (`analizator unpack`, T-048b): RAR v4/v5 i 7z dekoduje libarchive hosta (macOS i Linux maja ja
w systemie; Windows: zainstaluj libarchive lub ustaw `ANALIZATOR_LIBARCHIVE`); libarchive nie odszyfrowuje RAR/7z.
7z z haslem (AES) i wszystkimi koderami: extra `7z` (`--extras all,7z`; py7zr, kompiluje pybcj/inflate64).

Nie robi: nie wylacza SIP, Gatekeepera ani zabezpieczen jadra, nie nadaje Full Disk Access (tylko instrukcja:
Ustawienia systemowe > Prywatnosc i ochrona > Pelny dostep do dysku > Terminal; potrzebne tylko do zywego systemu i /dev/rdiskN).

Gdy uv zainstaluje przedpremierowego Pythona (stary uv), instalator ostrzega: `uv self update` albo `brew upgrade uv`.
Siec z blokada astral.sh: `--uv-method pipx` (Python pobierany z wydan python-build-standalone na GitHubie;
lustro: zmienna `UV_PYTHON_INSTALL_MIRROR`).

## Reguly i bazy do analizy (T-042)
Ostatni krok instalacji: `analizator rules update`. Aktualizacja pobiera dane przez sieć. Skan korzysta z kopii lokalnej. Blad pobierania nie przerywa instalacji (ponow: `analizator rules update`).
Ponowna instalacja nie pobiera tego samego drugi raz: plik jest pobierany tylko wtedy, gdy serwer zglasza
zmiane (ETag/Last-Modified, NSRL: opublikowany SHA-1) albo lokalna kopia jest uszkodzona; `--force` wymusza pobranie.
Zerwane lub zawieszone pobieranie jest ponawiane i wznawiane od miejsca przerwania (takze przy kolejnym
uruchomieniu); NSRL ma zapasowe endpointy S3 (NIST nie udostepnia innego lustra).
NSRL po pobraniu jest rozpakowywany i importowany (komunikaty z postepem): wymaga duzo miejsca (iOS: archiwum
5,6 GB -> baza 35 GiB tymczasowo; modern ~3x wiecej) i trwa godzinami. Przerwany import nie pobiera pliku ponownie.
Domyślny zestaw: sygnatury ClamAV (na macOS wymagają podpisanego pakietu Cisco), na innych systemach pakiet z menedżera (apt / dnf / pacman / zypper,
Windows: winget Cisco.ClamAV), na Ubuntu i Debianie także aktualizacja już zainstalowanych pakietów, i wszystkie zrodla z tabeli, takze NSRL (~24 GB pobierania, import godzinami).
Wlasny zestaw = odejmowanie: `--without nsrl,clamav,sigma-all` / `-Without ...` (nazwy zrodel albo rodzaje: yara, sigma, attack,
nsrl, clamav), skroty `--no-nsrl` / `-NoNsrl` i `--no-clamav` / `-NoClamAV` (bez pakietu i sygnatur). `--no-rules` / `-NoRules`
pomija krok, `--rules a,b` / `-Rules a,b` pobiera tylko wskazane. `--all-rules` / `-AllRules` = domyslne (zgodnosc wstecz).
`analizator rules update` bez nazw tez pobiera wszystko; `--without` odejmuje. Przy dwoch zestawach jednego rodzaju `installed`
wybiera pelniejszy (YARA Forge extended, Sigma all).

| Zrodlo | Domyslnie | Rozmiar | Licencja | Do czego |
|---|---|---|---|---|
| yara-forge-extended | tak (z extra yara) | 3 MB, ~10800 regul | rozne, per zestaw (naglowek w .yar) | `scan --yara installed` |
| yara-forge-core | tak (z extra yara) | 2 MB, ~5000 regul | jw. | `scan --yara installed:yara-forge-core` (mniej falszywych trafien) |
| sigma-all / sigma-core | tak | 3 / 1,5 MB | Detection Rule License 1.1 | `analizator sigma-match --case sprawa.noindex --rules installed` · [autorstwo](LICENCJE.md) |
| attack-enterprise | tak | 50 MB (STIX) | MITRE ATT&CK Terms of Use | nazwy i taktyki technik w raporcie i eksporcie Sigma |
| clamav | tak | ~350 MB (main, daily, bytecode) | [Warunki baz Cisco Talos](LICENCJE.md) | `scan --clamav installed`; pobiera freshclam z zainstalowanego ClamAV |
| nsrl-modern-minimal / nsrl-ios-minimal | tak | 18 GB / 5,6 GB | NIST, domena publiczna | `scan --hashdb installed` (pliki znane bazie) |

Katalog: macOS `~/Library/Application Support/analizator/rules` (z `.metadata_never_index`), Linux `~/.local/share/analizator/rules`,
Windows `%LOCALAPPDATA%\analizator\rules`; inny przez `ANALIZATOR_DATA_DIR`. `manifest.json` zapisuje URL, wersje (tag wydania),
SHA-256 i rozmiar pobrania, licencje oraz SHA-256 kazdego pliku; `analizator rules verify` sprawdza zgodnosc, a `scan` odmawia
uzycia pliku innego niz w manifescie. Archiwa sa rozpakowywane bez `..`, symlinkow i z limitem rozmiaru; reguly YARA kompiluje
worker w sandboxie (bledne pliki sa pomijane i wypisane w `compile-errors.txt`). NSRL: SHA-1 sprawdzany z plikiem `.sha` NIST,
import do bazy hashy trwa dlugo i wymaga kilkudziesieciu GB wolnego miejsca.
Antywirus (np. Microsoft Defender) moze uznac pliki regul YARA za podejrzane, bo zawieraja fragmenty malware; wtedy
`rules verify` pokaze brakujacy plik.
W GUI: Analiza > Reguly i bazy... (lista zrodel, zaznaczenie, Aktualizuj zaznaczone, Weryfikuj; NSRL wymaga potwierdzenia),
a w oknie skanu przycisk "Zainstalowane" wpisuje `installed` dla YARA i bazy hashy.
Komendy: `analizator rules list --available`, `analizator rules update --dry-run`, `analizator rules path`.

## Podpisany pakiet ClamAV na macOS

Przy instalacji interaktywnej z sygnaturami ClamAV skrypt może sam pobrać i zainstalować
zweryfikowaną wersję Cisco. Gdy nie ma `/usr/local/clamav`, zapyta osobno o zgodę, sprawdzi
SHA-256, podpis i ocenę Gatekeepera, a dopiero potem użyje systemowego instalatora przez `sudo`.
Nie zastępuje istniejącej instalacji. Opcje `--yes` i `--no-system` pomijają tę propozycję;
jeśli odmówisz lub instalacja się nie uda, pozostałe bazy nadal można pobrać.

Aby ograniczyć pobieranie baz do sygnatur ClamAV, uruchom `./install.sh --rules clamav`.
Jeśli Analizator jest już zainstalowany, możesz też użyć poniższej procedury ręcznej.


Pobierz plik `clamav-1.5.5.macos.universal.pkg` z [wydania Cisco Talos](https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.5)
i zainstaluj go przez standardowy Instalator macOS. System może poprosić o zgodę administratora.
Jeśli przy instalacji z sygnaturami brakuje `freshclam` z pakietu Cisco, podsumowanie instalatora pokaże nazwę pakietu, link do wydania i polecenie pobrania tylko sygnatur ClamAV.
Pakiet trafia do `/usr/local/clamav`. Nie zmieniaj SIP, Gatekeepera ani walidacji bibliotek.
Analizator nie pobiera ani nie modyfikuje zainstalowanych binariów. Prywatne kopie poprzedniego instalatora
nie są używane. Nie ma automatycznego przełączania na Homebrew.

Następnie jako zwykły użytkownik uruchom `analizator rules update clamav`. Analizator sprawdza,
czy program, biblioteki i certyfikat odpowiadają wydaniu, oraz weryfikuje podpis wykonawczy Cisco
przed uruchomieniem aktualizatora. Sygnatury pozostają w katalogu reguł Analizatora i są
weryfikowane w izolowanym workerze przed podmianą. Nie trzeba uruchamiać usługi FreshClam.
Brak pakietu nie usuwa już pobranych sygnatur; skan pozostałymi detektorami może działać bez niego.

Przy zmianie wydania aktualizuj wersję, identyfikator podpisującego w razie potrzeby, listę plików
i ich skróty z oficjalnego pakietu po sprawdzeniu zgodności ABI. Po odrzuceniu odziedziczonej
`daily.cvd` albo `daily.cld` jako uszkodzonej program ponawia pobranie tej bazy raz w katalogu
roboczym i ponownie wymaga poprawnej walidacji. [Kod źródłowy i licencja ClamAV](https://github.com/Cisco-Talos/clamav/tree/clamav-1.5.5) oraz [warunki baz](LICENCJE.md).

Na pozostałych platformach biblioteka pochodzi z systemu, z opcjonalną ścieżką `ANALIZATOR_LIBCLAMAV`. Ograniczenia skanowania są opisane poniżej.

Sygnatury: `analizator rules update clamav` (uruchamia freshclam do katalogu regul) albo `scan --clamav system` (baza, ktora
aktualizuje freshclam systemu, np. `/opt/homebrew/var/lib/clamav`), albo `scan --clamav KATALOG` (wlasne .ndb/.hdb/.ldb/.yar).
Skanowanie idzie w workerze w sandboxie (libclamav nie widzi nic poza baza, biblioteka i katalogiem przebiegu); pelna baza
wymaga ok. 1,5 GB RAM. Bez ClamAV opcja konczy sie czytelnym bledem, reszta dziala.

## ClamAV na Ubuntu i Debianie

Uruchom instalator jako zwykły użytkownik w katalogu repozytorium. Aby ograniczyć pobieranie baz do ClamAV, najpierw sprawdź plan, a następnie go wykonaj.

```bash
./install.sh --dry-run --rules clamav
./install.sh --rules clamav
clamscan --version
freshclam --version
analizator rules list
analizator rules verify
```

Instalator odświeża indeks APT i zleca instalację `clamav` oraz `clamav-freshclam`, także gdy wykrył już `freshclam`.
[APT](https://manpages.ubuntu.com/manpages/noble/en/man8/apt-get.8.html) dobiera wersje z włączonych repozytoriów zgodnie z polityką systemu. Instalator nie uruchamia pełnej aktualizacji systemu.
Następnie Analizator pobiera sygnatury do własnego katalogu. Jeśli pobieranie się nie udało, ponów `analizator rules update clamav`. To polecenie aktualizuje tylko bazę.

Opcje `--no-rules`, `--no-clamav`, `--without clamav` oraz wybór samych innych źródeł pomijają oba kroki dla ClamAV.
Opcja `--no-system` blokuje APT. Jeżeli `freshclam` jest już dostępny, można nadal aktualizować sygnatury.
Gdy APT nie znajduje pakietów, sprawdź `apt-cache policy clamav clamav-freshclam` i konfigurację repozytoriów dystrybucji.

## Volatility 3 (opcjonalnie, T-059e)

Analizator nie zawiera Volatility (licencja VSL 1.0). Zainstaluj go osobno, np. `pipx install volatility3`
albo `uv pip install volatility3` do srodowiska analizatora. `analizator memory vol` znajduje go sam
(`vol` na PATH, to samo srodowisko) albo przez `--vol-path DIR` / `ANALIZATOR_VOLATILITY_PATH`.
Volatility dziala w sandboxie workera bez sieci, wiec symbole musza byc lokalnie: paczki ISF
(windows.zip, mac.zip, linux.zip albo pliki *.json.xz w podkatalogach windows/, linux/, mac/) w
`<katalog danych>/volatility-symbols` lub w `--symbols DIR`. Przyklad:

    analizator memory vol mem.raw --os windows --symbols ~/vol-symbols --case ~/sprawa.noindex
    analizator memory vol guest.elf --plugin linux.pslist --plugin linux.bash --json

## Wirtualny obraz tylko do odczytu: `expose` (opcjonalnie, T-070)
`analizator expose OBRAZ PUSTY_KATALOG` pokazuje zdekodowany obraz (i partycje) jako pliki tylko do odczytu
dla innych narzedzi. Wymaga biblioteki FUSE hosta (pakiet `mfusepy` instaluje sie z `analizator[all]`):
- Linux: `sudo apt install fuse3` (albo `dnf install fuse3`); odmontowanie: Ctrl+C albo `fusermount3 -u KATALOG`.
- macOS: macFUSE (https://macfuse.github.io, wymaga zgody na rozszerzenie systemowe); montowanie z `nobrowse`, wiec Finder i Spotlight go nie widza; odmontowanie: Ctrl+C albo `umount KATALOG`.
- Windows: WinFsp (https://winfsp.dev) z komponentem FUSE; niesprawdzone.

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

## Izolacja danych przy skanowaniu ClamAV

Skan wymaga piaskownicy. Pliki z obrazu trafiają do silnika jako bufory. Przy analizie archiwów silnik może rozpakowywać dane do prywatnego katalogu w pamięci. Na macOS Analizator tworzy dla procesu skanu dysk RAM o rozmiarze 1 GiB i odłącza go przy zamykaniu. Linux wymaga tmpfs pod `/dev/shm` z miejscem na pliki robocze i rozpakowanie sygnatur. Brak zweryfikowanego zasobu RAM blokuje skan z ClamAV. Dotyczy to także Windows, gdzie nie ma jeszcze obsługi takiego katalogu w AppContainer. Pozostałe skany można uruchomić bez detektora ClamAV.

Wyniki analizy i audyt nadal trafiają do sprawy. Pobieranie i sprawdzanie sygnatur jest oddzielne od skanu. Mechanizm nie wyłącza systemowej pamięci wymiany, hibernacji ani zrzutów awaryjnych. Awaria całego procesu nadzorującego może pozostawić zasób RAM do ręcznego usunięcia. Brak miejsca lub błąd procesu wymaga sprawdzenia kompletności skanu.


### Domyślny krok instalatora: analiza w VM

Na macOS ARM64, Ubuntu 64-bit i Windows 64-bit Pro, Enterprise lub Education
instalator domyślnie próbuje przygotować VM dla właściwego hypervisora.
Budowa wymaga lokalnego Dockera oraz osobno zainstalowanych narzędzi
wirtualizacji. Na macOS polecamy OrbStack jako lokalny silnik Dockera. Można pominąć krok przez `--without-vm` lub `-WithoutVm`;
bez sprawdzonej VM tryb izolowany jest niedostępny, bez powrotu do hosta.
[Instrukcja, wymagania i granice obecnego prototypu](VM.md).
Docker służy wyłącznie do budowy obrazu. Na Linuksie sam UFW nie wystarcza
do oceny dostępności portów Dockera. Zobacz [Docker i zapora hosta](VM.md#docker-i-zapora-hosta).
