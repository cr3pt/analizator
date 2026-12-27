# VALIDATION (T-011v, T-008, T-020c): walidacja na prawdziwych bibliotekach i obrazach
Uruchom: `pip install -e ".[dev,fs,e01,gui]"` potem `pytest -m integration -v` (Linux: pakiet e2fsprogs; macOS: `brew install e2fsprogs`).
Testy same sie pomijaja (skip), gdy brakuje pytsk3/pyewf/PySide6 albo mke2fs/debugfs albo zmiennych srodowiskowych.

## DFIR-51/52/55: co rzeczywiście potwierdza próba

| Rodzaj | Co potwierdza | Czego nie zastępuje |
| --- | --- | --- |
| Test jednostkowy / interfejs Qt offscreen | Zachowanie określonej funkcji lub widoku; np. odmowę niebezpiecznej ścieżki | Natywnych okien, workera ani uprawnień systemu |
| Testowe I/O z prawdziwym dekoderem | Przebieg danych od próbki do wyniku, gdy wejście podaje adapter testowy | Odczytu w izolacji systemowej ani fizycznego nośnika |
| Natywny worker | Faktyczny odczyt na danym hoście z aktywnym Seatbelt, Landlock/seccomp lub AppContainer | Innego systemu, architektury lub instalacji |
| Czysta instalacja CLI | Działanie programu z nowo zainstalowanego koła, spoza źródeł | Sprawdzenia wszystkich opcjonalnych silników, natywnego GUI lub producenta obrazu |

### Krótka próba czystej instalacji

Na macOS i Linuksie, w katalogu repozytorium i z dostępnym Pythonem 3.15 oraz
`uv` (bez `sudo`, Full Disk Access, wyłączania SIP, Gatekeepera ani izolacji):

```sh
bash scripts/smoke_install.sh python3.15 fs
```

Skrypt tworzy tymczasowe koło i osobne środowisko, nie zmienia bieżącej
instalacji. Używa wyłącznie małej, publicznej próbki qcow2/ext2 z repozytorium,
po sprawdzeniu jej SHA-256. Testuje odczyt i skan przez workera, eksport
jednego pliku do sprawy `.noindex`, sumę pliku i manifestu, raport JSON,
audyt i niezmienność próbki. Wymaga rzeczywistej izolacji danej platformy;
jej błąd przerywa próbę i nie jest pominięciem ani wynikiem pozytywnym.
Nie pobiera reguł i nie odczytuje dysków użytkownika. Nie używa AppImage,
starszych spraw, GUI, AD1, E01 ani ClamAV. Praca robocza jest usuwana
po zakończeniu polecenia.

| Host | Potwierdzone | Poza potwierdzeniem |
| --- | --- | --- |
| Linux x86-64, Python 3.15.3 | Budowa koła, instalacja w świeżym środowisku i `--version`; 33 testy instalatora, profilu i ścieżek (5 natywnych Seatbelt pominiętych) | Próba qcow2 zatrzymała się przed odczytem: `landlock_create_ruleset(version)`, errno 38. Nie uruchomiono bez izolacji. |
| macOS 15.8.3 arm64, Python 3.15.3 | [#373, natywny przebieg CI][dfir55]: czysta instalacja koła, worker Seatbelt, eksport, raport i audyt na małym qcow2/ext2. | Natywny GUI, Intel, macOS 27, E01/AD1, inne systemy plików i próby z ograniczonym dyskiem nie były częścią tego wykonania. |
| Windows 11 ARM64 / NTFS | [DFIR-54](#dfir-54-windows-11-arm64--ntfs): natywny worker, manifest, odmowa złego celu i wybór bieżącego wyniku w logice GUI. | Windows x64, emulacja x64 i ręczna obsługa dialogu Qt nie były częścią zaliczonej próby. |

### DFIR-53: natywny Linux/AD1

[Próba GitHub Actions](https://github.com/cr3pt/analizator/actions/runs/51861447044)
na Ubuntu 24.04 x86-64 uruchomiła dwa testy z zainstalowanego koła, przy
aktywnym Landlock i seccomp. Testy używają wyłącznie publicznego zestawu FTK
`lean-src-c0-1mb.ad1`–`.ad4` z przypiętego commitu ewfprobe. Sprawdzają
odczyt po obu stronach granicy segmentu, SHA-256 ciągu segmentów, SHA-1
ośmiu strumieni, wpis dowodu i audyt. Oddzielny test porównuje logiczne
MD5 i SHA-1 z dziennikiem FTK i odrzuca niedopasowany dziennik. Oba testy
wykonano, bez pominięć i bez uruchamiania programu referencyjnego.

To wynik jednego natywnego hosta dla AD1, nie powtórzenie scenariusza
qcow2 z tabeli ani dowód działania na wszystkich jądrach Linuksa.

### DFIR-54: Windows 11 ARM64 / NTFS

[Próba GitHub Actions](https://github.com/cr3pt/analizator/actions/runs/51881708464)
na Windows 11 ARM64 używa natywnego Pythona 3.15.3 i lokalnego NTFS.
Pakiet instaluje się w świeżym venv przez kopiowanie, bez dowiązań
twardych do plików w pamięci podręcznej.
Nie wyłączano ani nie łagodzono AppContainera. Emulowany wariant x64 nie
przeszedł i nie stanowi wyniku dla Windows x64.

Dwa testy na archiwach syntetycznych potwierdzają rozpakowanie z manifestem
i SHA-256, brak nadpisania istniejącego pliku, odmowę nieprawidłowego celu
i ponowienie z prawidłowym katalogiem, niezmienność archiwum oraz wybór
obrazu z bieżącego zadania. Test logiki GUI podstawia odpowiedzi okien Qt;
nie jest ręczną próbą interfejsu. Kontrola pliku wejściowego nadal odrzuca
zmiany na otwartym uchwycie; przy porównaniu uchwytu ze ścieżką używa
zgodnych pól zamiast dwóch różnych znaczeń `ctime` w CPython na Windows.

### Stan macOS

- **Potwierdzone osobno:** użytkownik uruchomił aktualizację ClamAV na Macu po
  poprawkach pakietu i Seatbelt (#319) oraz sprawdził podgląd mapy klastrów
  NTFS na partycji 9 TechHive (#343). To potwierdza te przypadki, nie pełny
  skan obrazu ani działanie wersji z bieżącego `main`.
- **Bieżąca próba czystej instalacji / Seatbelt / eksportu:** 25 grudnia 2026
  [GitHub Actions][dfir55] uruchomił scenariusz na macOS 15.8.3 arm64
  (Python 3.15.3, `uv 0.13.15`). Sprawdzono rzeczywisty odczyt i skan
  qcow2/ext2, 116-bajtowy eksport z prawami `0400` do sprawy `.noindex`,
  SHA-256 pliku i manifestu, raport JSON, audyt oraz identyczną sumę
  wejściowego obrazu przed i po. To natywny test CLI na runnerze, nie próba
  GUI ani test na komputerze użytkownika.
- **Osobne próby:** `tests/test_sandbox_macos.py` zawiera testy profilu oraz
  testy warunkowane `sys.platform == "darwin"`; na Linuksie te drugie są
  pomijane. `tests/test_mac_samples.py` używa obrazów utworzonych na macOS,
  ale samo uruchomienie tego testu poza Makiem nie potwierdza działania Seatbelt.
- Windows/NTFS, Linux/AD1 i natywne GUI pozostają osobnymi scenariuszami.
  [DFIR-58](#dfir-58-raport-przy-braku-miejsca) sprawdził błąd braku miejsca
  w CLI na Linuksie przez wstrzyknięcie `ENOSPC`, nie przez zapełnienie dysku.
  Gotowy AppImage i zgodność wsteczna są poza zakresem (DFIR-56/57).

[dfir55]: https://github.com/cr3pt/analizator/actions/runs/51784230233

## DFIR-59: Macierz potwierdzonych możliwości

Stan na 25.12.2026 po scaleniu #382. Każdy wiersz opisuje konkretną próbę, nie
ogólną deklarację obsługi platformy. Test narzędzia pomocniczego, użycie adaptera
wejścia i próba rzeczywistej izolacji to trzy różne poziomy potwierdzenia.

| Obszar | Co sprawdzono | Czego nie potwierdzono |
| --- | --- | --- |
| Przyjęcie dowodu i eksport | [DFIR-09](#dfir-09-od-akwizycji-raw-do-manifestu-eksportu): publiczne ext4, testowe I/O, niezależne sumy źródła, pliku, xattr i manifestu. | [DFIR-53](#dfir-53-natywny-linuxad1) jest osobną próbą Ubuntu dla AD1, nie dowolnego nośnika. |
| Czysta instalacja i izolacja | [DFIR-55](#stan-macos): zainstalowane koło na macOS arm64, Seatbelt oraz qcow2/ext2, eksport, raport i audyt. Na Linuksie potwierdzono koło i `--version`; natywny odczyt zatrzymał się na errno 38. | Natywne GUI macOS ani E01/AD1 nie były częścią tej próby; osobno wykonano [DFIR-54](#dfir-54-windows-11-arm64--ntfs). |
| Korelacja logowań | [DFIR-28](#dfir-28-para-rzeczywistych-dzienników-logowań): syntetyczna para daje jedno prawidłowe powiązanie, kontrola z innym GUID nie daje żadnego. | Próby jednego logowania na dwóch rzeczywistych systemach Windows nie wykonano; odłożona poza zakres tego etapu. |
| Raport i weryfikacja źródła | [DFIR-48–50](DFIR-48-50-RAPORT.md): porównanie znaczenia HTML/PDF/JSON; niezależny odczyt rekordu z próbki EVTX przy użyciu raportu i manifestu. [DFIR-58](#dfir-58-raport-przy-braku-miejsca): kontrolowane `ENOSPC` na Linuksie, 2500 artefaktów i niezmieniony dowód. | Brak fizycznej próby pełnego dysku. Wciąż otwarta końcowa regresja względem bazy planu (DFIR-60). |
| Wstępny skan NSRL i tryby kreatora | [#381](https://github.com/cr3pt/analizator/pull/381): syntetyczne I/O, faktyczny YARA-X, ClamAV zastąpiony w teście. [#382](https://github.com/cr3pt/analizator/pull/382): wybór trybu w Qt offscreen. | Brak natywnej próby pełnego potoku na macOS/TechHive po tych zmianach. |

Zob. [FIX](../FIX.md) dla zabezpieczeń rozpakowania, finalizacji skanu i LLM.
AppImage i zgodność wsteczna pozostają poza zakresem, a nie zaliczone jako testy.

## T-011v: tests/test_tsk_real.py (ext4 zbudowany z plikow syntetycznych przez `mke2fs -d`)
- spis plikow, rodzaje (dir/symlink), rozmiary, nazwy UTF-8 zgodne ze stanem wzorcowym; brak bledow walk()
- mtime/atime = znane sekundy (mke2fs -d zachowuje sekundy, nie nanosekundy); btime (crtime) i ctime obecne
- read: odczyt z przesunieciem, na granicy konca i poza koncem pliku
- usuniety plik (debugfs rm) raportowany jako allocated=False
- partycja MBR z przesunieciem 1 MiB; obraz nie zmienia sie (SHA-256 przed/po)
- CLI end-to-end: ls -r, hash, scan, timeline, audit-verify na prawdziwym pytsk3
- stan wzorcowy obrazu potwierdzony niezaleznie przez debugfs (test_fixture_ground_truth_via_debugfs)

## T-008 – E01, Ex01, VHD i VHDX

Po instalacji dodatków `dev` i `e01` uruchom `python -m pytest -m integration tests/test_ewf_real.py -v -rs`. Dwa testy działają bez zewnętrznych obrazów.

- Generator E01 zapisuje deterministyczne dane w co najmniej trzech segmentach. Test odczytuje całość przez ścieżkę i przez obiekty plikowe libewf. Sprawdza SHA-256 danych, zapisane MD5 i SHA-1, granice segmentów w odwrotnej kolejności oraz koniec nośnika. Nie uruchamia procesu roboczego.
- Próbki `ext2.E01` i `ext2.vhdx.gz` z repozytorium zawierają ten sam wolumin 4 MiB. Test porównuje skróty z wzorcem qemu-img oraz odczyty z pozycji niewyrównanych do granicy sektora, również przy końcu nośnika.

Dla niezależnych próbek podaj ścieżkę do obrazu lub pierwszego segmentu i znany SHA-256 logicznej zawartości nośnika. Skrót pliku kontenera nie jest właściwym wzorcem. Dla EWF można dodatkowo wymagać dokładnej liczby segmentów. Przykład dla trzech segmentów Ex01 w powłoce Bash, ze zmienną `SHA256` ustawioną na wartość od dostawcy próbki.

```sh
ANALIZATOR_TEST_EX01=/dane/dysk.Ex01 ANALIZATOR_TEST_EX01_SHA256="$SHA256" \
ANALIZATOR_TEST_EX01_SEGMENTS=3 python -m pytest tests/test_ewf_real.py -k ex01 -v
```

Dostępne prefiksy to `ANALIZATOR_TEST_E01`, `ANALIZATOR_TEST_EX01`, `ANALIZATOR_TEST_VHD` i `ANALIZATOR_TEST_VHDX`. Do każdego dodaj zmienną z końcówką `_SHA256`. Test sprawdza format, odczyt po powrocie na początek, koniec dysku i pełny skrót. Dla EWF porównuje też dostępne skróty akwizycji. Używaj zaufanych próbek testowych, bo test wywołuje dekoder bezpośrednio.

Na Pythonie 3.15.3 z libewf-python 20260924 sprawdzono wygenerowane segmenty E01 oraz próbki E01, VHD i VHDX z repozytorium. Pozostają do sprawdzenia niezależne zestawy wielosegmentowe E01 i Ex01 oraz dyski z Hyper-V.

## T-020c: tests/test_gui_qt.py (PySide6, tryb offscreen)
`QT_QPA_PLATFORM=offscreen pytest tests/test_gui_qt.py -v`: leniwe rozwijanie drzewa, podglad hex/tekst/metadane, nazwy z sekwencjami sterujacymi, wszystkie QLabel w trybie PlainText, blad otwarcia obrazu bez awarii.
Testy offscreen uruchamiają kod `MainWindow`; nie walidują wyglądu Retina, natywnych dialogów macOS ani pracy z dużymi katalogami.
Reczny test: `analizator gui obraz.dd --case katalog_case.noindex`, wybierz partycje, rozwin katalogi, zaznacz plik, sprawdz karty Hex/Text/Metadata/Artifacts.

## T-010b: tests/test_apfs_real.py (APFS, opt-in, obraz tworzony na macOS)
`sh scripts/make_apfs_fixture.sh /tmp/apfs-fixture` (hdiutil: GPT + kontener APFS z plikami syntetycznymi, wynik raw `.cdr`), potem:
`pip install -e ".[dev,apfs]" && ANALIZATOR_TEST_APFS=/tmp/apfs-fixture/apfs.cdr pytest -m integration tests/test_apfs_real.py -v`
Sprawdza: wykrycie APFS w partycji GPT, listing przez workera, odczyt pliku, xattr com.apple.quarantine, czasy (mtime, btime, added time), brak zmian obrazu.

## T-011w: tests/test_fs_more_real.py (FAT, NTFS, exFAT, HFS+ przez pytsk3)
Wymaga: `apt install mtools dosfstools ntfs-3g exfatprogs hfsprogs` (bez montowania). FAT: katalog, plik z zachowanym mtime (porownanie z `mdir`), usuniety plik (nieprzydzielony, pierwsza litera nadpisana), zawartosc przez SHA-256. NTFS: lista zgodna z `ntfsls`, odczyt z offsetem, alternatywne strumienie danych (ADS z `ntfscp -N`: `Zone.Identifier`, PE w `a.txt:evil.pdf`) jako wpisy `plik:strumien`, `scan` przez workera wykrywa PE udajacy PDF takze w ADS. FAT: dluga nazwa VFAT z polskimi znakami. exFAT i HFS+: tylko puste systemy plikow (otwarcie i typ), bo wypelnienie wymaga montowania jadra; wypelniony exFAT z hdiutil (macOS 27) w tests/test_mac_samples.py.

## Prawdziwe obrazy z dfvfs: tests/test_real_images.py (2026-12-08)
Obrazy z log2timeline/dfvfs (Apache-2.0, tests/data/README.md): APFS i HFS+ zapisane przez macOS 12, NTFS, FAT12, ext2 w E01 (EnCase).
- ten sam passwords.txt (SHA-256 02a2a6af...) i rozmiary plikow na wszystkich 5 systemach plikow, przez workera w sandboksie
- APFS/HFS+: xattr `myxattr`, resource fork jako `com.apple.ResourceFork`, symlink, nanosekundy w APFS
- FSEvents z .fseventsd zapisanych przez macOS: flagi zgodne z historia obrazu (tu wykryto i naprawiono blad maski flag)
- E01: zgodnosc zapisanego w obrazie MD5
- VHD dynamiczny (qemu): odczyt bajt w bajt zgodny z `qemu-img convert -O raw` (po poprawieniu sum kontrolnych w kopii, bo probka ma bledne), ext2 w srodku przez workera
- VMDK monolithicSparse (dfvfs) i streamOptimized (z qemu-img): odczyt zgodny z `qemu-img convert -O raw`, ext2 przez workera
- qcow2 (dfvfs v3; z qemu-img: v3 z kompresja zstd, v2 z klastrem 4 KiB): odczyt zgodny z `qemu-img convert -O raw`
- VHDX (z qemu-img: dynamiczny, staly, blok 1 MiB): odczyt zgodny z `qemu-img convert -O raw`; obraz z Hyper-V nadal niesprawdzony
- ext4 (dfvfs): te same pliki; xattr ext4 (w inode) i ext2 (blok zewnetrzny) zgodne z `debugfs ea_list`
- .sparseimage (HFS+ w GPT): partycja GPT i pliki HFS+ przez workera
- .sparseimage z hdiutil (macOS 27, APFS, pasma 4 KiB, 3 dodatkowe naglowki indeksu): pliki APFS przez workera; SHA-256 losowe.bin zgodne z Makiem przed wyzerowaniem (tests/test_mac_samples.py)
- BitLocker (T-058): 20 wolumenow z testow cryptsetup (Windows 10/11 i 7 To Go; AES-XTS/CBC 128/256, CBC + Elephant, sektory 4K, klucz startowy .BEK, clear key, dwa klucze odzyskiwania, haslo Unicode) odszyfrowane z SHA-256 zgodnym z cryptsetup; dfvfs bdetogo.raw (Windows 7 To Go, FAT): plik /passwords.txt czytany przez pytsk3. Obrazy poza repo: scripts/fetch_bitlocker_samples.sh

## NTFS – indeks katalogu i usunięte rekordy

`python -m pytest -q tests/test_ntfs_indexes.py -k directory_i30` wymaga pytsk3. Test wykorzystuje [obraz ntfs_idx.raw.gz](../tests/data/ntfs_idx.raw.gz) utworzony przez [skrypt ntfs-3g](../scripts/ntfs_index_fixture.sh). Skrypt tworzy 40 plików w katalogu `/d`, a następnie usuwa `f29` i `f30`.

Na pytsk3 20261210 lista 38 aktywnych nazw i numerów rekordów zgadza się z odczytem jednego bloku INDX atrybutu `$I30` po korekcie sektorów. TSK zwraca też obie nazwy jako nieprzydzielone. Natywny skaner `$MFT` odnajduje ścieżki `/d/f29` i `/d/f30` w rekordach 93 i 94 z danymi rezydentnymi. Sama obecność nazwy w wyniku TSK nie potwierdza jej odzyskania z wolnej części indeksu.

## Nadal niezwalidowane
NTFS (wielopoziomowe drzewa $I30, odzyskiwanie nazw z wolnej części INDX i ponowne użycie usuniętych rekordów na rzeczywistych woluminach), XFS (pytsk3 nie otwiera xfs.raw), APFS w GPT z hdiutil i added time (tests/test_apfs_real.py na macOS), snapshoty APFS (brak w libfsapfs-python 20261030), DMG/sparsebundle/.sparseimage z hdiutil na nowym macOS (T-008b), VHD stalego rozmiaru z Hyper-V.
Obrazy do tych formatow trzeba przygotowac na maszynie z odpowiednimi narzedziami (mkntfs/ntfs-3g, mkfs.vfat+mtools, hdiutil); wklej wynik `pytest -m integration -v`, a dopisze testy.

## R1 — punkt odniesienia dla dekodera EVTX

Z katalogu repozytorium po instalacji w trybie edytowalnym uruchom
`python -m scripts.benchmark_evtx --runs 7`. Skrypt korzysta wyłącznie z publicznej próbki
`tests/data/evtx/security.evtx.gz`. Nie przyjmuje ścieżek do dowodów. Weryfikuje sumę wejścia,
następnie porównuje SHA-256 wszystkich zdarzeń w ustalonej serializacji JSON z wynikiem
dekodera Python z rewizji `1e5b984ab6ec442fd71343a692eef7749c773a47`.
Zmiana kolejności, pól lub oznaczeń odzyskania przerywa pomiar. Testy
`tests/test_evtx_public.py` pozwalają dodatkowo porównać aktywne rekordy z python-evtx 0.8.1.

Dekodowanie obejmuje materializację 2286 rekordów w pamięci, w tym 25 odzyskanych.
Każdy pomiar detekcji wykorzystuje już odczytane zdarzenia i jedną przygotowaną regułę
dla logowań SYSTEM typu 5 (4624). Skrypt sprawdza 337 trafień według numeru wiersza,
identyfikatora rekordu i flagi odzyskania. Nie mierzy odczytu dysku, IPC, bazy sprawy ani pełnych zestawów reguł.

Przykładowy przebieg na Linux x86_64, CPython 3.15.3, procesor AMD EPYC 9V74.
Po rozgrzewce wykonano siedem pomiarów. Alokacje mierzono osobno przez tracemalloc.

| Etap | Mediana czasu (ms) | Mediana CPU (ms) | Zdarzenia/s | Szczyt alokacji Pythona (B) |
|---|---:|---:|---:|---:|
| Dekoder | 320,648 | 320,525 | 7 129 | 8 395 964 |
| Hayabusa | 7,185 | 7,193 | 318 152 | 236 763 |
| Sigma | 6,747 | 6,753 | 338 826 | 231 227 |
| Tau | 10,091 | 10,098 | 226 538 | 230 780 |
| Zircolite | 8,507 | 8,513 | 268 722 | 232 402 |

Czas dekodowania w tej serii wahał się od 303 do 403 ms. Do porównań uruchamiaj oba
warianty na tym samym hoście i sprawdzaj rozrzut czasów z pola `wall_ms`.
Tracemalloc nie obejmuje wszystkich alokacji natywnych. Przy porównaniu z Rustem
zmierz również szczyt RSS osobno dla każdego procesu.

Profil CPU wskazał `evtx_binxml.instantiate` i `evtx_file.source_values` jako kandydatów
do optymalizacji. W pierwszej kolejności warto zmierzyć przetwarzanie całego bloku
EVTX z uwzględnieniem kosztu konwersji do obiektów Pythona. Zachowaj izolację procesu,
limity i testy uszkodzonych danych. Przed włączeniem modułu natywnego porównaj
wyniki z Pythonem także na innych próbkach i przetestuj ścieżkę bez rozszerzenia.

## R2 — opcjonalny moduł Rust do SID i GUID w BinXML

Podstawowa instalacja pozostaje przy Pythonie. Aby zbudować osobne rozszerzenie,
zainstaluj Rust i Cargo na maszynie budującej. W aktywnym środowisku CPython 3.15
z Analizatorem uruchom z katalogu repozytorium:

```sh
python -m pip install "maturin>=1.12,<2"
maturin build --release --locked --manifest-path rust/evtx/Cargo.toml -i python
```

Zainstaluj konkretny wygenerowany plik poleceniem `python -m pip install ŚCIEŻKA_DO_WHEEL`.
Użyj osobnych kompilacji dla systemu, architektury i wersji CPython (macOS, Windows, Linux).
Instalacja gotowego pliku nie wymaga kompilatora. Uruchom aplikację ponownie.
Brak modułu, błąd ładowania biblioteki lub niezgodne API pozostawiają dekoder Python.
Powrót do niego umożliwia `python -m pip uninstall analizator-evtx`.
Moduł przetwarza bajty w procesie dekodera. Nie otwiera plików ani nie zmienia izolacji.

Uruchom `python -m scripts.benchmark_evtx --runs 10` przed instalacją i po niej.
Sprawdź pole `binxml_scalars` i zgodność wyników. Testy `tests/test_evtx_rust.py`
obejmują błędne długości, typy wyników i porównanie pełnych zdarzeń.
W próbie lokalnej na Linux x86_64 (CPython 3.15.3, Rust 1.100.1, maturin 1.16.0)
wykonano 10 par odczytów tej samej próbki R1 z pamięci, zmieniając kolejność wariantów.
Mediana czasu dekodowania wyniosła 368,15 ms w Pythonie i 326,43 ms z rozszerzeniem.
Wynik dotyczy tej próbki i hosta. Pozostałe etapy dekodera działają w Pythonie.


## DFIR-09: od akwizycji RAW do manifestu eksportu

`tests/test_dfir_ingest_export.py` używa istniejącej, publicznej próbki dfvfs
`tests/data/ext4.raw.gz` (Apache-2.0, zob. [pochodzenie próbek](../tests/data/README.md)).
CLI przyjmuje kopię do sprawy, odczytuje katalog i eksportuje plik razem z xattr.
Test sprawdza SHA-256 źródła i kopii przed eksportem i po nim, bajty eksportu, powiązanie
xattr z wierszem właściciela, zapis w rejestrze sprawy oraz skrót manifestu w audycie.

Wzorce policzono niezależnie od Analizatora: `gzip -dc` i `sha256sum` dla obrazu;
`debugfs` 1.47.2 w trybie odczytu (`stat`, `dump`, `ea_get -f`) i `sha256sum`
dla pliku `/a_directory/a_file` (i-węzeł 13) oraz jego `user.myxattr`.
Wzorcowe skróty są przypięte w teście, więc jego uruchomienie nie wymaga `debugfs` ani sieci.

```sh
python -m pytest -q 'tests/test_dfir_ingest_export.py::test_known_raw_acquire_read_and_export[loopback]'
ANALIZATOR_TEST_DFIR_SANDBOX=1 python -m pytest -q 'tests/test_dfir_ingest_export.py::test_known_raw_acquire_read_and_export[sandbox]'
```

Pierwszy wariant używa rzeczywistych dekoderów i kodeka komunikatów w ramach testu
jednego procesu. Sprawdza zachowanie aplikacji, nie izolację systemową. Drugi wymaga
działającego natywnego workera i nie zmienia ustawień sandboxa.

## DFIR-28: para rzeczywistych dzienników logowań

**Zamknięte w ograniczonym zakresie: test syntetyczny zaliczony, próba natywna odłożona.**
26 grudnia 2026 Analizator zaimportował dwie pary syntetycznych `Security.evtx` z
`LAB-A` i `LAB-B`, używając rzeczywistego dekodera i testowego adaptera I/O, bez
natywnego workera. CLI `analizator correlate --window 3 --json` zgłosiło jedno
powiązanie przy zgodnym identyfikatorze logowania i zero po zmianie GUID, przy
niezmienionym koncie i czasie. Audyt przeszedł w obu próbach. Zewnętrzny parser
potwierdził nagłówki i granice rekordów, ale nie odczytał syntetycznego BinXML.
To wynik testu logiki Analizatora, nie dowód zachowania dwóch systemów Windows.

**Próba natywna (odłożona).** [Przykładowe dzienniki Nextron](https://github.com/NextronSystems/evtx-baseline#windows-2022-ad-interaction)
opisują interakcję klienta z serwerem, ale opis nie identyfikuje dwóch odpowiadających sobie
eksportów z dokładną osią jednego logowania. Nie przyjmujemy osobnego zestawu klienta jako drugiego
końca tej samej sesji. Testy `test_multihost_case.py` i `test_multihost_clock.py` używają syntetycznych EVTX.

Do próby wybierz autoryzowane testowe hosty i zwykłe, dozwolone logowanie. Zachowaj osobne pliki
Security EVTX z obu końców, ich SHA-256 oraz niezależną notatkę operatora: role hostów, okno UTC,
kierunek, konto testowe i faktyczny wynik. Nie zapisuj haseł. Przed oceną korelacji sprawdź, czy
kanały i pola faktycznie są obecne: dla analizowanego przejścia spodziewamy się m.in. sesji na
źródle, użycia jawnych poświadczeń (4648) oraz odpowiadającego powodzenia na celu (4624).
Brak wspólnego niezerowego identyfikatora logowania albo inna luka w przesłankach może oznaczać
brak pewnego wyniku, nawet jeśli operator odnotował połączenie.

Po skanie obu źródeł w jednej oddzielnej sprawie porównaj wynik `analizator correlate --json`
z notatką i konkretnymi rekordami każdego hosta. Zapisz obserwowane daty, identyfikatory źródłowe,
brakujące pola oraz powód ewentualnej rozbieżności. Nie traktuj zgodności samego konta i czasu
jako potwierdzenia przejścia. Nie publikuj plików zawierających dane osób lub infrastruktury.


## DFIR-58: Raport przy braku miejsca

Raport zapisuje się najpierw pod roboczą nazwą w prywatnym katalogu
`.analizator-output-*.partial` obok pliku docelowego. Dopiero po pełnym zapisie
i opróżnieniu buforów narzędzie publikuje wynik. Nie podmienia istniejącego pliku
bez `--force`. Z `--force` poprzedni raport pozostaje dostępny, dopóki nowy nie jest
gotowy. Na POSIX publikacja bez podmiany wymaga obsługi dowiązań twardych przez
system plików katalogu docelowego; nie ma awaryjnego zapisu wprost do pliku końcowego.
Po przerwaniu procesu katalog z końcówką `.partial` może pozostać i nie jest raportem.

W teście CLI na Linuksie sprawa zawierała 2500 syntetycznych artefaktów, raport
przekraczał 1 MiB, a test zgłaszał `ENOSPC` po rzeczywistym zapisie 64 KiB do pliku
roboczego. Bez `--force` plik docelowy nie powstał; z `--force` poprzedni wynik
pozostał niezmieniony. Nie dopisano eksportu do audytu. Po udanej próbie JSON
zawierał 2500 rekordów, SHA-256 wyniku zgadzał się z wpisem audytu, a SHA-256
dowodu się nie zmienił. Osobny test odróżnił poprawnie zapisany raport od
niepotwierdzonego wpisu audytu. Próba nie zapełniała fizycznie dysku i nie była
natywnym testem macOS ani Windows.


## DFIR-60: porównanie końcowe z bazą

Porównanie buduje dwie osobne instalacje CLI: bieżącą i czystą bazę
`64cfa1edabda0a686cc664ee11d6905a0f048ff4`. Każda zakłada własną sprawę;
nie jest to test migracji ani otwierania spraw ze starszych wersji. Na macOS
próba wymaga Seatbelt, na Linuksie Landlock i seccomp. Nie ma trybu zastępczego.

Wejściem jest ta sama publiczna próbka RAW/ext4 z [DFIR-09](#dfir-09-od-akwizycji-raw-do-manifestu-eksportu).
Sprawdzamy niezależne SHA-256 źródła i kopii, odczyt i-węzła 13, wynik skanu
i liczniki artefaktów, 53 bajty eksportu, manifest, wiersz dowodu w raporcie
HTML i łańcuch audytu. Nie porównujemy całych raportów bajt po bajcie:
zawierają odrębne ścieżki, czasy i skróty audytu. HTML jest wspólnym formatem
obu wersji; osobna natywna próba bieżącej wersji obejmuje też JSON (DFIR-55).

```sh
git worktree add --detach ../analizator-dfir-base 64cfa1edabda0a686cc664ee11d6905a0f048ff4
python3.15 -I scripts/compare_dfir_baseline.py ../analizator-dfir-base
```

[GitHub Actions, #384](https://github.com/cr3pt/analizator/actions/runs/51840204052):
macOS 15.8.3 arm64, CPython 3.15.3, Seatbelt. Obie wersje potwierdziły tę samą
kopię RAW i ten sam eksport 53 B, skan obu zakończył się bez błędów i bez
artefaktów detektorów. Oba raporty HTML zawierały wiersz dowodu i poprawny stan
audytu; sumy obrazu, manifestu i raportu były zgodne z odpowiednimi wpisami.
Próba nie ocenia czułości detektorów. Na lokalnym Linuksie baza poprawnie
wykonała akwizycję, lecz pierwszy odczyt workera przerwał błąd Landlock
(`errno 38`); nie uruchamiano scenariusza bez izolacji.

Ten scenariusz nie obejmuje fizycznego nośnika, TechHive, GUI, AD1/Landlock,
Windows/NTFS, rzeczywistej pary EVTX ani wydania aplikacji. Te ograniczenia
pozostają jawne w [planie](ROADMAP-DFIR.md#f-stabilność-wydania-5160).


## E01: porównanie 1, 2 i 4 procesów roboczych

`scripts/benchmark_ewf_workers.py` tworzy jeden E01 z ośmioma oknami tej samej
repozytoryjnej próbki NTFS. Każde okno jest analizowane raz na przebieg, przy
wspólnych deskryptorach segmentów i oddzielnych, izolowanych dekoderach.
Porównanie zmienia tylko maksymalną liczbę równocześnie pracujących procesów.
Sprawdza zgodność skrótów 47 plików na okno. Jedynym spodziewanym pominięciem
jest systemowy strumień `$BadClus:$Bad` powyżej ustalonego limitu próbki.

Skrypt raportuje czas do pierwszego skrótu, czas całego przebiegu, czas CPU,
żądania i bajty przekazane przez IPC, sumę RSS procesu nadrzędnego i jego
dzieci oraz limit pamięci przypadający na worker. Warianty 1/2/4 uruchamia w
różnych kolejnościach po rozgrzaniu pamięci podręcznej. Sprawdzając wynik,
uwzględnij liczbę procesorów maszyny: wariant 4 jest próbą porównawczą,
nie zaleceniem uruchomienia czterech workerów na hoście z trzema rdzeniami.

Dodatkowy wariant używa jednego z tych woluminów. Jeden worker dostarcza
wpisy drzewa, a pozostałe haszują rozłączne paczki w miarę ich udostępniania,
bez kolejnego przejścia po katalogach. Kolejka i liczba zadań w toku są
ograniczone. Wariant jednoworkerowy odczytuje metadane i haszuje w jednym
procesie; warianty z więcej niż jednym workerem liczą proces enumeracji
do wspólnego limitu. Próba porównuje osobny proces dla każdej paczki i stałe
workery, które pobierają kolejne paczki bez ponownego otwierania dekodera.
Skróty muszą być identyczne z przebiegiem seryjnym.

CI buduje także syntetyczny wolumin 160 MiB z 384 małymi plikami oraz 48
plikami po 2 MiB. Obraz powstaje bez montowania na fizycznym nośniku; dane
programu porównujemy z niezależnie policzonymi skrótami wsadu. Wariant
`--large-ntfs` porównuje skan sekwencyjny z trwałą pulą na jednej partycji.

To próba odczytu i haszowania NTFS, nie test kompletnego skanu ani symulacja
dużej partycji TechHive. Nie mierzy fizycznego transferu z dysku ani
zachowania antywirusa. Nie odczytuje obrazu użytkownika, nie wyłącza
izolacji i nie zmienia konfiguracji produkcyjnej.
