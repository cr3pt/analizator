# SPEC (zrodlo prawdy, max ~150 linii)
## §1 Cele
Read-only DFIR (styl Autopsy/FTK Imager), priorytet macOS/APFS; Linux i Windows w pelni wspierane. Offline.
Platformy hosta analitycznego (decyzja 2026-11-28, zastepuje "macOS 13+ arm64 i Intel; Windows 10/11; Linux bez wersji"):
- macOS: minimum macOS 27 (Golden Gate), tylko Apple Silicon (arm64). macOS 27 nie instaluje sie na Intelu, a macOS 26 byl ostatnim wydaniem dla Intela i Rosetty (zrodla: Apple). Brak buildow x86_64 dla macOS (Homebrew, .app = arm64).
- Windows: minimum Windows 11. Windows 10 bez wsparcia od 14.10.2025; 24H2 Home/Pro bez aktualizacji od 13.10.2026, 25H2 wspierany do 12.10.2027 (zrodla: Microsoft). Zalecane 25H2 lub nowszy.
- Linux: jadro minimum 7.0 (wydane w kwietniu 2026; np. Ubuntu 26.04 LTS). Dystrybucje z jadrem 6.x nieobslugiwane; wymog mozna rozluznic po T-012e2, jesli sandbox bedzie dzialal z nizszym ABI Landlock.
- Analizowane systemy (dane, nie srodowisko): macOS 13-27 takze z Intela; Windows i Linux dowolne wersje (zalozenie, zmien na zyczenie).
- Python: minimum 3.14 (decyzja 2026-11-28; wspierany do 2030). Python 3.15 (wydany 09.10.2026) uzytkownik sprawdzi przy kompilacji pierwszego produktu; wheele pytsk3 dla cp315 niepotwierdzone. Python instalowany osobno (wg zrodla nieoficjalnego systemowy python3 z CLT macOS to 3.9.6).
- CI (ubuntu-latest, windows-latest, xcode-27) nie gwarantuje jadra 7 ani Windows 11 klienckiego - testy na minimalnych wersjach to osobne zadanie.
## §2 Architektura
Rdzen Python 3.14 + CLI; GUI PySide6; Rust (PyO3) tylko dla carvingu i hashowania.
Moduly lacza sie przez interfejsy (docs/INTERFACES.md). Pluginy = IngestModule.
## §3 Biblioteki (decyzje T-002, stan na 2026-11-24)
| Biblioteka | Wersja / stan | Licencja | Decyzja |
|---|---|---|---|
| libfsapfs/pyfsapfs | experimental; APFS v2; kompresja, szyfrowanie, xattr. BRAK: snapshoty, T2, Fusion, APFS v1. Paczki dystrybucji: 20240429 | LGPL-3 | Podstawa APFS (live volume). Snapshoty: luka -> T-010a |
| pytsk3 | 20260715; wheele macOS arm64/x86_64, Linux, Windows, cp310-cp314 | Apache-2.0 / TSK | NTFS, ext4, FAT/exFAT, HFS+. APFS pool: do weryfikacji w T-010a |
| libewf-python | 20260924; wheele macOS arm64, cp310-cp315; experimental | LGPL-3 | E01. Dynamiczne linkowanie, bez kopiowania kodu |
| apfs-fuse | rozwoj wstrzymany od 03.2023; Linux/FUSE; szyfrowanie i Fusion | GPL-2 | NIE zalezmy. Tylko opcjonalna walidacja krzyzowa w osobnym procesie (FUSE = montowanie, sprzeczne z §4.2) |
Zrodla: PyPI pytsk3, PyPI libewf-python, README libyal/libfsapfs, Wikipedia APFS.
Nie zweryfikowano: istnienia wheeli pyfsapfs na PyPI dla wszystkich platform (T-010a); dostepnosci wheeli arm64 dla macOS 27 (T-021); nowszego niz 20240429 wydania libfsapfs (T-010a).
## §4 Bezpieczenstwo (krytyczne)
4.1 Dowod tylko jako strumien bajtow, O_RDONLY.
4.2 Brak auto-montowania; recznie: ro,nobrowse,noowners,noexec,nosuid.
4.3 Katalogi robocze/case poza indeksem Spotlight. KOREKTA (T-020a): plik .metadata_never_index dziala tylko w katalogu glownym woluminu, nie w folderze (od Mojave ignorowany). Dla folderu: nazwa konczaca sie .noindex (dziala nadal wg zrodel); dla woluminu roboczego: .metadata_never_index w korzeniu + mdutil -i off. CLI na macOS wymaga nazwy *.noindex dla --case (obejscie: --allow-indexing).
4.4 Brak dlopen/LoadLibrary/open/Quick Look na plikach z dowodu.
4.5 Parsery w osobnych procesach, limity zasobow, bez sieci, komunikacja IPC/JSON.
### §4.5 Izolacja procesow (spike T-012a, stan na 2026-11-28; zrodla: wyszukiwanie w sieci, glownie nieoficjalne)
ZALOZENIE PROJEKTOWE (obowiazuje niezaleznie od platformy): worker NIE dostaje sciezki ani deskryptora obrazu. Bajty dowodu pobiera przez IPC od rodzica (`read(offset, len)`), a rodzic trzyma jedyny uchwyt O_RDONLY. Izolacja systemowa jest druga warstwa, nie pierwsza.
| Platforma | Mechanizm (warstwa 2) | Stan wg zrodel | Ryzyko / luka |
|---|---|---|---|
| macOS | Seatbelt przez `sandbox-exec` z profilem SBPL (deny network*, file-write* poza katalogiem tymczasowym) + `setrlimit` + katalog tymczasowy na uruchomienie | `sandbox-exec` oficjalnie przestarzaly, ale dziala (wg zrodel nieoficjalnych m.in. na macOS 15 i 26.3); jedyny dokumentowany sposob nalozenia profilu Seatbelt na dowolny proces CLI; App Sandbox wymaga podpisu i entitlement `com.apple.security.app-sandbox`, a Apple pcha go dla aplikacji GUI | Apple moze usunac `sandbox-exec` bez ostrzezenia. Alternatywy (XPC service z App Sandbox w .app, osobny uzytkownik systemowy, Apple container) = osobne zadanie po T-021. NIE zweryfikowano na macOS 27 (minimum hosta, §1) |
| Linux | Landlock (ograniczenie plikow i sieci bez roota) + seccomp-bpf + `setrlimit`/cgroups v2 `pids.max` | Landlock w jadrze (kernel.org, man landlock(7)); jadro 7.0 = Landlock ABI 8, 7.1 = ABI 9, wiec minimum hosta §1 gwarantuje ABI >= 8, o ile jadro ma CONFIG_SECURITY_LANDLOCK i Landlock jest wlaczony przy starcie; istnieja bindingi Pythona (`py-landlock`) i biblioteka Sandlock | Zawsze sprawdzac ABI w czasie dzialania (landlock_create_ruleset), nie numer jadra; brak Landlock = twardy blad (§4.6) lub fallback bubblewrap |
| Windows | AppContainer bez capabilities (brak sieci, brak wiekszosci plikow) + Job Object (kill-on-close, limit aktywnych procesow, limit pamieci) | AppContainer = dokumentacja Microsoft; wzorzec z Chromium-podobnych renderowan; fallback: restricted token + low integrity + Job Object | Tworzenie AppContainer z Pythona wymaga wywolan WinAPI (ctypes/pywin32) - zlozone i nietestowane; Windows dopiero po macOS |
Nie rob izolacji "w Pythonie" (exec/eval, ograniczone builtins) - w procesie nie jest to granica bezpieczenstwa.
### §4.6 Decyzje domyslne T-012 (przyjete 2026-11-28, uzytkownik nie odpowiedzial na pytania 1-5; zmien na zyczenie)
1. Kolejnosc: macOS najpierw, Linux i Windows jako osobne zadania T-012e2/e3.
2. Dostep do danych przez IPC od rodzica (zalozenie powyzej); decyzja o deskryptorze dla pytsk3 dopiero po T-022 (benchmark).
3. Worker w Pythonie (subprocess); Rust dopiero po benchmarku.
4. Brak izolacji systemowej na platformie = twardy blad; wylaczenie tylko flaga `--unsafe-no-sandbox`, zapisywana w audycie.
5. Spike T-012a wykonany (ten dokument).
## §5 Baza case
SQLite (opcjonalnie PostgreSQL).
## §6 Kolejnosc MVP
RAW/E01, GPT/APFS, drzewo plikow, hashe, audyt, os czasu macOS, detekcje, raport.
