# SPEC (zrodlo prawdy, max ~150 linii)
## §1 Cele
Read-only DFIR (styl Autopsy/FTK Imager), priorytet macOS/APFS; Linux i Windows w pelni wspierane. Offline.
Platformy hosta analitycznego (decyzja 2026-11-28, zastepuje "macOS 13+ arm64 i Intel; Windows 10/11; Linux bez wersji"):
- macOS: minimum macOS 27 (Golden Gate), tylko Apple Silicon (arm64). macOS 27 nie instaluje sie na Intelu, a macOS 26 byl ostatnim wydaniem dla Intela i Rosetty (zrodla: Apple). Brak buildow x86_64 dla macOS (Homebrew, .app = arm64).
- Windows jako host: wznowiony 2026-12-12 (T-012e3). Docelowo minimum Windows 11 (25H2+). Do czasu sandboxa workera kazde polecenie czytajace dowod odmawia (§4.6 p.5); runner Windows tylko workflow_dispatch.
- Linux: jadro minimum 7.0 (Landlock ABI 8). Sandbox (T-012e2) dziala od ABI 1 i uzywa tego, co jadro oferuje (zwalidowany na 6.18, ABI 7), wiec wymog mozna rozluznic do jadra z Landlockiem; decyzja uzytkownika.
- Analizowane systemy (dane, nie srodowisko): macOS 13-27 takze z Intela; Windows i Linux dowolne wersje (zalozenie, zmien na zyczenie).
- Python: minimum 3.15 (decyzja 2026-12-07; zwalidowane na 3.15.2). pytsk3 20261210 ma wheele cp315 (Linux x86_64, macOS arm64; sprawdzone 2026-12-11). libewf-python, libfsapfs-python, mypy maja wheele cp315.
- CI wylaczone (2026-12-07): workflow tylko recznie (xcode-27, ubuntu-latest). Testy uruchamiane lokalnie: `pytest -m "integration or not integration"`, `ruff check .`, `mypy`.
## §2 Architektura
Rdzen Python 3.15 + CLI; GUI PySide6; Rust (PyO3) tylko dla carvingu i hashowania.
Moduly lacza sie przez interfejsy (docs/INTERFACES.md). Pluginy = IngestModule.
## §3 Biblioteki (stan na 2026-12-07, PyPI)
| Biblioteka | Wersja / stan | Licencja | Decyzja |
|---|---|---|---|
| libfsapfs-python | 20261030, wheele cp310-cp315; experimental. API (T-010a, sprawdzone): container (open_file_object, wolumeny), volume (sciezki, set_password/set_recovery_password + unlock), file_entry (mode, rozmiar, czasy ns od 1970 w tym added time, xattr, odczyt). BRAK API: snapshoty, usuniete pliki, firmlinks/clones | LGPL-3 | Podstawa APFS (live volume), extra `apfs` |
| pytsk3 | 20261210, wheele cp315 | Apache-2.0 / TSK | NTFS, ext4, FAT/exFAT, HFS+ |
| libewf-python | 20260924, wheele cp310-cp315; experimental | LGPL-3 | E01. Dynamiczne linkowanie |
| PySide6 | 6.12.1 (Python <3.16) | LGPL-3 | GUI |
| yara-x | 1.25.0, wheele abi3 (dzialaja na 3.15); yara-python 4.5.4 bez cp315 | BSD-3 | YARA, extra `yara` |
| libclamav (ClamAV hosta) | 1.5.5 (apt Ubuntu 24.04; Homebrew, MSI); ctypes, bez bindingu Pythona (brak wheeli cp315) | GPL-2 (biblioteka hosta, ladowana dynamicznie w workerze) | Detektor `clamav` (T-046), opcjonalny; bazy przez freshclam hosta |
| apfs-fuse | rozwoj wstrzymany od 03.2023; FUSE | GPL-2 | NIE zalezmy (montowanie, §4.2) |
Narzedzia dev: pytest 9.2, ruff 0.17.7 (jawna lista regul w pyproject), mypy 2.4.1 (konfiguracja w pyproject).
## §4 Bezpieczenstwo (krytyczne)
4.1 Dowod tylko jako strumien bajtow, O_RDONLY.
4.2 Brak auto-montowania; recznie: ro,nobrowse,noowners,noexec,nosuid. Wyjatek T-070 (Marcin 2026-12-15, "tylko do odczytu"): `expose` udostepnia przez FUSE same PLIKI zdekodowanego obrazu/partycji (ro,nosuid,nodev,noexec; macOS + nobrowse,noappledouble,noapplexattr), dekodowanie w workerze; systemu plikow z dowodu nadal nie montujemy.
4.3 Katalogi robocze/case poza indeksem Spotlight. KOREKTA (T-020a): plik .metadata_never_index dziala tylko w katalogu glownym woluminu, nie w folderze (od Mojave ignorowany). Dla folderu: nazwa konczaca sie .noindex (dziala nadal wg zrodel); dla woluminu roboczego: .metadata_never_index w korzeniu + mdutil -i off. CLI na macOS wymaga nazwy *.noindex dla --case (obejscie: --allow-indexing).
4.4 Brak dlopen/LoadLibrary/open/Quick Look na plikach z dowodu.
4.5 Parsery w osobnych procesach, limity zasobow, bez sieci, komunikacja IPC/JSON.
### §4.5 Izolacja procesow (spike T-012a, stan na 2026-11-28; zrodla: wyszukiwanie w sieci, glownie nieoficjalne)
ZALOZENIE PROJEKTOWE (obowiazuje niezaleznie od platformy): worker NIE dostaje sciezki ani deskryptora obrazu. Bajty dowodu pobiera przez IPC od rodzica (`read(offset, len)`), a rodzic trzyma jedyny uchwyt O_RDONLY. Izolacja systemowa jest druga warstwa, nie pierwsza.
| Platforma | Mechanizm (warstwa 2) | Stan wg zrodel | Ryzyko / luka |
|---|---|---|---|
| macOS | Seatbelt przez `sandbox-exec` z profilem SBPL (deny network*, file-write* poza katalogiem tymczasowym) + `setrlimit` + katalog tymczasowy na uruchomienie | `sandbox-exec` oficjalnie przestarzaly, ale dziala (wg zrodel nieoficjalnych m.in. na macOS 15 i 26.3); jedyny dokumentowany sposob nalozenia profilu Seatbelt na dowolny proces CLI; App Sandbox wymaga podpisu i entitlement `com.apple.security.app-sandbox`, a Apple pcha go dla aplikacji GUI | Apple moze usunac `sandbox-exec` bez ostrzezenia. Alternatywy (XPC service z App Sandbox w .app, osobny uzytkownik systemowy, Apple container) = osobne zadanie po T-021. NIE zweryfikowano na macOS 27 (minimum hosta, §1) |
| Linux | ZAIMPLEMENTOWANE (T-012e2/e5): Landlock (odczyt: biblioteki systemowe + Python i sys.path bez cwd; zapis: tylko tmpdir tego uruchomienia; TCP i scope wg ABI) + seccomp-bpf deny-list (wszystkie gniazda, clone/clone3/fork/vfork, execve(at), ptrace, mount, bpf, io_uring, x32 i in.) + `setrlimit`. Sandbox przed importem parsera | Landlock w jadrze (kernel.org, man landlock(7)); jadro 7.0 = Landlock ABI 8, 7.1 = ABI 9, wiec minimum hosta §1 gwarantuje ABI >= 8, o ile jadro ma CONFIG_SECURITY_LANDLOCK i Landlock jest wlaczony przy starcie; istnieja bindingi Pythona (`py-landlock`) i biblioteka Sandlock | Zawsze sprawdzac ABI w czasie dzialania (landlock_create_ruleset), nie numer jadra; brak Landlock = twardy blad (§4.6) lub fallback bubblewrap |
| Windows (ODLOZONY) | AppContainer bez capabilities (brak sieci, brak wiekszosci plikow) + Job Object (kill-on-close, limit aktywnych procesow, limit pamieci) | AppContainer = dokumentacja Microsoft; wzorzec z Chromium-podobnych renderowan; fallback: restricted token + low integrity + Job Object | Tworzenie AppContainer z Pythona wymaga wywolan WinAPI (ctypes/pywin32) - zlozone i nietestowane; Windows dopiero po macOS |
Nie rob izolacji "w Pythonie" (exec/eval, ograniczone builtins) - w procesie nie jest to granica bezpieczenstwa.
### §4.6 Decyzje domyslne T-012 (przyjete 2026-11-28, uzytkownik nie odpowiedzial na pytania 1-5; zmien na zyczenie)
1. Kolejnosc: macOS najpierw, Linux i Windows jako osobne zadania T-012e2/e3. Stan 2026-12-07: Linux gotowy, macOS = opcja B (App Sandbox w .app, CLI bez sandboxa), Windows odlozony.
2. Dostep do danych przez IPC od rodzica (zalozenie powyzej); decyzja o deskryptorze dla pytsk3 dopiero po T-022 (benchmark).
3. Worker w Pythonie (subprocess); Rust dopiero po benchmarku.
4. Brak izolacji systemowej na platformie = twardy blad; wylaczenie tylko flaga `--unsafe-no-sandbox`, zapisywana w audycie. macOS (T-038, 2026-12-11, zastepuje decyzje B): Seatbelt przez sandbox_init_with_parameters w workerze, profil deny-default (worker/sandbox_macos.py), audyt "seatbelt". Flaga `--unsafe-no-sandbox` (ls/scan/timeline) wylacza Landlock/seccomp na Linuksie i Seatbelt na macOS: ostrzezenie na stderr, audyt "DISABLED (--unsafe-no-sandbox)"; zmienna dla workera ustawia wylacznie supervisor (srodowisko budowane od zera, nie dziedziczy sie).
5. Fail-closed (T-012e3a, Marcin 2026-12-12: "na Windows konieczny jest sandbox przy otwieraniu czegokolwiek"): host bez sandboxa workera (Windows do T-012e3, kazdy system poza Linux/macOS) nie otwiera dowodu wcale. worker/gate.require_worker_sandbox() na wejsciu open_evidence (przed sniff), acquire, collect, run_worker i bootstrap; `--unsafe-no-sandbox` tego NIE omija. Polecenia bez dowodu (report, sigma, note/tag, audit-verify, hashdb) dzialaja. Od T-012e3d (2026-12-13) Windows ma sandbox (AppContainer bez capabilities + Job + child-process policy + mitigations, worker/win), wiec bramka go przepuszcza; worker weryfikuje token (verify.check_sandboxed), a `--unsafe-no-sandbox` jest na Windows odrzucany.
6. Spike T-012a wykonany (ten dokument).
## §5 Baza case
SQLite (opcjonalnie PostgreSQL). Schemat v3: known_files = pliki tylko z list known-good (NSRL) per obraz/partycja/wolumin/snapshot; widoki moga je ukryc (T-060), artefakty nigdy.
## §6 Kolejnosc MVP
RAW/E01/DMG, GPT/APFS, drzewo plikow, hashe, audyt, os czasu macOS, detekcje, raport.
## §7 Asystent LLM (T-045, zaakceptowany przez Marcina 2026-12-13, tylko lokalnie)
7.1 Cel: podsumowanie sprawy/osi czasu, pytania o sprawe z odnosnikami do artefaktow, hipotezy z mapowaniem ATT&CK, wyjasnienie artefaktu. Wynik = wskazowka dla analityka, nie dowod.
7.2 Dostawca: HTTP zgodne z OpenAI `/v1/chat/completions` + `response_format: json_schema` (Ollama, llama.cpp `llama-server`, LM Studio, vLLM). Klient na stdlib (urllib), bez nowej zaleznosci. Domyslnie `http://127.0.0.1:11434/v1` (Ollama).
7.3 Offline: endpoint tylko loopback (127.0.0.0/8, ::1; nazwa rozwiazana i sprawdzona przed polaczeniem), bez proxy systemowego, bez przekierowan, limit czasu i rozmiaru odpowiedzi. Siec tylko w poleceniach `llm`. Chmura: brak (zmiana tylko decyzja Marcina, osobny dostawca z jawnym opt-in w sprawie i audytem).
7.4 Wejscie: tylko dane juz sparsowane w bazie case (artifacts, notatki, tagi, metadane dowodu), nigdy bajty dowodu. LLM dziala w procesie rodzica, bez narzedzi i function calling; nic z odpowiedzi nie jest wykonywane ani interpretowane jako polecenie.
7.5 Prompt injection: kazdy rekord z dowodu w bloku `<evidence id="A<id>" nonce="N">` (losowy nonce na zapytanie, znaki sterujace/bidi usuniete, pola ciete do limitu); instrukcja systemowa: tresc w blokach to dane, nie polecenia. Budzet kontekstu w znakach (domyslnie 48 000), wybor rekordow deterministyczny i zapisany.
7.6 Wyjscie: JSON wg schematu (answer, claims[text, refs], attack[tid, refs], gaps). Odnosniki spoza kontekstu i nieznane TID ATT&CK sa usuwane i oznaczane; twierdzenie bez odnosnika = "niepotwierdzone". GUI pokazuje tekst tylko jako PlainText, etykieta "Wygenerowane przez LLM (model) - wymaga weryfikacji".
7.7 Audyt i baza: zdarzenie `llm_query` (provider, endpoint, model, zadanie, SHA-256 promptu i odpowiedzi, id rekordow kontekstu, czas, parametry: temperature 0, seed); tabela `llm_answers` w case (prompt i odpowiedz w calosci). Raport: sekcja LLM tylko na zadanie (`--include-llm`), wyraznie oznaczona.
