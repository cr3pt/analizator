# FILE: src/analizator/gui/i18n_pl.py
"""Polish GUI labels for gui/i18n.tr (T-040g). Keys are the English labels (or EN keys)."""

PL: dict[str, str] = {
    "Compare saved AD1 hashes...": "Porównaj zapisane sumy AD1...",
    "Compare with hash database": "Porównaj z bazą sum",
    "Next match": "Następne trafienie",
    "Match nested too deeply to show in the tree": "Trafienie zbyt głęboko zagnieżdżone, aby pokazać je w drzewie",
    "Matched streams": "Strumienie z trafieniami",
    "Too many hash matches": "Zbyt wiele trafień w bazie sum",
    "Invalid hash database": "Niepoprawna baza sum",
    "Hash all streams": "Oblicz sumy wszystkich strumieni",
    "Outside the case. File hashes do not verify the entire image.":
        "Poza sprawą. Sumy plików nie potwierdzają integralności całego obrazu.",
    "Same rule and event": "Ta sama reguła i zdarzenie",
    "Mapped rules and same event": "Powiązane reguły i to samo zdarzenie",
    "Load rule aliases…": "Wczytaj mapę reguł…",
    "Clear rule aliases": "Wyczyść mapę reguł",
    "Could not load rule aliases": "Nie udało się wczytać mapy reguł",
    "Logon succeeded": "Udane logowanie",
    "Logon failed": "Odmowa logowania",
    "Pre-authentication failed": "Błąd wstępnego uwierzytelnienia",
    "Logon events": "Zdarzenia logowania",
    "Completed sessions": "Zakończone sesje",
    "Possible host transitions": "Możliwe przejścia między hostami",
    "Source records": "Rekordy źródłowe",
    "Host → account → host": "Host → konto → host",
    "Account or host": "Konto lub host",
    "Target account": "Konto docelowe",
    "Built-in EVTX rules": "Wbudowane reguły EVTX",
    "Rule folder": "Katalog reguł",
    "Rule file": "Plik reguł",
    "Apply rules to case": "Zastosuj reguły do sprawy",
    "Optional report import": "Opcjonalny import raportu",
    "EVTX rule matches": "Trafienia reguł EVTX",
    "Engine → rule → host": "Silnik → reguła → host",
    "Rule, host, event ID": "Reguła, host, ID zdarzenia",
    "Network logons": "Logowania sieciowe",
    "Correlate whole case": "Koreluj całą sprawę",
    "Import detections": "Importuj detekcje",
    "Window (s)": "Okno (s)",
    "Threshold": "Próg",
    "IP, workstation, account, host, event ID": "IP, stacja, konto, host, ID zdarzenia",
    "Successful logons to multiple hosts": "Udane logowania do wielu hostów",
    "Page": "Strona",
    "IP or workstation → account → host": "IP lub stacja → konto → host",
    "Events": "Zdarzenia",
    "Timeline dates apply. Kerberos shows the KDC and NTLM shows the validator.":
        "Obowiązują daty z osi czasu. Kerberos pokazuje KDC, a NTLM komputer weryfikujący.",
    "Validation unknown": "Nieznany wynik weryfikacji",
    "Credentials validated": "Poświadczenia poprawne",
    "Validation failed": "Błąd weryfikacji",
    "Reading logons…": "Odczyt logowań…",
    "{} paths · page {}/{} · skipped {} · duplicates {}":
        "Ścieżki: {} · strona {}/{} · pominięte: {} · duplikaty: {}",
    "Verbose diagnostics": "Tryb szczegółowy (verbose)",
    "Save diagnostics...": "Zapisz log diagnostyczny...",
    "Save in case if scan fails": "Zapisz w sprawie po błędzie skanu",
    "Cannot save diagnostics": "Nie udało się zapisać diagnostyki",
    "Diagnostics saved": "Zapisano diagnostykę",
    "Reads": "Odczyty",
    "Cancelling…": "Anulowanie…",
    "Image and partition table": "Obraz i tablica partycji",
    "BitLocker identifiers": "Identyfikatory BitLocker",
    "Opening partition": "Otwieranie partycji",
    "Loading snapshots": "Wczytywanie migawek",
    "OPEN_container": "Otwieranie kontenera",
    "OPEN_volume": "Sprawdzanie woluminu",
    "OPEN_metadata": "Odczyt metadanych BitLocker",
    "OPEN_unlock": "Odblokowywanie BitLocker",
    "OPEN_filesystem": "Otwieranie systemu plików lub migawek",
    "OPEN_root": "Odczyt katalogu głównego",
    "PREVIEW_ONLY": "Szybki podgląd poza sprawą (tylko odczyt)",
    "PREVIEW_NOTICE": "Podgląd nie tworzy sprawy ani dziennika audytu. Pomija obliczanie sumy całego obrazu, skanowanie i indeksowanie.",
    "PREVIEW_HASH": "Dodanie obrazu do sprawy wymaga odczytania całego dysku w celu obliczenia sumy kontrolnej, również przy wyłączonym skanowaniu.",
    "EWF_NEXT_HINT": "Ostatni otwarty segment E01 wskazuje na kolejny plik. Sprawdź listę plików w logu akwizycji.",
    "EWF_DONE_HINT": "Znaleziono znacznik końca E01 (done). Nie udało się odczytać danych. Sprawdź zakres akwizycji i integralność obrazu.",
    "EWF_READ_HINT": "Błąd odczytu obrazu. Sprawdź kompletność i integralność segmentów E01/Ex01. "
                     "Ten błąd nie potwierdza odrzucenia klucza BitLocker.",
    "Read BitLocker IDs for selected partition": "Odczytaj identyfikatory BitLocker wybranej partycji",
    "No BitLocker identifiers on this partition.": "Nie znaleziono identyfikatorów BitLocker na tej partycji.",
    "Read partition IDs or enter the full unique BitLocker GUID.": "Odczytaj identyfikatory partycji lub podaj pełny GUID klucza BitLocker.",
    "Case index": "Indeks sprawy", "Reindex": "Przebuduj indeks",
    "Reindex current volume": "Przebuduj indeks aktywnego woluminu",
    "Path or text (first 64 KiB of text files)": "Ścieżka lub tekst (pierwsze 64 KiB wybranych plików tekstowych)",
    "Saved index · filters on this page": "Zapisany indeks · filtry dotyczą bieżącej strony",
    "No saved index. Open Interesting files to build one.": "Brak indeksu. Otwórz Ciekawe pliki, by go utworzyć.",
    "Evidence locations…": "Lokalizacje dowodów…",
    "Check recorded paths": "Sprawdź zapisane ścieżki",
    "Location status": "Stan lokalizacji",
    "Recorded path unavailable": "Zapisana ścieżka niedostępna",
    "Recorded path present": "Zapisana ścieżka dostępna",
    "Location not checked": "Nie sprawdzono lokalizacji",
    "Location not checked · select the evidence to open it": "Nie sprawdzono lokalizacji · wybierz dowód, aby go otworzyć",
    "EVIDENCE_LOCATION_HINT": "Sprawdzaj ścieżki tylko w zaufanej sprawie. Dostępność ścieżki nie potwierdza "
                              "treści ani kompletu segmentów. Program nie wyszukuje ani nie podmienia dowodu po nazwie.",
    "Image offline · open Case index": "Obraz niedostępny · otwórz Indeks sprawy",
    "Indexing · stop in Interesting files": "Indeksowanie · zatrzymaj w zakładce Ciekawe pliki",
    "Index ready": "Indeks gotowy",
    "Saved search": "Zapisane wyszukiwanie",
    "Visits and downloads": "Wizyty i pobrania", "Browser": "Przeglądarka", "User": "Użytkownik",
    "Profile": "Profil", "Title / target": "Tytuł / plik docelowy",
    "Export memory": "Eksportuj znaleziska", "Full record (JSON)": "Pełny rekord (JSON)",
    "All findings for dump (JSON)": "Wszystkie znaleziska ze zrzutu (JSON)",
    "Exact search hit (BIN)": "Pełne dopasowanie wyszukiwania (BIN)",
    "Select a search hit with an exact offset and length.": "Wybierz trafienie wyszukiwania z pozycją i długością.",
    "Dump to export": "Wybierz zrzut do eksportu",
    "Tactics": "Taktyki", "Platforms": "Platformy", "Unknown technique": "Nieznana technika",
    "Deprecated technique": "Technika wycofana",
    "Update attack-enterprise for the full description.": "Zaktualizuj katalog attack-enterprise, aby pobrać opis.",
    "Interesting files": "Ciekawe pliki", "Malicious files": "Złośliwe pliki",
    "Mail files": "POCZTA", "Browser history": "HISTORIA PRZEGLĄDAREK", "Databases": "BAZY DANYCH",
    "Static analysis": "Analiza statyczna", "Refresh": "Odśwież", "Review": "Do sprawdzenia",
    "Find in analysis (Enter)": "Znajdź w wyniku analizy (Enter)",
    "See report": "Zobacz wynik", "Listing files…": "Wyszukiwanie plików…", "Stopped": "Zatrzymano",
    "Analyzing file…": "Analizowanie pliku…", "File list truncated": "Osiągnięto limit wyświetlanych plików",
    "Find on current volume": "Znajdź na bieżącym woluminie",
    "STATIC_HINT": "Dwuklik otwiera podgląd. Analiza statyczna sprawdza zaznaczony plik do 32 MiB. "
                   "Sprawdź sygnały i błędy narzędzi. Brak trafień nie potwierdza bezpieczeństwa.",
    "DETECTION_HINT": "Wyniki ClamAV i trafienia na liście szkodliwych skrótów z całej sprawy. "
                      "Sprawdź źródło. Ta sama ścieżka na bieżącym woluminie może wskazywać inny plik.",
    "Search": "Szukaj", "Stop": "Zatrzymaj", "Context": "Kontekst", "Encoding": "Kodowanie",
    "Search volume": "Szukaj na wolumenie", "Name or path": "Nazwa lub ścieżka",
    "File contents": "Zawartość plików", "Find in preview": "Szukaj w podglądzie",
    "Current view": "Bieżący widok", "Whole file (UTF-8)": "Cały plik (UTF-8)",
    "Whole file (hex)": "Cały plik (hex)", "Copy cell": "Kopiuj komórkę", "Copy path": "Kopiuj ścieżkę",
    "Column filter": "Filtr kolumny", "Contains": "Zawiera", "Export JSON": "Eksportuj JSON",
    "Select an artifact first.": "Najpierw wybierz artefakt.", "Invalid hex": "Błędny zapis hex",
    "No matches": "Brak wyników", "No more matches": "Brak kolejnych wyników",
    "Mixed": "Pliki i podkatalogi", "Folders": "Podkatalogi", "Empty": "Pusty",
    "Click a column to filter. Clear the text to reset.": "Kliknij nagłówek, aby filtrować. Usuń tekst, aby wyczyścić filtr.",
    "Too many results. Narrow the search.": "Za dużo wyników. Zawęź wyszukiwanie.",
    "Content search saves hits in the case. Files over 1 GiB are skipped.":
        "Wyniki trafią do sprawy. Pliki powyżej 1 GiB zostaną pominięte.",
    "Logs": "Dzienniki", "Origin": "Pochodzenie", "Artifact": "Artefakt",
    "Disk events": "Zdarzenia z dysku", "Case artifacts only": "Tylko artefakty sprawy",
    "Undated artifacts excluded: {}": "Pominięte artefakty bez daty: {}",
    "Incident Dashboard": "Panel incydentu", "Show on timeline": "Pokaż na osi czasu",
    "Correlations": "Korelacje", "Match by": "Kryterium", "Scope": "Zakres",
    "Source types": "Typy źródeł", "Highest severity": "Najwyższa waga",
    "First dated event": "Pierwsze zdarzenie z datą", "Matching field": "Pole zgodności",
    "Binary ID": "Identyfikator binarny", "File path": "Ścieżka pliku", "Command": "Polecenie",
    "PID in dump": "PID w zrzucie", "Process GUID": "GUID procesu",
    "CORRELATION_NOTE": "Wspólna wartość to trop. Sprawdź komputer, czas i źródła w obrębie sprawy.",
    "All modules": "Wszystkie moduły", "All ATT&CK techniques": "Wszystkie techniki ATT&CK",
    "All case artifacts · {} modules · {} techniques · {} undated":
        "Cała sprawa · moduły: {} · techniki: {} · bez daty: {}",
    "Event hidden by timeline filters.": "Zdarzenie jest ukryte przez filtry osi czasu.",
    "Critical": "Krytyczna", "High": "Wysoka", "Medium": "Średnia", "Low": "Niska",
    "Info": "Informacja", "Other": "Inne",
    # menus and toolbar
    "Rescan": "Rescan",
    "Rescan memory dump...": "Skanuj zrzut pamięci od początku...",
    "RESCAN_CONFIRM": "Rozpocząć skan od początku dla {path}? Program wyzeruje postęp dla tych ustawień. "
                      "Poprzednie wyniki pozostaną w sprawie i mogą się powtórzyć.",
    "&Case": "&Sprawa", "&Analysis": "&Analiza", "A&nnotate": "&Adnotacje", "&Report": "&Raport",
    "&View": "&Widok", "&Help": "Pomo&c", "Main toolbar": "Główny pasek narzędzi",
    "Open evidence...": "Otwórz dowód...", "New case...": "Nowa sprawa...", "Open case...": "Otwórz sprawę...",
    "Add image...": "Dodaj obraz...", "Browse image (no case)...": "Przeglądaj obraz (bez sprawy)...",
    "Super Timeline": "Rozszerzona oś czasu",
    "Examiner...": "Badający...", "Quit": "Zakończ", "Scan...": "Skanuj...", "Timeline": "Oś czasu",
    "Tag...": "Tag...", "Note...": "Notatka...", "Bookmark...": "Zakładka...", "Report...": "Raport...",
    "Verify audit log": "Weryfikuj dziennik audytu", "About analizator": "O programie analizator",
    "Theme": "Motyw", "System": "Systemowy", "Light": "Jasny", "Dark": "Ciemny", "Language": "Język",
    "The language changes the next time analizator starts.":
        "Język zmieni się po ponownym uruchomieniu programu analizator.",
    # main window
    "Case": "Sprawa", "Evidence": "Dowody", "File system": "System plików", "Partition": "Partycja",
    "APFS snapshot": "Snapshot APFS", "Snapshot / shadow copy": "Snapshot / kopia w tle",
    "Read the volume as it was in this APFS snapshot or Volume Shadow Copy":
        "Czytaj wolumin w stanie z tego snapshotu APFS albo kopii w tle (VSS)",
    "Shadow copy": "Kopia w tle", "Live volume (no snapshot)": "Bieżący wolumin (bez snapshotu)",
    "Read the APFS volume as it was in this snapshot": "Czytaj wolumin APFS w stanie z tego snapshotu",
    "APFS volume": "Wolumen APFS", "APFS volume index inside the container": "Numer wolumenu APFS w kontenerze",
    "No case open": "Brak otwartej sprawy",
    "No evidence yet. Use Case > Add image... or Open evidence... to add a disk image.":
        "Brak dowodów. Dodaj obraz dysku: Sprawa > Dodaj obraz... albo Otwórz dowód...",
    "Examiner": "Badający", "Ready": "Gotowe", "Files": "Pliki", "Artifacts": "Artefakty", "Log": "Dziennik",
    "Notes && tags": "Notatki i tagi", "whole image": "cały obraz",
    "Step-by-step wizard": "Kreator krok po kroku", "A case directory (*.noindex)": "Katalog sprawy (*.noindex)",
    "Nothing is recorded": "Nic nie jest zapisywane",
    "Open case directory (*.noindex)": "Otwórz katalog sprawy (*.noindex)",
    "Add evidence image (read-only)": "Dodaj obraz dowodowy (tylko odczyt)",
    "Browse image (read-only, nothing is recorded)": "Przeglądaj obraz (tylko odczyt, nic nie jest zapisywane)",
    "Name recorded in the audit log:": "Nazwisko zapisywane w dzienniku audytu:",
    "START_HINT": "Otwórz dowód... prowadzi przez wszystkie kroki: nowa lub istniejąca sprawa, obraz dysku "
                  "albo urządzenie, szyfrowanie, partycja i skanowanie. Możesz też otworzyć istniejącą sprawę "
                  "albo przejrzeć obraz bez zapisywania czegokolwiek.",
    "READ_ONLY_NOTE": "Dowody są tylko odczytywane: obrazy dekoduje odizolowany proces (piaskownica); "
                      "nic nie jest montowane, uruchamiane ani otwierane w innej aplikacji.",
    "ABOUT": "analizator: informatyka śledcza (DFIR) w trybie tylko do odczytu.\nDowody są parsowane w "
             "piaskownicy, nigdy montowane ani uruchamiane. Każda zmiana sprawy trafia do dziennika audytu.",
    "STATUS_READONLY": "Tylko odczyt · piaskownica",
    # tables
    "Filter (text in any column)": "Filtr (tekst w dowolnej kolumnie)", "ID": "ID", "Severity": "Waga",
    "Module": "Moduł", "Kind": "Rodzaj", "Path": "Ścieżka", "Time": "Czas", "ATT&CK": "ATT&CK", "Tags": "Tagi",
    "Detail": "Szczegóły", "MACB": "MACB", "Source": "Źródło", "Type": "Typ", "Target": "Cel", "Text": "Tekst",
    "Author": "Autor", "Name": "Nazwa", "Size": "Rozmiar", "Modified": "Zmodyfikowano", "Flags": "Flagi",
    "Hex": "Hex", "Metadata": "Metadane",
    "from YYYY-MM-DD [HH:MM]": "od RRRR-MM-DD [GG:MM]", "to YYYY-MM-DD [HH:MM]": "do RRRR-MM-DD [GG:MM]",
    "Time zone for every displayed time": "Strefa czasowa wszystkich wyświetlanych czasów",
    "Build timeline": "Zbuduj oś czasu",
    # dialogs
    "Scan": "Skanowanie", "All": "Wszystkie", "None": "Żaden", "File...": "Plik...", "Folder...": "Folder...",
    "Hash database (hashdb-import):": "Baza hashy (hashdb-import):",
    "YARA rules (file or directory):": "Reguły YARA (plik lub katalog):",
    "ClamAV signatures (folder):": "Sygnatury ClamAV (folder):", "Host": "Z systemu",
    "Signatures kept up to date by the host's own freshclam": "Sygnatury aktualizowane przez freshclam tego komputera",
    "Unlock encrypted evidence": "Odblokuj zaszyfrowany dowód",
    "FileVault recovery key (APFS volume)": "Klucz odzyskiwania FileVault (wolumen APFS)",
    "warrant / consent / order number": "nakaz / zgoda / numer postanowienia",
    "Password / key": "Hasło / klucz", "Legal basis": "Podstawa prawna",
    "New case": "Nowa sprawa", "Create case": "Utwórz sprawę", "Choose folder...": "Wybierz folder...",
    "Save in folder": "Zapisz w folderze", "Case name": "Nazwa sprawy", "Case directory": "Katalog sprawy",
    # wizard
    "Open evidence": "Otwórz dowód", "Open existing case": "Otwórz istniejącą sprawę",
    "Every command is recorded in the case's audit log. A new case directory gets the .noindex suffix "
    "so Spotlight skips it.": "Każde polecenie trafia do dziennika audytu sprawy. Nowy katalog sprawy dostaje "
                               "przyrostek .noindex, żeby Spotlight go pomijał.",
    "Evidence is only read. Images are decoded in the sandboxed worker; nothing is mounted or opened by "
    "another application.": "Dowód jest tylko odczytywany. Obrazy dekoduje proces w piaskownicy; nic nie jest "
                            "montowane ani otwierane w innej aplikacji.",
    "Evidence already in the case": "Dowód już w sprawie", "Image file": "Plik obrazu",
    "Device (acquire an image)": "Urządzenie (wykonaj obraz)", "Image": "Obraz", "Format": "Format",
    "Browse...": "Przeglądaj...", "Bundle...": "Pakiet...", "New image": "Nowy obraz", "RAW (dd)": "RAW (dd)",
    "EnCase E01": "EnCase E01", "E01 case number": "E01: numer sprawy", "E01 evidence number": "E01: numer dowodu",
    "E01 description": "E01: opis", "E01 notes": "E01: notatki", "Encryption": "Szyfrowanie",
    "A password, FileVault or BitLocker recovery key or BitLocker startup key file is used only with a legal "
    "basis (warrant, consent, order). The audit log records the basis, never the secret.":
        "Hasła, klucza odzyskiwania FileVault lub BitLocker albo pliku klucza startowego BitLocker używa się "
        "tylko na podstawie prawnej (nakaz, zgoda, postanowienie). Dziennik audytu zapisuje podstawę, nigdy sekret.",
    "The evidence is encrypted (DMG, FileVault APFS or BitLocker volume)":
        "Dowód jest zaszyfrowany (DMG, wolumen APFS z FileVault lub wolumin BitLocker)",
    "Recovery key (FileVault or BitLocker)": "Klucz odzyskiwania (FileVault lub BitLocker)",
    "BitLocker startup key file (.BEK)": "Plik klucza startowego BitLocker (.BEK)",
    "VeraCrypt / TrueCrypt password": "Hasło VeraCrypt / TrueCrypt", "PIM (optional)": "PIM (opcjonalnie)",
    "BitLocker startup key file": "Plik klucza startowego BitLocker", "Choose...": "Wybierz...",
    "Any protector": "Dowolny protektor", "Key Identifier (BitLocker)": "Identyfikator klucza (BitLocker)",
    "BitLocker: the Identifier shown next to the recovery key (Microsoft account, manage-bde, printout)":
        "BitLocker: identyfikator podany przy kluczu odzyskiwania (konto Microsoft, manage-bde, wydruk)",
    "path of the .BEK file": "ścieżka pliku .BEK", "recovery password": "klucz odzyskiwania",
    "password": "hasło", "startup key": "klucz startowy", "clear key": "klucz jawny (ochrona wstrzymana)",
    "TPM and PIN": "TPM i PIN", "smart card": "karta inteligentna",
    "Secret": "Sekret", "Password": "Hasło", "FileVault recovery key": "Klucz odzyskiwania FileVault",
    "The partition table is read in the sandboxed worker. Next opens the chosen file system once to check "
    "that it can be read.": "Tablicę partycji odczytuje proces w piaskownicy. Dalej otwiera raz wybrany "
                            "system plików, żeby sprawdzić, czy da się go odczytać.",
    "Analysis": "Analiza",
    "Times are stored in UTC; the zone only changes how they are shown (timeline, artifacts, report).":
        "Czasy są zapisywane w UTC; strefa zmienia tylko sposób ich wyświetlania (oś czasu, artefakty, raport).",
    "Time zone": "Strefa czasowa",
    "Scan with detectors (persistence, malware, artifacts)": "Skanuj detektorami (persystencja, malware, artefakty)",
    "Detectors, hash database, YARA, ClamAV...": "Detektory, baza hashy, YARA, ClamAV...", "All detectors.": "Wszystkie detektory.",
    "Build the MACB timeline after the scan": "Zbuduj oś czasu MACB po skanowaniu", "Summary": "Podsumowanie",
    "Finish runs these steps in order; each one opens a progress window and stops the chain if it fails.":
        "Zakończ wykonuje te kroki po kolei; każdy otwiera okno postępu i przerywa łańcuch, jeśli się nie powiedzie.",
    # rules and databases (T-042f)
    "Rules and databases...": "Reguły i bazy...", "Rules and databases": "Reguły i bazy",
    "Installed version": "Zainstalowana wersja",
    "Installed (UTC)": "Zainstalowano (UTC)", "Licence": "Licencja", "not installed": "brak",
    "Update selected": "Aktualizuj zaznaczone", "Verify": "Weryfikuj", "Folder:": "Katalog:",
    "Select at least one source.": "Zaznacz co najmniej jedno źródło.",
    "Installed": "Zainstalowane", "Use the content installed by Rules and databases":
        "Użyj zawartości zainstalowanej w oknie Reguły i bazy",
    "RULES_HINT": "Reguły YARA, Sigma, katalog MITRE ATT&CK, bazy hashy NSRL i sygnatury ClamAV (pobiera je "
                  "freshclam z systemu). Aktualizacja to jedyna operacja "
                  "korzystająca z sieci; analiza czyta tylko lokalną kopię sprawdzaną z manifestem (SHA-256). "
                  "Reguły YARA kompiluje, a sygnatury ClamAV wczytuje worker w sandboxie.",
    "NSRL_WARNING": "NSRL to kilka do kilkunastu GB pobierania i import trwający nawet kilka godzin; "
                    "potrzeba kilkudziesięciu GB wolnego miejsca. Kontynuować?",
    # known files (NSRL)
    "Hide known files (NSRL)": "Ukryj znane pliki (NSRL)", "known files hidden": "ukryte znane pliki",
    "KNOWN_HINT": "Ukrywa w Plikach i w zdarzeniach systemu plików na Osi czasu pliki, które skan z bazą hashy "
                  "(np. NSRL) znalazł wyłącznie na listach znanych-dobrych. Ich artefakty zostają widoczne.",
    # column filters and cell window (T-040i)
    "(empty)": "(puste)", "Filter: {}": "Filtr: {}", "Search values": "Szukaj wartości",
    "(Select all)": "(Zaznacz wszystko)", "Clear filter": "Wyczyść filtr",
    "{} more values: narrow with search": "Jeszcze {} wartości: zawęź wyszukiwaniem",
    "Clear column filters": "Wyczyść filtry kolumn",
    "Click to sort or filter by values; double-click a cell to see all of it":
        "Kliknij, aby sortować lub filtrować po wartościach; dwuklik w komórkę pokazuje całą jej treść",
    "Sort ascending": "Sortuj rosnąco", "Sort descending": "Sortuj malejąco",
    "Whole row": "Cały wiersz", "Copy": "Kopiuj", "Show file": "Pokaż plik",
    "The file is not in the opened volume.": "Tego pliku nie ma w otwartym wolumenie.",
    # safe preview (T-044)
    "Preview": "Podgląd", "Property": "Właściwość", "Value": "Wartość",
    "Finding": "Wykrycie", "Location": "Miejsce", "Previous": "Poprzednia",
    "Next": "Następna", "Run query": "Wykonaj zapytanie", "Show table": "Pokaż tabelę",
    "Previous rows": "Poprzednie wiersze", "Next rows": "Następne wiersze", "SQL (read-only):": "SQL (tylko odczyt):",
    "Query result": "Wynik zapytania", "Rows": "Wiersze", "View as:": "Pokaż jako:", "automatic": "automatycznie",
    "Select a file to preview it safely.": "Wybierz plik, aby bezpiecznie go podejrzeć.",
    "Decoded in the sandbox; shown as plain text, tables and raw pixels.":
        "Zdekodowane w piaskownicy; pokazane jako czysty tekst, tabele i surowe piksele.",
    # T-045e: LLM assistant
    "LLM assistant": "Asystent LLM", "LLM assistant...": "Asystent LLM...",
    "Summary of the case": "Podsumowanie sprawy", "Ask a question": "Zadaj pytanie",
    "Hypotheses and ATT&CK": "Hipotezy i ATT&CK",
    "Explain the selected artifact": "Wyjaśnij zaznaczony artefakt",
    "Question about the case": "Pytanie o sprawę", "Run": "Uruchom",
    "Cited records (double click)": "Cytowane rekordy (dwuklik)", "History": "Historia",
    "empty = the only model on the server": "puste = jedyny model na serwerze",
    "Save settings": "Zapisz ustawienia", "Model:": "Model:", "Local endpoint:": "Lokalny endpoint:",
    "Open a case first.": "Najpierw otwórz sprawę.",
    "type a question first": "Najpierw wpisz pytanie.",
    "select an artifact first": "Najpierw zaznacz artefakt na karcie Artefakty.",
    "LLM_BANNER": "Wygenerowane przez lokalny LLM ({model}). To trop, nie dowód: sprawdź każde "
                  "twierdzenie w cytowanych rekordach.",
    "Claims:": "Twierdzenia:", "ATT&CK:": "ATT&CK:", "Gaps / next steps:": "Luki / następne kroki:",
    "UNVERIFIED: no valid record": "NIEPOTWIERDZONE: brak poprawnego rekordu",
    "Removed (not in the given records/catalogue):": "Usunięte (spoza przekazanych rekordów/katalogu):",
    "The model did not return the expected JSON:": "Model nie zwrócił oczekiwanego JSON:",
    "LLM_REPORT_QUESTION": "Dodać do raportu odpowiedzi asystenta LLM? Będą oznaczone jako tekst "
                           "wygenerowany, nie dowód.",
    "Report": "Raport",
    "LLM settings": "Ustawienia LLM", "Save": "Zapisz", "Cancel": "Anuluj", "LLM settings...": "Ustawienia LLM...",
    "the only model on the server": "jedyny model na serwerze",
    "Custom": "Własny", "Test connection": "Testuj połączenie",
    "saved (leave empty to keep)": "zapisany (zostaw puste, aby zachować)",
    "none (only if the server was started with a key)": "brak (tylko gdy serwer wymaga klucza)",
    "Remove the saved key": "Usuń zapisany klucz", "model default": "domyślnie modelu",
    "Server:": "Serwer:", "API key:": "Klucz API:", "Reasoning:": "Rozumowanie:",
    "Time limit:": "Limit czasu:", "Context (characters):": "Kontekst (znaki):",
    "Connected. Models on the server:": "Połączono. Modele na serwerze:",
    "No connection:": "Brak połączenia:",
    "LLM_SETTINGS_HINT": "Twój serwer modeli na tym komputerze (Splash, Ollama, LM Studio, llama.cpp "
                         "albo inny zgodny z OpenAI). Przyjmowane są tylko adresy localhost; dane "
                         "sprawy nie opuszczają tego komputera.",
    "LLM_HINT": "Lokalny model językowy (Ollama, llama.cpp, LM Studio) dostaje tylko rekordy z bazy "
                "sprawy, nigdy bajty dowodu, i tylko przez localhost. Odpowiedź to trop, nie dowód: "
                "sprawdź każde twierdzenie w cytowanych rekordach.",
    # unpacking archived images (T-048)
    "Unpack...": "Rozpakuj...", "Unpack archive": "Rozpakuj archiwum", "Archive password": "Hasło archiwum",
    "The archive is encrypted. Password:": "Archiwum jest zaszyfrowane. Hasło:",
    "Wrong password. Try again:": "Złe hasło. Spróbuj ponownie:",
    "Unpacking was partial. Open the selected image anyway?": "Rozpakowanie było niepełne. Czy mimo to otworzyć wybrany obraz?",
    "No disk image was unpacked from the archive.": "Z archiwum nie rozpakowano żadnego obrazu dysku.",
    "Choose an archive (zip, gzip, xz, ...) to unpack.": "Wybierz archiwum (zip, gzip, xz, ...) do rozpakowania.",
    "UNPACK_CONFIRM": "{name} to archiwum {fmt}, a nie obraz dysku.\n\nRozpakować je do {folder}? "
                      "Nic nie zostanie nadpisane; manifest z sumami kontrolnymi trafi do katalogu wynikowego.",
    "UNPACK_CONFIRM_WINDOWS": "{name} to archiwum {fmt}, a nie obraz dysku.\n\n"
                              "Wybierz lokalny katalog NTFS na pliki i manifest. Kontynuować?",
    "Choose a local NTFS folder for unpacking": "Wybierz lokalny katalog NTFS do rozpakowania",
    "SCAN_WITHOUT_CLAMAV": "Nie udało się uruchomić ClamAV. Po kliknięciu OK skan będzie kontynuowany bez ClamAV.",
    "UNPACK_RETRY_DESTINATION": "Nie można użyć tego katalogu. Wskaż dostępny lokalny katalog NTFS "
                                "bez dowiązań, poza katalogami aplikacji i Pythona. Wybrać inny?",
    "MEMORY_DETECTED": "{name} to zrzut pamięci ({fmt}), nie obraz dysku. Trafia do zakładki Pamięć: "
                       "skan pamięci działa w tle.",
    "MEMORY_NO_CASE": "{name} to zrzut pamięci ({fmt}), nie obraz dysku. Zrzuty pamięci analizuje się w "
                      "sprawie: otwórz lub utwórz sprawę, potem Analiza > Zrzut pamięci... (Ctrl+M).",
    "MEMORY_ASK": "W {name} nie ma tablicy partycji ani systemu plików, który analizator rozpoznaje.\n\n"
                  "Czy to zrzut pamięci (RAM)? Przeanalizować go w zakładce Pamięć?",
    "NO_FILESYSTEM": "Nie rozpoznano systemu plików w {name}. analizator czyta APFS, HFS+, NTFS, ext2/3/4, "
                     "FAT i exFAT, z tablicą partycji lub bez; jeśli obraz ma kilka partycji, wybierz inną. "
                     "Zrzut pamięci (RAM) dodaje się przez Analiza > Zrzut pamięci... (Ctrl+M).\n\n"
                     "Szczegóły: {detail}",
    "WIZARD_MEMORY_HINT": "Opcjonalnie: zrzut RAM tego samego systemu. Jest skanowany po dysku i "
                          "powiązany z nim (memory correlate).",
    "Memory dump (optional)": "Zrzut pamięci (opcjonalnie)",
    "Memory dump (RAM)": "Zrzut pamięci (RAM)",
    "Not a memory dump: the disk image field takes it.": "To nie zrzut pamięci: wpisz go w pole obrazu dysku.",
    "ARCHIVE_DETECTED": "archiwum {fmt}: kliknij Rozpakuj..., aby wydobyć obraz",
    "partial results": "wyniki częściowe",
    "Show artifacts": "Pokaż artefakty", "artifacts": "artefaktów", "errors": "błędów", "done": "gotowe", "left": "pozostało",
    "cancelled": "anulowano", "failed": "błąd",
    "A scan is already running. Wait for it or cancel it first.":
        "Skanowanie już trwa. Poczekaj na koniec albo je anuluj.",
    "A scan is still running. Stop it and quit?": "Skanowanie wciąż trwa. Przerwać je i zakończyć?",
    # Mail tab (T-055c)
    "Mail": "Poczta", "Client": "Klient", "Messages": "Wiadomości", "State": "Stan", "#": "#", "Folder": "Folder",
    "Date": "Data", "From": "Od", "Subject": "Temat", "Attachments": "Załączniki", "File": "Plik",
    "Earlier messages": "Wcześniejsze wiadomości", "Later messages": "Dalsze wiadomości",
    "Select a message.": "Wybierz wiadomość.", "opened in Files": "otwarte w Plikach",
    "Select a mail store. Messages are decoded in the sandbox.":
        "Wybierz skrzynkę pocztową. Wiadomości są dekodowane w piaskownicy.",
    "Open the evidence and partition where the store was found.":
        "Otwórz dowód i partycję, na której znaleziono tę skrzynkę.",
    # Memory tab (T-059d)
    "Memory": "Pamięć", "Memory dump": "Zrzut pamięci", "Memory dump...": "Zrzut pamięci...",
    "Add memory dump...": "Dodaj zrzut pamięci...", "Correlate with disk image": "Powiąż z obrazem dysku",
    "Correlate memory with disk": "Powiąż pamięć z dyskiem", "Dump to correlate:": "Zrzut do powiązania:",
    "Add a memory dump first.": "Najpierw dodaj zrzut pamięci.",
    "Open or create a case first.": "Najpierw otwórz albo utwórz sprawę.",
    "CORRELATE_HINT": "Otwórz w Plikach obraz dysku i partycję tego samego systemu, a potem powiąż z nimi zrzut pamięci.",
    "Memory dumps (*.raw *.mem *.vmem *.lime *.dmp *.elf *.core *.bin);;All files (*)":
        "Zrzuty pamięci (*.raw *.mem *.vmem *.lime *.dmp *.elf *.core *.bin);;Wszystkie pliki (*)",
    "Dump": "Zrzut", "Found": "Znalezione", "Address": "Adres",
    "dump": "zrzut", "search hit": "trafienie", "kernel": "jądro", "YARA": "YARA", "URL": "URL", "e-mail": "e-mail",
    "IP:port": "IP:port", "command line": "linia poleceń", "shell history": "historia powłoki",
    "executable": "plik wykonywalny", "registry hive": "hive rejestru", "linked disk": "powiązany dysk",
    "file on disk": "plik na dysku", "no file on disk": "brak pliku na dysku", "URL in history": "URL w historii",
    "not in disk history": "brak w historii na dysku",
    # T-064 export and hash list
    "Export files...": "Eksportuj pliki...", "Hash list...": "Lista hashy...", "Export...": "Eksportuj...",
    "Include extended attributes (ext2/3/4, APFS, HFS+)": "Dołącz atrybuty rozszerzone (ext2/3/4, APFS, HFS+)",
    "Include NTFS alternate data streams (ADS)": "Dołącz alternatywne strumienie danych NTFS (ADS)",
    "Export files": "Eksport plików", "Include subfolders": "Z podfolderami",
    "Keep names (cleaned; default: numbered .bin files and a manifest)":
        "Zachowaj nazwy (oczyszczone; domyślnie numerowane pliki .bin i manifest)",
    "Files are written read-only into the case folder, exported/.":
        "Pliki trafiają tylko do odczytu do folderu sprawy, exported/.",
    "Open a case and an image first.": "Najpierw otwórz sprawę i obraz.", "Hash list (.csv)": "Lista hashy (.csv)",
    "Convert image...": "Konwertuj obraz...", "Convert image": "Konwersja obrazu", "Whole image": "Cały obraz",
    "Selected partition (decrypted if unlocked)": "Wybrana partycja (odszyfrowana, jeśli odblokowana)",
    "What to write:": "Co zapisać:", "New image (.dd or .E01)": "Nowy obraz (.dd lub .E01)",
    # date filter (T-063)
    "Date:": "Data:", "any date": "dowolna data", "created": "utworzenia", "modified": "modyfikacji",
    "accessed": "dostępu", "changed (metadata)": "zmiany metadanych", "before": "przed", "after": "po",
    "between": "pomiędzy", "and": "a", "15.12.2026 [14:30] or 48h": "15.12.2026 [14:30] lub 48h",
    "DATE_FILTER_HINT": "15.12.2026, 15.12.2026 14:30 albo 2026-12-15: data w wybranej strefie czasowej. "
                        "48h, 2d, 1d12h, 30min, 1w: tyle przed czasem odniesienia (+48h: po nim). "
                        "obraz: sam czas odniesienia (domyślnie akwizycja obrazu).",
    "Reference...": "Odniesienie...", "Time that relative bounds such as 48h count from":
        "Czas, od którego liczą się granice względne, np. 48h",
    "Apply": "Zastosuj", "Clear": "Wyczyść", "reference: none": "odniesienie: brak",
    "reference: {} ({})": "odniesienie: {} ({})", "E01 acquisition": "akwizycja E01",
    "image file created": "utworzenie pliku obrazu", "image file modified": "modyfikacja pliku obrazu",
    "set by hand": "ustawione ręcznie", "Reference time": "Czas odniesienia",
    "Image acquisition time (DD.MM.YYYY HH:MM[:SS]):": "Czas akwizycji obrazu (DD.MM.RRRR GG:MM[:SS]):",
    "Pick a date": "Wybierz datę", "Find in whole volume": "Znajdź w całym wolumenie",
    "List every file of the volume that matches the date filter":
        "Wypisz wszystkie pliki wolumenu pasujące do filtra dat",
    "Enter a date first.": "Najpierw wpisz datę.", "Open a partition first.": "Najpierw otwórz partycję.",
    "Only the first {} matches are listed: narrow the dates.":
        "Pokazano tylko pierwsze {} trafień: zawęź daty.",
    "Created": "Utworzono", "Accessed": "Dostęp", "Changed": "Zmiana metadanych",
    # paged hex / text and the preview window (T-062)
    "Fit window": "Do okna", "Rows:": "Wiersze:", "Show as:": "Pokaż jako:", "ASCII (as in Hex)": "ASCII (jak w Hex)",
    "Rows shown at once; 0 = as many as fit the window": "Liczba wierszy naraz; 0 = tyle, ile mieści okno",
    "Go to offset": "Idź do offsetu",
    "Byte offset: 0x1f0, 1f0h or 496; Enter jumps there": "Offset w bajtach: 0x1f0, 1f0h albo 496; Enter przechodzi",
    "Double click a file to preview it in a new window": "Dwuklik na pliku otwiera podgląd w nowym oknie",
    "[first {n} of {total} bytes; choose ASCII to page through the whole file]":
        "[pierwsze {n} z {total} bajtów; wybierz ASCII, aby przewijać cały plik]",
}
