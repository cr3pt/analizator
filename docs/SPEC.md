# SPEC (zrodlo prawdy, max ~150 linii)
## §1 Cele
Read-only DFIR (styl Autopsy/FTK Imager), priorytet macOS/APFS; Linux i Windows w pelni wspierane. Offline.
## §2 Architektura
Rdzen Python 3.12 + CLI; GUI PySide6; Rust (PyO3) tylko dla carvingu i hashowania.
Moduly lacza sie przez interfejsy (docs/INTERFACES.md). Pluginy = IngestModule.
## §3 Biblioteki (decyzje w T-002)
libfsapfs (podstawa APFS), pytsk3, libewf. Status: do weryfikacji.
## §4 Bezpieczenstwo (krytyczne)
4.1 Dowod tylko jako strumien bajtow, O_RDONLY.
4.2 Brak auto-montowania; recznie: ro,nobrowse,noowners,noexec,nosuid.
4.3 Katalog roboczy z .metadata_never_index.
4.4 Brak dlopen/LoadLibrary/open/Quick Look na plikach z dowodu.
4.5 Parsery w osobnych procesach, limity zasobow, bez sieci, komunikacja IPC/JSON.
## §5 Baza case
SQLite (opcjonalnie PostgreSQL).
## §6 Kolejnosc MVP
RAW/E01, GPT/APFS, drzewo plikow, hashe, audyt, os czasu macOS, detekcje, raport.
