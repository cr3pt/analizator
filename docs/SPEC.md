# SPEC (zrodlo prawdy, max ~150 linii)
## §1 Cele
Read-only DFIR (styl Autopsy/FTK Imager), priorytet macOS/APFS; Linux i Windows w pelni wspierane. Offline.
## §2 Architektura
Rdzen Python 3.12 + CLI; GUI PySide6; Rust (PyO3) tylko dla carvingu i hashowania.
Moduly lacza sie przez interfejsy (docs/INTERFACES.md). Pluginy = IngestModule.
## §3 Biblioteki (decyzje T-002, stan na 2026-11-24)
| Biblioteka | Wersja / stan | Licencja | Decyzja |
|---|---|---|---|
| libfsapfs/pyfsapfs | experimental; APFS v2; kompresja, szyfrowanie, xattr. BRAK: snapshoty, T2, Fusion, APFS v1. Paczki dystrybucji: 20240429 | LGPL-3 | Podstawa APFS (live volume). Snapshoty: luka -> T-010a |
| pytsk3 | 20260715; wheele macOS arm64/x86_64, Linux, Windows, cp310-cp314 | Apache-2.0 / TSK | NTFS, ext4, FAT/exFAT, HFS+. APFS pool: do weryfikacji w T-010a |
| libewf-python | 20260924; wheele macOS arm64, cp310-cp315; experimental | LGPL-3 | E01. Dynamiczne linkowanie, bez kopiowania kodu |
| apfs-fuse | rozwoj wstrzymany od 03.2023; Linux/FUSE; szyfrowanie i Fusion | GPL-2 | NIE zalezmy. Tylko opcjonalna walidacja krzyzowa w osobnym procesie (FUSE = montowanie, sprzeczne z §4.2) |
Zrodla: PyPI pytsk3, PyPI libewf-python, README libyal/libfsapfs, Wikipedia APFS.
Nie zweryfikowano: istnienia wheeli pyfsapfs na PyPI dla wszystkich platform (T-010a).
## §4 Bezpieczenstwo (krytyczne)
4.1 Dowod tylko jako strumien bajtow, O_RDONLY.
4.2 Brak auto-montowania; recznie: ro,nobrowse,noowners,noexec,nosuid.
4.3 Katalogi robocze/case poza indeksem Spotlight. KOREKTA (T-020a): plik .metadata_never_index dziala tylko w katalogu glownym woluminu, nie w folderze (od Mojave ignorowany). Dla folderu: nazwa konczaca sie .noindex (dziala nadal wg zrodel); dla woluminu roboczego: .metadata_never_index w korzeniu + mdutil -i off. CLI na macOS wymaga nazwy *.noindex dla --case (obejscie: --allow-indexing).
4.4 Brak dlopen/LoadLibrary/open/Quick Look na plikach z dowodu.
4.5 Parsery w osobnych procesach, limity zasobow, bez sieci, komunikacja IPC/JSON.
## §5 Baza case
SQLite (opcjonalnie PostgreSQL).
## §6 Kolejnosc MVP
RAW/E01, GPT/APFS, drzewo plikow, hashe, audyt, os czasu macOS, detekcje, raport.
