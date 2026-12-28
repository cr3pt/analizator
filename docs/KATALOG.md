# Katalog detektorów i formatów

Dostępność wyników zależy od danych na nośniku, wybranego trybu oraz
zainstalowanych bibliotek i reguł. Rozpoznanie pliku po sygnaturze albo
nazwie nie oznacza, że istnieje dekoder podglądu ani że detektor zwróci
wynik.

| Czego szukasz? | Gdzie sprawdzić |
|---|---|
| Jakie ślady zbiera skan dysku? | [Lista detektorów i ich zakres](FORMATY.md#detektory-skanu). Domyślne detektory można wyłączać opcją `--no-<nazwa>`. |
| Co widać po otwarciu pojedynczego pliku? | [Moduły podglądu i ich ograniczenia](FORMATY.md#podgląd-zawartości). Gdy dekoder nie pasuje, nadal można sprawdzić bajty w widoku Hex. |
| Czy Analizator odczyta dany obraz lub system plików? | [Obsługiwane obrazy, zrzuty pamięci i systemy plików](FORMATY.md#otwieranie-dowodów). AD1 ma osobną ścieżkę odczytu; L01/Lx01 pozostają rozpoznawane bez pełnego odczytu plików. |
| Czy da się odzyskać usunięty plik lub fragment tekstu? | [Odzyskiwanie plików](SKAN.md#odzyskiwanie-usuniętych-plików-ntfs) i [carving NTFS, w tym wyszukiwanie tekstu lub kodu](SKAN.md#carving-przestrzeni-nieprzydzielonej). |
| Które rozszerzenia pasują do nagłówka? | [Sygnatury i rozszerzenia](#sygnatury-i-rozszerzenia). |
| Po czym „Ciekawe pliki” grupują wyniki? | [Kategorie według nazw i rozszerzeń](#filtry-w-zakładce-ciekawe-pliki). |

## Sygnatury i rozszerzenia

Detektor `signatures` porównuje pierwsze 64 bajty z rozszerzeniem. Pomija pliki nieprzydzielone, puste oraz bez rozszerzenia. Tabela podaje identyfikatory rodzin nagłówków i powiązane rozszerzenia. Kilka typów może korzystać z jednego kontenera. Na przykład APK i DOCX mogą mieć nagłówek ZIP. Rozpoznanie nagłówka MP4 lub MP3 nie oznacza dostępności odtwarzacza.

| Identyfikator sygnatury | Przypisane rozszerzenia |
|---|---|
| `pe` | `.cpl`, `.dll`, `.drv`, `.efi`, `.exe`, `.mui`, `.ocx`, `.scr`, `.sys` |
| `elf` | `.axf`, `.bin`, `.elf`, `.ko`, `.o`, `.out`, `.so` |
| `macho` | `.bundle`, `.dylib`, `.kext`, `.o`, `.so` |
| `macho-fat` | `.bundle`, `.dylib`, `.kext`, `.o`, `.so` |
| `java-class` | `.class` |
| `script` | `.bash`, `.command`, `.php`, `.pl`, `.py`, `.rb`, `.sh`, `.tool`, `.zsh` |
| `png` | `.png` |
| `jpeg` | `.jfif`, `.jpe`, `.jpeg`, `.jpg` |
| `gif` | `.gif` |
| `bmp` | `.bmp`, `.dib` |
| `pdf` | `.pdf` |
| `rtf` | `.rtf` |
| `ole2` | `.doc`, `.dot`, `.msg`, `.msi`, `.pps`, `.ppt`, `.xls`, `.xlt` |
| `zip` | `.apk`, `.docm`, `.docx`, `.egg`, `.epub`, `.ipa`, `.jar`, `.kmz`, `.odp`, `.ods`, `.odt`, `.pptm`, `.pptx`, `.vsix`, `.war`, `.whl`, `.xlsm`, `.xlsx`, `.xpi`, `.zip` |
| `rar` | `.rar` |
| `7z` | `.7z` |
| `gzip` | `.gz`, `.svgz`, `.tgz` |
| `bzip2` | `.bz2`, `.tbz`, `.tbz2` |
| `xz` | `.txz`, `.xz` |
| `xar` | `.pkg`, `.safariextz`, `.xar` |
| `mp4` | `.3gp`, `.avif`, `.f4v`, `.heic`, `.heif`, `.m4a`, `.m4v`, `.mov`, `.mp4` |
| `mp3` | `.mp3` |
| `riff` | `.avi`, `.wav`, `.webp` |
| `sqlite` | `.db`, `.db3`, `.sqlite`, `.sqlite3` |
| `bplist` | `.plist` |
| `evtx` | `.evtx` |
| `registry` | `.dat`, `.hve` |
| `lnk` | `.lnk` |

## Filtry w zakładce Ciekawe pliki

Zakładka klasyfikuje pliki według nazw i rozszerzeń. Jeden plik może należeć do kilku grup. Przykładowo plik Access trafi na listy Office i baz danych, choć aplikacja nie ma osobnego dekodera Access. [Analiza statyczna](WYNIKI.md#ciekawe-pliki-i-złośliwe-pliki) pozwala zbadać wybrane pliki do 32 MiB.

| Filtr | Rozszerzenia lub pełne nazwy |
|---|---|
| Microsoft Office | `.accdb`, `.doc`, `.docm`, `.docx`, `.dot`, `.dotm`, `.dotx`, `.mdb`, `.one`, `.pot`, `.potm`, `.potx`, `.ppa`, `.ppam`, `.pps`, `.ppsm`, `.ppsx`, `.ppt`, `.pptm`, `.pptx`, `.pub`, `.rtf`, `.vsd`, `.vsdx`, `.xla`, `.xlam`, `.xls`, `.xlsb`, `.xlsm`, `.xlsx`, `.xlt`, `.xltm`, `.xltx` |
| PDF | `.pdf` |
| TXT (MD) | `.csv`, `.log`, `.markdown`, `.md`, `.mdown`, `.rst`, `.tsv`, `.txt` |
| Mail files | `.dbx`, `.eml`, `.emlx`, `.mbox`, `.mbx`, `.mht`, `.mhtml`, `.msg`, `.olm`, `.ost`, `.pst` oraz nazwy `inbox`, `sent`, `drafts`, `trash`, `outbox`, `sent items` |
| Browser history | `archived history`, `global_history.dat`, `history`, `history.db`, `history.plist`, `history.sqlite`, `index.dat`, `places.sqlite`, `webcachev01.dat`, `webcachev24.dat` |
| Databases | `.accdb`, `.accde`, `.db`, `.db3`, `.dbf`, `.edb`, `.ldf`, `.leveldb`, `.mdb`, `.mdf`, `.sdb`, `.sql`, `.sqlite`, `.sqlite2`, `.sqlite3` oraz nazwy `history`, `archived history` |
| DoubleExt | Podwójne rozszerzenia, np. `faktura.pdf.exe`. Oba człony muszą być alfanumeryczne, mieć po 1–16 znaków i zawierać coś poza samymi cyframi. |

Szczegóły implementacji: [sygnatury](../src/analizator/plugins/standard/signatures.py),
[klasyfikacja nazw](../src/analizator/documents.py) i
[rejestr podglądu](../src/analizator/preview/plugin.py).
