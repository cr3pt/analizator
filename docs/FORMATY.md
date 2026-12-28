# Analizatory i obsługiwane formaty

[Dokumentacja](README.md) · [Otwieranie dowodów](#otwieranie-dowodów) · [Pliki w obrazie](#pliki-w-obrazie) · [Detektory skanu](#detektory-skanu) · [Pozostałe narzędzia](#pozostałe-narzędzia)

**Sprawdzasz konkretny plik?** Wyszukaj jego rozszerzenie na tej stronie. W tabeli podglądu sprawdzisz, co zobaczysz po dwukliku w karcie **Pliki**. W tabeli detektorów znajdziesz dane, które program może zebrać automatycznie z całego woluminu.

Przykładowo plik `History` przeglądarki Chrome można otworzyć jako SQLite i obejrzeć tabele. Detektor `browsers` sam wyszukuje historię w obsługiwanych profilach i zapisuje zdarzenia w sprawie. Z kolei skaner sygnatur rozpoznaje nagłówek LNK, a detektor `winactivity` odczytuje zapisane metadane skrótu, w tym ścieżkę celu, jeśli jest dostępna. Program nie uruchamia skrótu.

## Otwieranie dowodów

W kreatorze **Otwórz dowód** wybierz obraz dysku lub zrzut RAM we właściwym polu. O wyborze czytnika decyduje głównie zawartość pliku. Samo otwarcie jako RAW nie potwierdza, że program odczytał strukturę kontenera.

| Materiał | Zakres odczytu | Warunki i ograniczenia |
|---|---|---|
| Obraz sektorowy | RAW, DD, IMG, bezpośredni odczyt urządzenia | Dane muszą odpowiadać kolejnym sektorom. Do wykonania kopii służy [akwizycja](ACQUISITION.md). |
| Obraz śledczy | E01 i Ex01 (EWF), AFF4 | Dla EWF potrzebny jest dodatek `e01` z libewf. Zachowaj komplet segmentów. Obsługa AFF4 obejmuje strumienie obrazów i mapy. |
| Apple | DMG (UDIF), sparseimage, sparsebundle | Zachowaj cały katalog sparsebundle. Dodatek `dmg` obsługuje m.in. LZFSE i szyfrowane DMG typu `encrcdsa` v2. |
| Maszyna wirtualna | VDI 1.1, VMDK monolithicSparse i streamOptimized, VHD, VHDX, QCOW2 v2/v3, Parallels HDS v2 | Wymagany samodzielny dysk. [Warianty i ograniczenia](SKAN.md#dyski-maszyn-wirtualnych) obejmują m.in. dyski różnicowe i wieloplikowe VMDK. |
| Płyta lub obraz ISO | ISO 9660, Rock Ridge, UDF | Program odczytuje system plików bez montowania obrazu. |
| Archiwum z obrazem | ZIP, 7z, RAR, TAR, gzip, bzip2, xz, zstd, LZ4 | Najpierw **Rozpakuj** lub `analizator unpack`, potem otwórz wynik. RAR wymaga libarchive. Dla szyfrowanego 7z zainstaluj osobny dodatek `7z`. |
| Pamięć fizyczna | Płaski RAW, MEM, VMEM, LiME, nieskompresowany AVML v1, ELF core | Dla stanu VMware VMSS/VMSN wybierz odpowiadający mu VMEM. Skompresowany AVML wymaga wcześniejszej konwersji. |
| Zrzuty awaryjne Windows | DMP pełny 32/64-bitowy, wybrane zrzuty 64-bitowe typu kernel i bitmap | Minidump MDMP zawiera pamięć wirtualną procesu. Nie obejmuje całego RAM. |

**Granice obsługi.** [Obrazy logiczne L01, Lx01 i AD1](ZAMKNIETE.md) są rozpoznawane po sygnaturze. Kreator i czytnik dysków odrzucają je przed analizą partycji. L01/Lx01 mają [osobny przegląd i odczyt](#encase-l01--lx01-dowód-logiczny). Dla nieszyfrowanego AD1 v4 (1–128 części) wskaż pierwszy plik `.ad1`. Wybierz **Sprawa → Przeglądaj obraz (bez sprawy)**, aby zobaczyć drzewo plików i podgląd szesnastkowy. Dla RAM w E01 lub AFF4 przygotuj eksport RAW. Czytnik RAM nie dekompresuje `hiberfil.sys`.

**Brak segmentu przed analizą.** Trzymaj części E01/Ex01 lub AD1 w jednym katalogu i otwieraj pierwszy plik.
Jeśli ostatni dostępny dla czytnika segment E01/Ex01 ma rozpoznany znacznik kontynuacji, Analizator przerwie otwieranie.
Nie podaje liczby brakujących plików EWF, bo sam znacznik jej nie określa.
Dla AD1 v4 komunikat podaje pierwszy brakujący plik i liczbę części z nagłówka.
Nieczytelny lub nierozpoznany znacznik ani samo otwarcie obrazu nie potwierdzają jego kompletności lub integralności.

### Partycje i systemy plików

| Warstwa | Obsługa |
|---|---|
| Układ dysku | GPT, MBR, Apple Partition Map (APM) i obrazy samego woluminu |
| Apple | APFS z wyborem woluminu i migawki, HFS/HFS+ |
| Windows i nośniki wymienne | NTFS, alternatywne strumienie danych (ADS), kopie w tle VSS, FAT12/16/32, exFAT |
| Linux | ext2, ext3, ext4 oraz rozszerzone atrybuty plików |
| Odblokowanie | Obsługiwane warianty APFS, BitLocker, LUKS1/2 i VeraCrypt. Potrzebne są właściwe dane dostępowe. Dla BitLockera można użyć m.in. hasła, klucza odzyskiwania lub pliku BEK. |

Przy instalacji ręcznej sprawdź dodatki `fs` (pytsk3), `apfs` (libfsapfs) i `crypto` w [konfiguracji pakietu](../pyproject.toml). Zakres odczytu zależy od wariantu formatu, dostępnych bibliotek i stanu danych.

## Pliki w obrazie

Dwuklik otwiera okno podglądu. Program dobiera moduł na podstawie nagłówka, nazwy lub obu tych informacji. Jeśli brakuje dekodera albo plik jest uszkodzony, użyj widoku **Hex** do obejrzenia bajtów. W przypadku dużych plików sprawdź ostrzeżenia o limitach i pominięciach.

### Podgląd zawartości

| Plik lub format | Co można odczytać | Moduł |
|---|---|---|
| TXT, LOG, MD, CSV, TSV, JSON, XML, tekstowy PLIST, YAML/YML, INI, CONF, CFG, HTML/HTM, CSS, skrypty i kod źródłowy | Tekst, kodowanie, statystyki wierszy i ostrzeżenia o niewidocznych znakach. Moduł dekoduje do 4 MiB. HTML oglądasz jako źródło. | `text` |
| JPEG/JPG, PNG, GIF, BMP, TIFF, WebP, ICO, ICNS, PPM/PGM (P6/P5), HEIF/HEIC | Obraz i metadane. Podgląd ma do 1600 px na bok. Limit dekodowania wynosi 80 mln pikseli. Nagłówek AVIF jest rozpoznawany, wyświetlenie zależy od dekodera. TGA znajduje się na liście dekodera bez automatycznego wykrywania. | `image` |
| PDF | Strony, struktura obiektów, odsyłacze, załączniki i akcje. JavaScript jest pokazywany jako tekst. | `pdf` |
| DOCX, DOCM, DOTX, DOTM, XLSX, XLSM, XLTX, XLTM, PPTX, PPTM, POTX, POTM, PPSX, PPSM | Tekst dokumentu lub slajdów, dane arkuszy, relacje zewnętrzne i ślady makr. Układ może odbiegać od widoku w Office. | `office` |
| DOC, XLS, PPT, MSG i inne kontenery OLE2/CFB | Tekst Worda, arkusze Excela, wiadomości Outlooka, strumienie i makra VBA. Dla starego PPT dostępna jest struktura kontenera bez renderowania slajdów. | `ole` |
| RTF | Tekst, pola, obiekty osadzone i ostrzeżenia o podejrzanych elementach. | `rtf` |
| EML, EMLX, MBOX, MBX, skrzynki Thunderbird | Nagłówki, treść, lista załączników i wybór wiadomości ze skrzynki. | `mail` |
| PST, OST | Foldery i wiadomości Outlooka przez libpff. | `pst` |
| OLM | Archiwum Outlooka dla macOS, foldery i wiadomości. | `olm` |
| SQLite 3, np. DB, DB3, SQLITE, SQLITE3, History, places.sqlite | Schemat, tabele, strony rekordów, zapytania odczytu i próby odzyskania usuniętych danych. Zachowaj sąsiednie pliki `-wal` i `-journal`. | `sqlite` |
| Tekstowe zrzuty SQL, DUMP, MYSQL, PGSQL | Przegląd tabel po imporcie do tymczasowej bazy SQLite. Obsługa wybranych konstrukcji MySQL i PostgreSQL. Sprawdź pominięte instrukcje. | `sqldump` |
| ESE/JET Blue, np. SRUDB.dat, WebCacheV01.dat, Windows.edb | Katalog tabel, kolumny i dostępne rekordy. | `ese` |
| MySQL i MariaDB, InnoDB IBD, ibdata*, mysql.ibd, undo*, MyISAM MYD, FRM, SDI, binlogi | Strony, definicje tabel, dostępne wiersze, ślady usunięć i zdarzenia dziennika. Zachowaj sąsiednie pliki schematu. [Ograniczenia binlogów](INTERFACES.md#binlogi-i-dzienniki-mysql). | `mysql` |
| LevelDB, pliki o nazwach liczbowych z końcówką LOG, LDB, SST | Klucze, wartości, numery sekwencji, starsze wersje i operacje usunięcia. | `leveldb` |
| Rejestr REGF, np. SYSTEM, SOFTWARE, NTUSER.DAT i Amcache.hve | Strony kluczy i wartości, czas zapisu klucza UTC, typy i położenie. | `registry` |
| Windows EVTX | Rekordy dziennika zdarzeń Windows. | `evtx` |
| NTFS, `$MFT`, `$MFTMirr`, `$Boot`, `$AttrDef`, `$LogFile`, `$Secure:$SDS`, `$UpCase:$Info`, `$Bitmap`, `$UsnJrnl:$J`, `$UsnJrnl:$Max`, pliki Kosza `$I…` | Pola i rekordy właściwe dla wybranej struktury. Zachowaj oryginalną nazwę pliku lub strumienia. | `ntfs` |
| pagefile.sys, swapfile.sys | Przegląd fragmentów pliku wymiany i pozostałości danych. | `pagefile` |

### Rozpoznawanie plików po nagłówku i nazwie

Detektor `signatures` porównuje pierwsze 64 bajty z rozszerzeniem. Niezgodność może wskazywać na zmianę nazwy, uszkodzenie lub inny wariant formatu. Przykładowo sygnatura ZIP jest prawidłowa także dla DOCX. Do potwierdzenia typu potrzebna jest analiza zawartości.

| Rodzina sygnatur | Rozpoznawane typy i powiązane rozszerzenia |
|---|---|
| Programy i skrypty | PE (EXE, DLL, SYS, SCR, OCX, CPL, EFI, DRV, MUI), ELF (SO, O, KO, ELF, BIN, OUT, AXF), Mach-O i Fat Mach-O (DYLIB, SO, BUNDLE, O, KEXT), Java CLASS, skrypty z nagłówkiem `#!` (SH, BASH, ZSH, PY, PL, RB, COMMAND, TOOL, PHP) |
| Grafika i dokumenty | PNG, JPEG/JPG/JPE/JFIF, GIF, BMP/DIB, PDF, RTF, OLE2 (DOC, XLS, PPT, MSI, MSG, DOT, XLT, PPS) |
| Kontenery | ZIP, DOCX, XLSX, PPTX, JAR, WAR, APK, IPA, ODT, ODS, ODP, EPUB, XPI, VSIX, WHL, EGG, KMZ, XLSM, DOCM, PPTM mają wspólną sygnaturę ZIP. Pozostałe rodziny to RAR, 7z, gzip (GZ, TGZ, SVGZ), bzip2 (BZ2, TBZ2, TBZ), XZ/TXZ i XAR (PKG, XAR, SAFARIEXTZ). |
| Multimedia | Rodzina `ftyp` (MP4, M4A, M4V, MOV, 3GP, HEIC, HEIF, AVIF, F4V), MP3 z ID3, RIFF (WAV, AVI, WebP). Program nie zawiera odtwarzacza audio ani wideo. |
| Dane i Windows | SQLite 3, binarny PLIST, EVTX, nagłówki rejestru REGF (DAT, HVE) i skróty LNK. [Zakres analizy Windows](ZAMKNIETE.md) opisuje brakujące parsery. |

**Ciekawe pliki** dobiera też pozycje według nazw i podwójnych rozszerzeń. Do kategorii tekstowej trafiają też MARKDOWN, MDOWN i RST. Lista obejmuje również XLSB, XLA, XLAM, PPA, PPAM, PUB, VSD, VSDX, ONE, MDB, ACCDB, ACCDE, MDF, LDF, DBF, SDB, SQLite2, DBX, MHT i MHTML. Dla tych rozszerzeń brak osobnych czytników formatu. Zależnie od zawartości można obejrzeć kontener, tekst lub bajty.

Pełny wykaz rozszerzeń sygnatur i kategorii nazw znajdziesz w [katalogu](KATALOG.md).

## Detektory skanu

W oknie skanowania zaznacz potrzebne detektory. Tabela obejmuje detektory standardowego skanu dysku. W CLI opcja `--no-<nazwa>` wyłącza wybraną pozycję, np. `--no-mysql`. Wyniki zależą od obecności odpowiednich ścieżek, tabel i rekordów w badanym woluminie.

| Obszar | Nazwy detektorów | Czego szukają |
|---|---|---|
| Typy plików | `signatures` | Niezgodności nagłówków i rozszerzeń. |
| Ślady ransomware | `ransomware` | Łączy wskazówki, takie jak nazwa i treść notatki z żądaniem okupu oraz nietypowe rozszerzenia pobliskich plików. Wynik nie dowodzi zaszyfrowania ani nie identyfikuje sprawcy. |
| Przeglądarki | `browsers`, `webstorage` | Historia i pobrania Safari, Chromium i Firefoksa. W profilach Chromium i aplikacjach Electron także Local Storage, Session Storage i IndexedDB w LevelDB. |
| Poczta | `mail` | Magazyny PST, OST, PAB, OLM, mbox i foldery EML, EMLX, MSG. Treść wiadomości program odczytuje na żądanie. |
| Logi usług WWW i Exchange | `iis`, `apache`, `nginx`, `exchange` | IIS W3C, Apache/NGINX access i error, Exchange Message Tracking, SMTP i HTTP Proxy. [Zakres i ograniczenia](ETAPY-SKANU.md#usługi-serwerowe). |
| MySQL i MariaDB | `mysql` | Pliki danych, konfiguracja, logi tekstowe i zdarzenia binlogów. [Przykład analizy](OBSLUGA.md#mysql-i-mariadb). |
| macOS, uruchamianie i instalacje | `launchd`, `btm`, `profiles`, `system` | LaunchAgents i LaunchDaemons, zadania w tle, ostatnie elementy SFL2/SFL3, profile MDM, historia instalacji, preferencje i dane Time Machine. |
| macOS, bezpieczeństwo | `quarantine`, `tcc`, `macho`, `keychain` | Pochodzenie pobrań, uprawnienia aplikacji, nagłówki i podpisy Mach-O oraz metadane pęku kluczy bez odczytu haseł. |
| macOS, aktywność | `knowledgec`, `biome`, `unifiedlog`, `fsevents` | Aktywność w KnowledgeC, strumienie SEGB v1/v2, dzienniki tracev3 i zmiany w systemie plików. |
| macOS, pliki | `dsstore`, `spotlight`, `trash`, `apfsmeta` | Wpisy .DS_Store, indeks Spotlight, pliki w Koszu i ich poprzednie lokalizacje, klony APFS, pliki rzadkie i firmlinki. |
| macOS, komunikacja | `messages`, `notes` | iMessage i SMS z chat.db, powiązania z załącznikami oraz notatki z NoteStore.sqlite. |
| Windows, NTFS | `mft`, `usnjrnl`, `logfile`, `ntfsindex` | Rekordy plików, dziennik zmian USN, operacje `$LogFile` i indeksy `$ObjId`, `$Reparse`, `$Quota`, `$Secure`. |
| Windows, aktywność | `winactivity` | [Prefetch, LNK, Jump Lists, Shimcache, Amcache, SRUM i sumy ruchu sieciowego](WINDOWS.md). |
| Windows, zdarzenia i Kosz | `evtx`, `recyclebin` | Zdarzenia EVTX, w tym odzyskane wpisy, oraz informacje o plikach przeniesionych do Kosza. |
| Windows, pamięć na dysku | `pagefile`, `minidump` | Ciągi tekstowe i nagłówki PE w plikach wymiany oraz zrzuty procesów MDMP. |
| Linux i macOS, dostęp | `authlog`, `shellhistory`, `cron` | Próby logowania, SSH, sudo, su, historia poleceń powłok i zadania cykliczne. |
| Linux i macOS, system | `syslog`, `journal`, `logins`, `packages` | Logi systemowe, dziennik systemd, utmp/wtmp/btmp i lastlog, operacje dpkg, APT, yum, DNF oraz install.log macOS. |

## Pozostałe narzędzia

| Zadanie | Narzędzia i wynik |
|---|---|
| Wykrywanie zagrożeń | YARA-X (`yara`) przeszukuje treść według reguł. ClamAV (`clamav`) wymaga biblioteki i bazy. Listy skrótów (`hashes`, opcja `--hashdb`) służą do porównań z IOC i NSRL. Sigma sprawdza obsługiwane reguły na artefaktach. ATT&CK opisuje powiązane techniki. [Instalacja reguł](INSTALL.md). |
| Analiza statyczna dokumentów | Dla plików do 32 MiB dostępne są wskaźniki i analiza akcji PDF. Zależnie od instalacji można użyć pdfid.py, pdf-parser.py, pdfdetach, oleid, olevba, mraptor, oledump.py i rtfobj. [Wymagania narzędzi](WYNIKI.md#ciekawe-pliki-i-złośliwe-pliki). |
| RAM i korelacja z dyskiem | Wyszukiwanie tekstu, wyrażeń regularnych i YARA, banery jądra, adresy URL, e-mail i IP, polecenia, nagłówki PE, ELF, Mach-O i REGF. Osobny detektor `binids` wiąże identyfikatory programów z RAM i dysku. Opcjonalna integracja z Volatility 3. |
| Wyszukiwanie i odzyskiwanie | Wyszukiwanie w nazwach i treści, indeks offline, eksport plików i skrótów. `recover` odzyskuje dostępne usunięte wpisy. `carve` wyszukuje JPEG, PNG, GIF, PDF i ZIP według sygnatur. Na NTFS można też szukać [znanego fragmentu tekstu lub kodu](SKAN.md#carving-przestrzeni-nieprzydzielonej) w nieprzydzielonych zakresach. |
| Przygotowanie materiału | Akwizycja dysku i plików, zrzut RAM na Linuksie, konwersja do RAW lub E01, udostępnienie obrazu tylko do odczytu przez `expose` z obsługą FUSE. |
| Praca w sprawie | [Oś czasu, panel incydentu i korelacje](WYNIKI.md), notatki, tagi, zakładki, opcjonalny lokalny asystent LLM, audyt oraz raporty HTML i PDF. [Wznawianie skanu](SKAN.md#wznawianie-skanu-dysku-i-pamięci) i [odtwarzanie wyników](WYNIKI.md#powrót-do-analizy) to oddzielne operacje. |

## Podstawa wykazu

Wykaz opracowano 19 grudnia 2026 r. na podstawie [czytników dysków](../src/analizator/imageio/__init__.py), [formatów RAM](../src/analizator/memory/formats.py), [rejestru podglądu](../src/analizator/preview/plugin.py), [sygnatur](../src/analizator/plugins/standard/signatures.py), [klasyfikacji dokumentów](../src/analizator/documents.py) i [listy detektorów](../src/analizator/commands_fs.py). Wyniki prób na konkretnych obrazach opisuje [walidacja](VALIDATION.md).

### EnCase L01 / Lx01 (dowód logiczny)

**Sprawa → Przeglądaj obraz** otwiera drzewo w trybie tylko do odczytu,
z podglądem szesnastkowym i sumami wybranego strumienia. Otwórz pierwszy
segment i zostaw kolejne segmenty w tym samym katalogu. Nie wybiera się
partycji: L01/Lx01 to kolekcja plików, a nie nośnik blokowy.

- `analizator logical-ewf ls SPRZET.Lx01` zwraca wpisy JSON z identyfikatorami liczbowymi.
- `analizator logical-ewf read SPRZET.Lx01 --entry 2.0 --offset 0 --length 4096`
  daje bajty wybranego zakresu w Base64 (do 512 KiB na żądanie).
- `analizator logical-ewf hash SPRZET.Lx01 --entry 2.0` liczy MD5, SHA-1
  i SHA-256 strumienia, nie fizycznego obrazu.

Wymaga `libewf-python` z dodatku `e01`. Dekoder działa w obowiązkowej
piaskownicy; nazwa pozycji jest etykietą, nie ścieżką na hoście. Węzeł
może mieć zarówno dzieci, jak i własny czytelny strumień. Jeśli biblioteka
nie umie odczytać danych węzła (np. metadanych folderu w Lx01), widok
oznacza to jawnie, bez podawania fikcyjnych sum. Limit to 256 segmentów,
100 000 pozycji i 64 poziomy drzewa. Szyfrowane warianty bez obsługi libewf
nie są otwierane. To osobny przegląd i odczyt, nie rejestracja do sprawy,
skan detektorami ani weryfikacja całego kontenera.

Walidacja: [fixture ewfprobe](https://github.com/abrignoni/ewfprobe/tree/d4d263dc060bf42424eaa5bfa376746bd4673f8b/tests/fixtures)
z obrazami EnCase L01 (Tracy) i Lx01 z EnCase Forensic Imager 7.10
(skompresowany i nieskompresowany). Dla Lx01 test porównuje rozmiary i
sumy wszystkich ośmiu plików z manifestem źródłowym; brak obsługi
strumieni metadanych folderu nie jest interpretowany jako utrata plików.
