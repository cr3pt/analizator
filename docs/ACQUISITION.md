# Akwizycja dysku, plików i pamięci

Wybierz metodę zależnie od materiału. Zapisuj wyniki na osobnym nośniku, w nowym pliku. Na macOS użyj katalogu sprawy z końcówką `.noindex`.

| Cel | Polecenie | Wynik |
|---|---|---|
| Kopia sektorowa | `acquire` | RAW lub segmenty E01 i metadane |
| Kopia wybranego drzewa plików | `collect` | TAR, manifest i metadane |
| Pamięć działającego hosta Linux | `acquire-memory` | LiME |

Jeśli masz już obraz lub zrzut, przejdź do [analizy](OBSLUGA.md).

## Kopia sektorowa

`analizator acquire ZRODLO --out OBRAZ.dd [--case DIR] [--no-verify] [--json]`
`analizator acquire ZRODLO --out OBRAZ.E01 --format e01 [--segment-size 1500] [--case-number ...] [--evidence-number ...] [--description ...] [--notes ...]`

## E01 (T-013b)
- Własny zapis EWF-E01 w czystym Pythonie (`imageio/ewf_writer.py`), bo koła libewf-python są zbudowane bez zlib i nie zapisują.
- Układ jak FTK Imager/EnCase 6: header x2 (zlib, wartości c/n/a/e/t/av/ov/m/u/p/r), volume/data, sectors/table/table2 (do 16375 chunków), error2 (złe sektory), hash (MD5), digest (MD5+SHA-1), done; segmenty .E01..E99, .EAA.. (domyślnie 1500 MiB).
- Chunki 32 KiB kompresowane zlib (poziom 1) albo zapisane bez kompresji z Adler-32, gdy kompresja nie pomaga.
- Weryfikacja: obraz czytany przez libewf (pyewf), porównanie MD5/SHA-1/SHA-256 mediów i zapisanego MD5. Testy dodatkowo uruchamiają `ewfverify` (ewf-tools), jeśli jest.
- E01 wymaga rozmiaru będącego wielokrotnością sektora (urządzenia zawsze to spełniają; dla plików użyj RAW).
- error2 zawiera co najwyżej 10 000 pierwszych złych sektorów (limit listy akwizycji); licznik w sidecar JSON jest pełny.

- Źródło otwierane tylko `O_RDONLY`. Program nigdy go nie montuje ani do niego nie pisze.
- MD5, SHA-1 i SHA-256 liczone w jednym przebiegu. Potem obraz jest czytany ponownie i hashe są porównywane (`verified`). Niezgodność daje kod wyjścia 3 i wpis audytu `acquire_mismatch`.
- Nieczytelne sektory (EIO, ENXIO, EINVAL):
  - są czytane ponownie pojedynczo;
  - jeśli nadal się nie da, wypełnia je zero;
  - trafiają do listy `bad_sectors` (do 10 000 numerów) i do licznika `bad_sector_count`.
- Inny błąd przerywa akwizycję. Częściowy plik dostaje nazwę `OBRAZ.dd.incomplete`.
- Obraz powstaje wyłącznie jako nowy plik (`xb`), z `fsync` i uprawnieniami `0400` na POSIX. Obok powstaje `OBRAZ.dd.json` z metadanymi: źródło, rozmiar, sektor, hashe, złe sektory, czasy, host i wersja.
- Linux:
  - program odmawia zapisu obrazu na urządzenie źródłowe lub jego partycję (sprawdza `/sys/dev/block`);
  - sprawdza `/proc/self/mountinfo` i ustawia `source_mounted`, z ostrzeżeniem, gdy źródło jest zamontowane.

## Linux: programowa blokada zapisu (przed podłączeniem dowodu)
1. Wyłącz automontowanie, np. `udisksctl`/GNOME: `gsettings set org.gnome.desktop.media-handling automount false`.
2. Po podłączeniu ustaw urządzenie i partycje tylko do odczytu: `blockdev --setro /dev/sdX` (oraz `/dev/sdX1`...) i sprawdź `blockdev --getro`.
3. Uruchom akwizycję: `analizator acquire /dev/sdX --out /mnt/dowody/sprawa1.dd --case /mnt/dowody/sprawa1.noindex`.
4. Wpisz model i numer seryjny (`lsblk -o NAME,MODEL,SERIAL,SIZE`) do notatek sprawy.

Sprzętowy blokator zapisu jest nadal zalecany. Blokada programowa jest tylko drugą warstwą.

## macOS: realne scenariusze
- **Dysk zewnętrzny:**
  - przed podłączeniem wyłącz automontowanie, np. narzędziem typu Disk Arbitrator albo sprzętowym blokatorem;
  - jeśli wolumeny się zamontowały, uruchom `diskutil unmountDisk /dev/diskN`, ale nie `eject`;
  - czytaj `/dev/rdiskN` (surowe urządzenie: szybsze, odczyt wyrównany do sektora).
- **Wymagane uprawnienia:** Dostęp zależy od uprawnień do urządzenia i ustawień prywatności macOS. W teście z własnym obrazem DMG odczyt nie wymagał podwyższania uprawnień.
- **Wewnętrzny SSD Maca z T2 lub Apple Silicon:**
  - dane są szyfrowane sprzętowo kluczem związanym z Secure Enclave;
  - fizyczny obraz chipów NAND jest bezużyteczny;
  - pełny obraz fizyczny wewnętrznego dysku z systemu działającego na tym Macu nie daje odszyfrowanych wolumenów, chyba że są odblokowane.
- **Możliwe drogi dla wewnętrznego dysku:**
  - Target Disk Mode (Intel z T2) albo „Share Disk” w recoveryOS (Apple Silicon). Dysk widziany na drugim Macu jako urządzenie sieciowe/USB po odblokowaniu hasłem użytkownika daje dostęp do odszyfrowanych danych na poziomie wolumenu;
  - obraz logiczny (pliki) z odblokowanego wolumenu: `analizator collect` (T-013d, niżej);
  - Apple Configurator: tylko przywracanie i DFU, nie akwizycja danych (DFU kasuje dysk!).
- **FileVault:** bez hasła lub klucza odzyskiwania dane wolumenu pozostają zaszyfrowane. Obraz kontenera nadal ma wartość (metadane, liczba wolumenów, snapshoty), a odblokowanie odbywa się później w analizatorze, tylko za zgodą lub na podstawie prawnej.

## Kontrola urządzenia na macOS

Przed utworzeniem obrazu program sprawdza urządzenie `/dev/rdiskN` lub `/dev/diskN` i jego geometrię. Rozmiar sektora i liczbę sektorów pobiera przez `DKIOCGETBLOCKSIZE` i `DKIOCGETBLOCKCOUNT`, a wynik porównuje z `diskutil info -plist`. Odczyty urządzenia są wyrównane do sektorów.

Przy kopiowaniu całego dysku kontrola obejmuje jego partycje. Dla fizycznego magazynu APFS program sprawdza także wolumeny powiązanego kontenera. Zamontowany wolumen, rozbieżność geometrii lub brak wymaganych danych przerywa operację. Program sam nie odmontowuje źródła. Kontrola dotyczy chwili rozpoczęcia akwizycji. Nie podłączaj ponownie wolumenów w trakcie odczytu.

**Walidacja na macOS 27.3** odbyła się na syntetycznym DMG HFS+ o rozmiarze 16 MiB podłączonym przez `hdiutil attach -readonly -nomount`. Kopia RAW miała identyczny SHA-256 i zero błędnych sektorów. Po zamontowaniu partycji tylko do odczytu program odmówił wykonania drugiej kopii przed utworzeniem pliku. Zależności APFS sprawdzono na symulowanych odpowiedziach plist. Test nie obejmował fizycznego urządzenia APFS.

## Pozostałe ograniczenia

- Test na prawdziwym urządzeniu: pętla `losetup --read-only` (Linux, root). Na sprzęcie z uszkodzonymi sektorami test nie był wykonywany; ścieżka złych sektorów jest testowana symulacją EIO.

## Akwizycja logiczna (T-013d)
`analizator collect KATALOG --out DOWOD.tar [--case DIR] [--json]`

- Wynik: tar w formacie PAX, `DOWOD.tar.manifest.jsonl` i `DOWOD.tar.json`, wszystkie z uprawnieniami `0400` na POSIX.
- Manifest ma jeden wiersz na wpis: ścieżka, tryb, uid i gid, rozmiar, czasy mtime/atime/ctime/btime (btime tylko tam, gdzie OS go podaje), MD5/SHA-1/SHA-256, nazwy i rozmiary xattr, cel dowiązania.
- Pliki są otwierane `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` oraz `O_NOATIME` (Linux, właściciel lub root), więc atime się nie zmienia. macOS nie ma `O_NOATIME`: czytanie z wolumenu zamontowanego do zapisu zmienia atime na źródle. Manifest zapisuje atime sprzed odczytu, a pliki przeczytane bez ochrony liczy pole `atime_unprotected` (sidecar, audyt `collect_done`, ostrzeżenie CLI). Na macOS przemontuj źródło tylko do odczytu (`sudo mount -u -r /Volumes/X`) albo zbieraj ze snapshotu. Dowiązania są zapisywane jako dowiązania. FIFO, gniazda i urządzenia trafiają tylko do manifestu i nigdy nie są otwierane.
- Wartości xattr są zapisywane jako rekordy `SCHILY.xattr.*`, w tym `com.apple.quarantine` i `kMDItemWhereFroms` na macOS.
- Wynik nie może trafić do katalogu źródłowego.
- Błąd pojedynczego wpisu (np. brak dostępu) jest zapisywany w manifeście i akwizycja trwa dalej.
- Błąd w trakcie zapisu danych pliku przerywa całość, a pliki wyniku dostają końcówkę `.incomplete`.
- Ograniczenia:
  - resource forks (`..namedfork/rsrc`) nie są jeszcze kopiowane, a ich obecność widać w xattr `com.apple.ResourceFork`;
  - plik, który urośnie w trakcie, jest obcięty do rozmiaru z chwili `lstat`;
  - źródło powinno być zamontowane tylko do odczytu.


## Pamięć działającego systemu

`acquire-memory` obsługuje Linux z dostępem do `/proc/kcore` i zakresów RAM w `/proc/iomem`.
Polecenie nie obsługuje akwizycji na macOS ani Windows. Gotowe zrzuty można analizować również na tych systemach.

```bash
analizator acquire-memory --out /mnt/dowody/host.lime --case /mnt/dowody/host.noindex --json
analizator memory info /mnt/dowody/host.lime
```

Pamięć zmienia się podczas odczytu. Program wypełnia nieczytelne strony zerami.
Zachowaj podsumowanie i odnotuj braki przed interpretacją wyników.
