# Akwizycja (T-013)

`analizator acquire ZRODLO --out OBRAZ.dd [--case DIR] [--no-verify] [--json]`

- Źródło otwierane tylko `O_RDONLY`. Program nigdy go nie montuje ani do niego nie pisze.
- MD5, SHA-1 i SHA-256 liczone w jednym przebiegu. Potem obraz jest czytany ponownie i hashe są porównywane (`verified`). Niezgodność daje kod wyjścia 3 i wpis audytu `acquire_mismatch`.
- Nieczytelne sektory (EIO, ENXIO, EINVAL):
  - są czytane ponownie pojedynczo;
  - jeśli nadal się nie da, wypełnia je zero;
  - trafiają do listy `bad_sectors` (do 10 000 numerów) i do licznika `bad_sector_count`.
- Inny błąd przerywa akwizycję. Częściowy plik dostaje nazwę `OBRAZ.dd.incomplete`.
- Obraz powstaje wyłącznie jako nowy plik (`xb`), z `fsync` i uprawnieniami 0444. Obok powstaje `OBRAZ.dd.json` z metadanymi: źródło, rozmiar, sektor, hashe, złe sektory, czasy, host i wersja.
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
- **Wymagane uprawnienia:** Terminal potrzebuje Full Disk Access (TCC), a odczyt `/dev/rdisk*` wymaga `sudo`. SIP nie blokuje odczytu dysku zewnętrznego.
- **Wewnętrzny SSD Maca z T2 lub Apple Silicon:**
  - dane są szyfrowane sprzętowo kluczem związanym z Secure Enclave;
  - fizyczny obraz chipów NAND jest bezużyteczny;
  - pełny obraz fizyczny wewnętrznego dysku z systemu działającego na tym Macu nie daje odszyfrowanych wolumenów, chyba że są odblokowane.
- **Możliwe drogi dla wewnętrznego dysku:**
  - Target Disk Mode (Intel z T2) albo „Share Disk” w recoveryOS (Apple Silicon). Dysk widziany na drugim Macu jako urządzenie sieciowe/USB po odblokowaniu hasłem użytkownika daje dostęp do odszyfrowanych danych na poziomie wolumenu;
  - obraz logiczny (pliki) z odblokowanego wolumenu: `analizator` w przyszłym zadaniu T-013d; do tego czasu np. `ditto`/`asr` na nośnik dowodowy z pełnym logiem;
  - Apple Configurator: tylko przywracanie i DFU, nie akwizycja danych (DFU kasuje dysk!).
- **FileVault:** bez hasła lub klucza odzyskiwania dane wolumenu pozostają zaszyfrowane. Obraz kontenera nadal ma wartość (metadane, liczba wolumenów, snapshoty), a odblokowanie odbywa się później w analizatorze, tylko za zgodą lub na podstawie prawnej.

## Ograniczenia T-013a
- Wyjście tylko RAW. E01 (libewf zapis) to T-013b.
- Na macOS rozmiar urządzenia pochodzi z `lseek(SEEK_END)`. Wyrównanie do sektora, `diskutil info` i odmowa przy zamontowanych wolumenach to T-013c.
- Test na prawdziwym urządzeniu: pętla `losetup --read-only` (Linux, root). Na sprzęcie z uszkodzonymi sektorami test nie był wykonywany; ścieżka złych sektorów jest testowana symulacją EIO.
