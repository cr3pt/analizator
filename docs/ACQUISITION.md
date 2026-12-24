# Akwizycja dysku, plików i pamięci

Wybierz metodę zależnie od materiału. Zapisuj wyniki na osobnym nośniku, w nowym pliku. Na macOS użyj katalogu sprawy z końcówką `.noindex`.

| Cel | Polecenie | Wynik |
|---|---|---|
| Kopia sektorowa | `acquire` | RAW lub segmenty E01 i metadane |
| Kopia wybranego drzewa plików | `collect` | TAR, manifest i metadane |
| Pamięć działającego hosta Linux | `acquire-memory` | LiME |

Jeśli masz już obraz lub zrzut, przejdź do [analizy](OBSLUGA.md).

## Kolejność zabezpieczenia fizycznego hosta

**Najpierw wykonaj i zweryfikuj obrazy wszystkich dysków objętych sprawą, następnie zrzut RAM.**
To kolejność przyjęta w tym projekcie. Nie wyłączaj ani nie restartuj badanego hosta przed zrzutem RAM.
Gdy obrazowanie wymaga wyłączenia, odmontowania działającego systemu lub grozi utratą danych ulotnych,
udokumentuj przyczynę zmiany kolejności i zabezpiecz RAM wcześniej. W szczególności nie uruchamiaj
systemu z innego nośnika przed zabezpieczeniem potrzebnej pamięci. Zobacz
[SWGDE, akwizycja na żywo i ulotność danych](https://swgde.org/wp-content/uploads/2025/09/2025-08-05-Best-Practices-for-Computer-Forensic-Acquisitions-17-F-002-2.1.pdf).

## Tryb dowodowy CLI

Przed użyciem na materiale sprawy zwaliduj narzędzie i konfigurację na nośnikach testowych.
Zapewnij podstawę prawną, wyłącz automontowanie na stacji badawczej, podłącz źródło przez sprawdzony
blokator zapisu i porównaj etykiety, numery seryjne, pojemności i zakresy z protokołem.
Użyj zaufanej stacji i przygotowanego, chronionego przed dostępem osób trzecich magazynu.
Identyfikator USB może dotyczyć mostka. Sprawdź również fizycznie, czy urządzenie jest zewnętrzne.

W przykładzie Bash zastąp wszystkie wartości danymi sprawy. W polu procedury wpisz również
kolejność, odniesienia do wykonanych obrazów, identyfikator blokatora lub uzasadnienie odstępstwa.
Każdy wiersz z poleceniem tworzy **tylko plan**. Wybierz właściwy wariant.

```bash
dane=(--directory /mnt/dowody --case-number K17 --evidence-number D1 --examiner "Jan Kowalski" --authority "Zlecenie 17" --location "Pracownia 2" --procedure "SOP 4, blokator B7, protokół P17")
analizator evidence image "${dane[@]}" --source /dev/sdb
analizator evidence image "${dane[@]}" --source /dev/sdb1 --source /dev/sdb3
analizator evidence clone "${dane[@]}" --source /dev/sdb --target /dev/sdc
analizator evidence clone "${dane[@]}" --source /dev/sdb1 --target /dev/sdc2 --source /dev/sdb3 --target /dev/sdc4
analizator evidence ram "${dane[@]}"
```

Porównaj plan z nośnikami. Aby wykonać operację, powtórz dokładnie wybrane polecenie z opcją
`--execute SKROT_PLANU`. Zmiana planu wymaga ponownego potwierdzenia. Katalog UUID zawiera
dziennik, a przy obrazowaniu także osobny RAW `.dd` dla każdego źródła.

- Linux, bezpośrednio widoczne urządzenia sd, NVMe i MMC z identyfikatorem i obsługą diskseq.
  Magazyn wyników musi leżeć na innym dysku z ext4 lub XFS. RAID, LVM, urządzenia wirtualne
  i niejednoznaczne topologie nie są obsługiwane. Wymagana blokada RO widoczna w systemie.
  Nie używaj zamontowanych źródeł ani celów, również w innych przestrzeniach montowań.
- **Klonowanie nadpisuje cel.** Program wymaga uprzednio wyzerowanych celów i jednakowych
  rozmiarów sektorów logicznych. Cały dysk trafia na inny dysk o co najmniej tej samej
  pojemności. Partycje są parowane według kolejności, każda z większą partycją na innym dysku.
  Kopiowany jest zakres od bajtu 0 do rozmiaru źródła. Nadmiar pozostaje zerowy.
  Program nie koryguje GPT ani nie rozszerza systemu plików. Wyłącz automontowanie również po klonowaniu.
- Błąd zatrzymuje serię. Zapisane wcześniej cele pozostają zmienione. Odizoluj niepełny klon.
  Brak końcowego wpisu `complete` oznacza niepotwierdzoną serię. Nie usuwaj plików częściowych.
  SHA-256 strumienia jest porównywany z ponownym odczytem celu i źródła. Odczyt może korzystać
  z pamięci podręcznej. Wykonaj niezależną kontrolę na stacji odczytowej po ponownym podłączeniu.

### Obrazy RAW w Windows i macOS

Polecenia poniżej pokazują plan. Powtórz wybrany wariant z `--execute SKROT_PLANU` po
sprawdzeniu identyfikatorów. Cały dysk daje jeden plik, każda wybrana partycja osobny
plik `.dd`. Do odczytu służy wyłącznie uchwyt otwarty bez prawa zapisu. Program porównuje
SHA-256 strumienia, zapisanego pliku i ponownie odczytanego źródła. Nie zmienia stanu
dysku, nie odmontowuje wolumenów i nie obsługuje klonowania na surowe cele na tych systemach.

**Windows, PowerShell z uprawnieniami administratora.** Podłącz nośnik dowodowy przez blokator.
Użyj dysku fizycznego offline, oznaczonego przez Windows jako tylko do odczytu.
Wskaż katalog główny oddzielnego dysku USB NTFS. Numer po dwukropku to numer partycji
z Get-Partition. Jeśli Windows nie udostępnia geometrii partycji offline, wybierz cały
dysk i analizuj partycje z obrazu. Nie włączaj zapisu na źródle.

```powershell
$dane = @('--directory','E:\','--case-number','K17','--evidence-number','D1','--examiner','Jan Kowalski','--authority','Zlecenie 17','--location','Pracownia 2','--procedure','SOP 4, blokator B7')
analizator evidence image @dane --source '\\.\PhysicalDrive2'
analizator evidence image @dane --source '\\.\PhysicalDrive2:1' --source '\\.\PhysicalDrive2:3'
```

**macOS.** Wskaż fizyczny dysk chroniony przed zapisem lub jego odmontowane partycje.
Powiązane wolumeny APFS muszą być odmontowane. Katalog docelowy z końcówką
`.noindex` przygotuj bezpośrednio w katalogu głównym oddzielnego zewnętrznego wolumenu
HFS+ lub APFS z jednym magazynem fizycznym. Potwierdź numer seryjny w protokole,
ponieważ ścieżka sprzętowa i UUID mogą nie identyfikować jednoznacznie egzemplarza dysku.

```bash
dane=(--directory /Volumes/Dowody/K17.noindex --case-number K17 --evidence-number D1 --examiner "Jan Kowalski" --authority "Zlecenie 17" --location "Pracownia 2" --procedure "SOP 4, blokator B7")
analizator evidence image "${dane[@]}" --source /dev/rdisk4
analizator evidence image "${dane[@]}" --source /dev/rdisk4s1 --source /dev/rdisk4s3
```

Obraz obejmuje sektory widoczne dla systemu. Nie gwarantuje odszyfrowania FileVault ani
BitLockera. Ten tryb nie wykonuje migawki pracującego dysku systemowego. Jeśli konieczne
jest wyłączenie badanego komputera, uwzględnij wcześniej ryzyko utraty RAM i kluczy.
Testy automatyczne korzystają z symulowanych odpowiedzi systemów i syntetycznych nośników.
Przed użyciem procesowym sprawdź odczyt na docelowym sprzęcie i porównaj ze znanym wzorcem.

### RAM fizycznego hosta

- Linux wymaga odsłoniętych zakresów System RAM, dostępu do /proc/kcore i osobnego dysku USB
  z ext4 lub XFS. Plik LiME zawiera zakresy z /proc/iomem. Luki wykryte przez program są
  wypełniane zerami i wykazane w dzienniku. W trybie dowodowym plik otrzymuje wtedy końcówkę
  `.incomplete`, a program zwraca kod 3. Starsze `acquire-memory` też wymaga USB i zwraca 3 przy lukach.
- Windows wymaga uprawnień administratora, osobnego dysku USB NTFS oraz zatwierdzonego
  [WinPmem mini](https://github.com/Velocidex/WinPmem) z kompatybilnym podpisanym sterownikiem.
  Zweryfikuj wydanie i podpis sterownika w laboratorium, użyj pliku z zaufanego nośnika
  tylko do odczytu i skrótu z niezależnego rejestru. Analizator nie pobiera sterowników.
  Podaj katalog główny dysku. Zapewnij zapas miejsca na przerwy w adresacji fizycznej.

```powershell
analizator evidence ram --directory 'E:\' --winpmem 'F:\winpmem_mini_x64.exe' --tool-sha256 SKROT_Z_REJESTRU --case-number K17 --evidence-number R1 --examiner "Jan Kowalski" --authority "Zlecenie 17" --location "Pracownia 2" --procedure "Po obrazach D1 i D2, protokół P17"
```

Po potwierdzeniu planu narzędzie zapisuje RAW. Sprawdź `winpmem.log`, komunikaty sterownika i
zakresy przed interpretacją. Dwa odczyty pliku kontrolują stabilność zapisu. Pokrycie pamięci
pozostaje oznaczone jako nieznane. Uruchomienie narzędzia i sterownika pozostawia ślady na hoście.

- macOS na Apple Silicon nie ma tu zwalidowanego dostawcy pełnej pamięci fizycznej.
  Program odmawia akwizycji RAM. Nie obniżaj zabezpieczeń i nie restartuj hosta w celu
  instalacji rozszerzenia. Zobacz [zalecenia SWGDE dla macOS](https://www.swgde.org/documents/published-complete-listing/23-f-005-swgde-best-practices-apple-macos-forensic-acquisition/).

Pamięć jest odczytywana w czasie. Procesy, jądro i samo narzędzie zmieniają jej stan.
Brak zgłoszonych błędów nie dowodzi kompletności ani jednoczesności odczytu.

### Kontrola i przekazanie

1. Zapisz SHA-256 ostatniego wpisu wyświetlony po operacji w oddzielnym podpisanym protokole.
   To inna wartość niż potwierdzenie planu. Bez zewnętrznego punktu odniesienia dziennik można przepisać.
2. Uruchom `analizator evidence-verify KATALOG_UUID --expect SKROT_OSTATNIEGO_WPISU`.
   Polecenie sprawdza łańcuch wpisów i pliki. Klon fizyczny zweryfikuj osobno przez odczyt
   dokładnie tylu bajtów, ile wskazuje pole size wpisu verified, i porównanie SHA-256.
3. Zabezpiecz oryginał, kopię wzorcową, dziennik i raporty. Pracuj na kopii roboczej.
   Odnotuj stan zegara, czas UTC, osoby obecne, błędy, odstępstwa, wersje i sumy narzędzi.
   Przy każdym przekazaniu wpisz w protokole identyfikator dowodu, datę, przekazującego,
   przyjmującego, cel, miejsce, numery plomb, wynik kontroli i podpisy.
   Dziennik techniczny nie zastępuje wymaganego protokołu, podpisów ani oceny sądu.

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
  Do ewidencji sprawy trafia tylko wynik `verification_status=verified`. Wyniki `mismatch` i `unverified` zachowują plik, manifest i osobny wpis audytu bez automatycznej rejestracji.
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
W Windows użyj opisanego powyżej trybu `evidence ram`. Na macOS akwizycja RAM jest niedostępna. Gotowe zrzuty można analizować również na tych systemach.

```bash
analizator acquire-memory --out /mnt/dowody/host.lime --case /mnt/dowody/host.noindex --json
analizator memory info /mnt/dowody/host.lime
```

Pamięć zmienia się podczas odczytu. Program wypełnia nieczytelne strony zerami.
Zachowaj podsumowanie i odnotuj braki przed interpretacją wyników.

## Przerwana akwizycja

Jeśli kopiowanie zostanie przerwane, zapisane fragmenty dostają końcówkę
`.incomplete`. Kolejna przerwana próba pod tą samą nazwą nie nadpisuje starych
fragmentów (np. `obraz.dd.1.incomplete`). Przerwanie obsłużone jako Ctrl+C podczas
akwizycji trafia do audytu jako `acquire_interrupted`. Po wymuszonym zakończeniu
procesu lub utracie zasilania może pozostać plik pod pierwotną nazwą bez wpisu końcowego.
Nie traktuj takiego pliku jako zweryfikowanego. `evidence-status` wymaga pasującego
wpisu końcowego, a nie samej obecności pliku lub skrótu.

## Przegląd stanu dowodów w zapisanej sprawie

Po ponownym otwarciu sprawy GUI oznacza niedostępną zapisaną ścieżkę wybranego
dowodu. Zachowane wyniki i Indeks sprawy pozostają dostępne. W panelu **Sprawa**
otwórz **Lokalizacje dowodów… → Sprawdź zapisane ścieżki**, aby sprawdzić także
pozostałe pozycje, w tym zrzuty pamięci. To kontrola metadanych. Nie wyszukuje
przeniesionego pliku ani nie podstawia pliku o tej samej nazwie.

```sh
analizator evidence-status --case sprawa.noindex --json
analizator evidence-status --case sprawa.noindex --check-paths
```

Polecenie odczytuje bazę i audyt bez migracji i bez dopisywania wpisów. Rozdziela
dowody zarejestrowane w bazie od wyników akwizycji widocznych tylko w audycie,
w tym jawnego braku weryfikacji i niezgodności. Zapisany skrót sam nie jest
potwierdzeniem weryfikacji. Status `verified_at_acquisition` oznacza udokumentowany
historyczny odczyt kontrolny; powiązanie z pozycją w bazie wymaga jednoznacznej
zgodności ścieżki, formatu, rozmiaru i SHA-256. Przy niespójnym audycie polecenie
nie przypisuje statusów z audytu i zwraca błąd integralności.

Niezależnie od weryfikacji kopii, `read_status` opisuje historyczny odczyt źródła:
`full_read_at_acquisition` (nie odnotowano zastąpień), `zero_filled_at_acquisition`
(zastąpiono sektory zerami) albo `unknown`. Zgodne skróty kopii **nie potwierdzają
odczytu zastąpionych bajtów**. JSON zachowuje liczbę zastąpionych sektorów oraz, gdy
audyt podaje pozycje, `sector_size` i pary `zero_filled_ranges` (numer pierwszego
sektora liczony od zera, liczba sektorów). `ranges_complete: false` oznacza częściową
listę (limit 10 000 pozycji akwizycji); `null` oznacza brak wiarygodnej listy.
W RAW ostatni sektor może mieć mniej niż `sector_size` bajtów. W starszych sprawach
może być znana tylko liczba. Polecenie nie odczytuje zewnętrznych map błędów
i nie wnioskuje o zastąpieniach z samych zer w pliku.

Opcja `--check-paths` sprawdza metadane zapisanych bezwzględnych ścieżek, więc używaj
jej tylko w zaufanej sprawie. Ścieżki względne, sieciowe UNC, dowiązania końcowe
i specjalne pliki nie są potwierdzane. `path_present` nie oznacza, że plik ma ten
sam skrót lub że dostępne są wszystkie segmenty. Polecenie nie otwiera zawartości
dowodu ani samo nie wykonuje ponownej weryfikacji.

Pole `digest_scope` określa, jakie bajty opisuje SHA-256, również przy jednym
wyniku. `logical_media` obejmuje odczytany lub zapisany strumień nośnika, nie
kompresję ani nagłówki E01. W akwizycji i konwersji jest to skrót strumienia
przekazanego do zapisu; zgodność odczytu jest osobnym wynikiem. `physical_segments`
dla AD1 obejmuje fizyczne bajty zestawu segmentów, a nie skrót logiczny FTK.
`memory_file` obejmuje plik zrzutu, nie zrekonstruowaną przestrzeń adresową.
Niepotwierdzone pochodzenie istniejącej sumy ma wartość `unknown`, brak sumy
ma wartość `null`. W rozpakowaniu `archive_digest_scope=container_file` oznacza
bajty pliku archiwum, a `file_digest_scope=output_file` odnosi się do każdej sumy
zapisanych plików w `files`. Polecenia nie zmieniają sposobu liczenia skrótów.
