# Analiza w jednorazowej VM (prototyp na Apple silicon)

**Status:** protokół, odczyt próbki, parser, kolejka i interfejs mają testy
programowe. Natywne budowanie programu Swift i pełny start gościa ARM64
wymagają próby na Macu. Nie traktuj tego wariantu jako zweryfikowanej ochrony
przed rzeczywistą złośliwą próbką przed tą próbą. Instalator Analizatora nie
instaluje ani nie pobiera obrazu gościa automatycznie.

## Pięć etapów

1. **Granica danych.** Jedna próbka do 128 MiB, magic + długość, zwrotnie jeden
   raport do 64 KiB. Raport ma ścisły schemat i SHA-256 zgodny z próbką.
   Do VM nie trafiają ścieżka dowodu na hoście, cały obraz ani klucz BitLockera.
2. **Gość.** Nie uruchamia plików. Niezależne procesy Landlock + seccomp
   sprawdzają typ i statyczne cechy PDF, sygnatury YARA i ClamAV. Praca
   bez dostępnej izolacji nie daje wyniku z danego silnika. Brak lub błąd
   silnika to odrębny stan, nie „brak trafień”.
3. **Maszyna.** Swift i Apple Virtualization.framework, tylko ARM64,
   bez urządzenia sieciowego, udostępniania katalogów, schowka lub
   graficznego pulpitu. Zamiast Virtio Socket prototyp używa jednego portu
   Virtio Console z połączeniem przez potoki. Dysk wzorcowy gościa tylko do
   odczytu, świeża instancja na każdy plik, limit czasu także w pomocniku.
4. **Pliki.** Menu kontekstowe „Analizuj plik w VM…”. Odczyt wskazanego pliku
   w dotychczasowym workerze obrazu (odczyt bez eksportu). Uruchomienie VM
   nie zamienia się w analizę próbki na hoście. Analiza statyczna archiwum
   rozpoznaje m.in. ZIP, TAR, RAR, 7z i formaty strumieniowe, jeśli parser
   gościa je obsługuje. Zagnieżdżenie do 2, maks. 64 wpisy, 32 MiB na wpis,
   128 MiB rozpakowanych danych. ClamAV ma odrębne limity własnego parsera.
   Zaszyfrowane, niedostępne i przekraczające limity części mogą być pominięte.
5. **ALERTS.** „Kolejka VM · ClamAV…” zbiera zapisane, nowe trafienia dla
   aktualnego obrazu i woluminu, również innych typów niż PDF. Wyniki typu
   przekroczenie limitu ClamAV nie są podejrzanymi plikami. Kolejka nie
   rusza sama; zaznaczone pozycje można uruchomić razem. Każda próbka
   jest weryfikowana SHA-256 z momentu trafienia. Starsze wpisy bez tej
   metryki wymagają ponownego skanu. Osobna zakładka **VM** pokazuje
   ostatnie 2000 prób w otwartej sprawie, również bez podłączonego obrazu.
   Prywatny plik `vm-history.db` przechowuje metadane, wyniki i stany, bez
   treści dokumentu, kluczy i danych z innych spraw. Dwuklik pokazuje raport
   z zakresem dowodu oraz stanem poszczególnych silników. Przerwanie nie
   zamienia się w „brak trafień”; przy nagłej utracie procesu niepotwierdzona
   próba pozostaje bez wyniku. Brak gotowej VM ani niespójny plik nie tworzy
   wpisu sugerującego przesłanie próbki.

## Przygotowanie zaufanego środowiska do testu

Na Macu z narzędziami deweloperskimi Apple, z katalogu repozytorium:
```sh
./tools/vm/build-macos.sh
```

W katalogu `~/Library/Application Support/analizator/vm-runtime` umieść
trzy pliki z **zaufanego gościa Linux ARM64**, zbudowane wcześniej, nie
z badanego obrazu: `vmlinuz`, pasujący `initrd.img` oraz `root.raw`.
To ma być obraz pojedynczego systemu plików z rootem montowanym z
`/dev/vda`, nie cały dysk z tablicą partycji. Jądro/initramfs potrzebują
obsługi virtio-blk, virtio-console i systemu plików root. Przekazywane
pliki oraz katalog nie mogą być dowiązaniami ani zapisywalne dla grupy/innych.

W obrazie wzorcowym przygotuj nieuprzywilejowanego użytkownika
`analizator-vm` z katalogiem domowym `/var/lib/analizator-vm` i grupę
o tej samej nazwie. Zainstaluj tę wersję kodu z Pythonem 3.15 w zaufanym
`/opt/analizator-vm`. Do opcjonalnych silników zainstaluj YARA-X i
libclamav oraz wstępnie przygotuj bazy jako ten użytkownik (poza sesją z
dowodem). Dodatkowe kodeki i libarchive zwiększają obsługę formatów.
`/dev/shm` musi być tmpfs; zapisy potrzebne podczas pracy gościa (`/run`,
`/tmp`, logi) kieruj do tmpfs, nie na dysk wzorcowy.

Zainstaluj pliki `tools/vm/analizator-vm.service` i
`tools/vm/70-analizator-vm.rules` odpowiednio w `/etc/systemd/system` i
`/etc/udev/rules.d` gościa, włącz usługę, wyłącz getty na `hvc0`.
Port należy do protokołu, nie do konsoli logowania ani komunikatów jądra.
Nie uruchamiaj usługi na hoście. Gość ma działać bez sieci po rozpoczęciu
analizy i nie aktualizować wtedy pakietów ani sygnatur.

Pierwsza próba tylko na znanym nieszkodliwym pliku z obrazu testowego:
```sh
analizator vm-scan-image obraz.raw --path /test.zip
```

Dla obrazu z tablicą partycji dodaj `--partition NUMER`. Z CLI można też
wybrać istniejącą sprawę: `--case /sciezka/sprawa.noindex`. Brak helpera,
brak plików gościa, niezgodne dane lub brak odpowiedzi mają dać błąd bez
awaryjnego uruchomienia analizy poza VM. Następnie sprawdź raport PDF z
URI, odmowę po zmianie oczekiwanej sumy oraz to, czy wybranie Anuluj
kończy pomocnika. Testuj też brak sieci i zapis w gościu tylko do RAM.
Ubuntu/Windows nie mają jeszcze własnych sterowników uruchamiania VM.
