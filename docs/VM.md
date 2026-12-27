# Analiza w jednorazowej VM (prototyp na Apple silicon)

**Status:** protokół, odczyt próbki, parser, kolejka i interfejs mają testy
programowe. Natywna instalacja i pełny start gościa ARM64 wymagają próby na
Macu. Nie używaj tej wersji jako zweryfikowanej ochrony dla złośliwych próbek
przed natywną próbą. Budowa gościa jest osobnym krokiem, włączanym jawnie.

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

## Instalacja od zera

Na Macu z Apple silicon potrzebujesz uruchomionego **lokalnego Docker Desktop
lub domyślnej Colimy**, Buildx, Git, Apple Command Line Tools i co najmniej 12 GiB wolnego miejsca. Docker służy
**tylko do zbudowania obrazu**, nie dostaje zrzutu dysku ani próbek. Skrypt
odrzuca zdalny builder. Nie instaluje Dockera i nie prosi o sudo.

Z czystego, zaufanego checkoutu:
```sh
./install.sh --with-vm --no-rules
```

Jeśli Analizator i uv są już zainstalowane, wystarczy:
```sh
./tools/vm/setup-macos.sh
```

Skrypt sam bierze tylko pliki z zatwierdzonego HEAD, buduje Debian ARM64
z przypiętego oficjalnego obrazu Pythona 3.15, instaluje jądro i podpisane
pakiety Debiana, a wybrane koła Pythona sprawdza według hashy z `uv.lock`.
Kompiluje przypięty YARA Forge Core i pobiera sygnatury przez oficjalny
FreshClam. Generuje system plików ext4 bez montowania na hoście oraz manifest
SHA-256 i listy wersji. Pakiety Debiana i sygnatury ClamAV są aktualizowane
na etapie budowy, więc dwie budowy w różne dni nie muszą dać identycznych bajtów.

Następnie skrypt buduje i podpisuje pomocnika Swift, uruchamia jednorazową VM
z nieszkodliwym PDF-em i wymaga prawdziwego wyniku od wszystkich trzech silników.
Dopiero po tym atomowo przełącza aktywną generację. Błąd zachowuje poprzednią
wersję, jeśli była. Kolejne uruchomienie skryptu odświeża gościa; nie ma pobierania
baz przy zwykłym skanie. Poprzednie generacje pozostają na dysku, aby nie
przerywać analiz uruchomionych przed aktualizacją.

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
