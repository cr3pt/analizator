# Analiza w jednorazowej VM (prototyp na macOS, Ubuntu i Windows)

**Status:** protokół, odczyt próbki, parser, kolejka i interfejs mają testy
programowe. Pełny start gościa wymaga oddzielnej próby natywnej na każdym
z trzech systemów. Nie używaj tej wersji jako zweryfikowanej ochrony dla złośliwych próbek
przed natywną próbą. Budowa gościa jest osobnym krokiem, włączanym jawnie.

## Pięć etapów

1. **Granica danych.** Jedna próbka do 128 MiB, magic + długość, zwrotnie jeden
   raport do 64 KiB. Raport ma ścisły schemat i SHA-256 zgodny z próbką.
   Do VM nie trafiają ścieżka dowodu na hoście, cały obraz ani klucz BitLockera.
2. **Gość.** Nie uruchamia plików. Niezależne procesy Landlock + seccomp
   sprawdzają typ i statyczne cechy PDF, sygnatury YARA i ClamAV. Praca
   bez dostępnej izolacji nie daje wyniku z danego silnika. Brak lub błąd
   silnika to odrębny stan, nie „brak trafień”.
3. **Maszyna.** Apple Virtualization.framework na macOS ARM64, QEMU/KVM
   na Ubuntu 64-bit i QEMU/WHPX na Windows Pro, Enterprise lub Education,
   bez urządzenia sieciowego, udostępniania katalogów, schowka lub
   graficznego pulpitu. Zamiast Virtio Socket prototyp używa jednego portu
   Virtio Console z połączeniem przez potoki. Dysk wzorcowy gościa tylko do
   odczytu. Każdy plik dostaje świeżą instancję. Po przerwaniu zamykamy
   hypervisor: na Ubuntu proces jest związany z rodzicem, na Windows z
   Job Object zamykanym po zakończeniu nadzorcy, na macOS przez launcher Swift.
4. **Pliki.** Menu kontekstowe „Analizuj plik w VM…”. Odczyt wskazanego pliku
   w dotychczasowym workerze obrazu (odczyt bez eksportu). Uruchomienie VM
   nie zamienia się w analizę próbki na hoście. Analiza statyczna archiwum
   rozpoznaje m.in. ZIP, TAR, RAR, 7z i formaty strumieniowe, jeśli parser
   gościa je obsługuje. Zagnieżdżenie do 2, maks. 64 wpisy, 32 MiB na wpis,
   128 MiB rozpakowanych danych. Wpisy są odczytywane do pamięci w gościu.
   ClamAV analizuje archiwum jako osobny obiekt i dostaje także każdy dostępny,
   niepusty wpis z tej ograniczonej listy osobno. Ma własne limity parsera.
   Zaszyfrowane, niedostępne i przekraczające limity części mogą być pominięte.
   Tabela **Zawartość archiwum** podaje kolejność, nazwę wpisu, rozmiar, wynik
   każdego silnika i SHA-256 bajtów wpisu po dekompresji (menu **Kopiuj SHA-256**).
   Jeśli nie odczytano wszystkich bajtów, skrótu nie ma; brak wpisu w raporcie
   silnika lub wynik częściowy nie jest oznaczany jako „sprawdzono”.
   W kolumnie **Statyczna** odróżniamy analizę treści od samego odczytu
   i obliczenia SHA-256, rozpoznania nagłówka PE/ELF oraz pominięcia wpisu.
   „Odczytano · brak analizy treści” nie oznacza braku trafień YARA lub ClamAV.
   W obu trybach analizy archiwów CMD/BAT mają ograniczoną analizę tekstową:
   raport podaje numer linii i fragment pasującego polecenia. Nie jest to
   interpreter CMD. Dla LNK raport pokazuje cel z zapisanych pól i argumenty,
   o ile dało się je odczytać; celu nie otwieramy ani nie próbujemy rozwiązać.
   Wpisy PS1 i jawne polecenia PowerShell przekazane przez CMD/BAT są
   dodatkowo sprawdzane pod kątem żądań sieciowych i pobierania (m.in.
   Invoke-WebRequest, BITS i metody DownloadFile/DownloadString).
   Raport podaje numer linii i, jeśli rozpoznano adres zapisany w tym
   poleceniu, pokazuje go bez danych logowania, zapytania i fragmentu.
   Nie pobiera zasobów, nie rozwija zmiennych i nie wykonuje skryptu.
   Analiza statyczna zgłasza też żądanie obejścia zasad wykonywania w
   jawnym wywołaniu PowerShell. Osobno wyróżnia przypadek, w którym
   uruchomienie żąda również ukrytego okna i polecenia w wierszu wywołania.
   Sprawdza opcje programu przed treścią polecenia lub ścieżką skryptu;
   komentarze i cytowany tekst nie są wywołaniami. Dotyczy też LNK, gdy
   zapisany cel wskazuje na PowerShell. To wskazówki, nie werdykt.
   Podejrzana nazwa pozostaje osobnym trafieniem.
   Starsze wyniki mogą nie mieć tabeli albo rozróżnienia pokrycia.
   Do nowej analizy archiwum zaktualizuj obraz VM, a nie tylko aplikację na hoście.
   W otwartej sprawie „Sprawdź dokumenty i skrypty w tym archiwum (VM)…”
   pojawia się dla plików TAR, GZ/TGZ, ZIP, 7z, RAR i ARJ, również
   w wynikach z pasującą sygnaturą i mylącym rozszerzeniem.
   Program ponownie potwierdza nagłówek przed przesłaniem. W gościu sprawdzane są
   PDF, DOC/DOCX, RTF, XLS/XLSX, PPT/PPTX i PS1, m.in. makra i osadzone
   obiekty, zewnętrzne powiązania oraz ślady poleceń PowerShell.
   Próbki nie są uruchamiane ani eksportowane. W ARJ inspekcja
   statyczna obsługuje wpisy bez kompresji; skompresowane wpisy dają
   wynik częściowy, a cały ARJ trafia też do ClamAV. Dla strumienia GZ
   skrypt PS1 wymaga nazwy zapisanej w nagłówku GZip. Funkcja wymaga nowej
   generacji VM: starszy obraz nie przyjmie tego trybu.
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

Krok VM jest **domyślny** na obsługiwanych systemach. Jeżeli nie ma
wymaganych narzędzi albo test nie przejdzie, zwykła instalacja programu
zgłasza ostrzeżenie i nie aktywuje VM. Opcja analizy w VM nie ma
zastępstwa na hoście. Odświeżenie tego samego zatwierdzonego obrazu
sprawdza jego manifest i nie uruchamia kolejnej budowy bez potrzeby.

| System hosta | Wymagania odseparowanej VM | Instalator |
|---|---|---|
| macOS na Apple silicon | Apple Command Line Tools; lokalny [OrbStack](https://docs.orbstack.dev/quick-start) (zalecany), Docker Desktop lub domyślna Colima | `./install.sh --no-rules` |
| Ubuntu 64-bit (x86-64/ARM64) | Natywny QEMU z właściwym `qemu-system-*`; konto z dostępem do `/dev/kvm`; lokalny Linux Docker | `./install.sh --no-rules` |
| Windows 64-bit Pro, Enterprise, Education | Włączona **Windows Hypervisor Platform**; natywny QEMU w Program Files; Docker Desktop z kontenerami Linux. Na ARM64 wymagany Windows 11 24H2 z aktualizacjami obsługującymi WHPX i binarny QEMU ARM64. | `.\install.ps1 -NoRules` |

Jeśli OrbStack zwraca brak gniazda lub połączenia, otwórz aplikację OrbStack
(lub wykonaj `orb start`), a potem sprawdź `docker --context orbstack info`.
Nie trzeba zmieniać kontekstu globalnie: do jednego uruchomienia instalacji
można podać `DOCKER_CONTEXT=orbstack ./tools/vm/setup-native.sh`.

Wszędzie potrzebny jest Git, Buildx i min. 12 GiB wolnego miejsca.
Docker służy wyłącznie do **budowy**, nie dostaje analizowanych próbek.
Instalator nie instaluje Dockera i nie zmienia funkcji systemu (WHPX,
uprawnień KVM). Windows Home i Mac Intel nie mają tego kroku. Wymuś
udaną instalację VM: `--with-vm` lub `-WithVm`. Pomiń ją:
`--without-vm` lub `-WithoutVm`. `--no-rules` / `-NoRules` pomija
tylko bazy hosta; VM przygotowuje własne.

Jeśli Analizator jest już zainstalowany, na macOS/Ubuntu użyj
`./tools/vm/setup-native.sh`; na Windows:
```powershell
uv run --no-project --python 3.15.3 python -I tools/vm/setup-native.py
```

Skrypt sam bierze tylko pliki z zatwierdzonego HEAD, buduje Debian w architekturze hosta
z przypiętego oficjalnego obrazu Pythona 3.15, instaluje jądro i podpisane
pakiety Debiana, a wybrane koła Pythona sprawdza według hashy z `uv.lock`.
Kompiluje przypięty YARA Forge Core i pobiera sygnatury przez oficjalny
FreshClam. Generuje system plików ext4 bez montowania na hoście oraz manifest
SHA-256 i listy wersji. Pakiety Debiana i sygnatury ClamAV są aktualizowane
na etapie budowy, więc dwie budowy w różne dni nie muszą dać identycznych bajtów.

Na Macu skrypt buduje i podpisuje pomocnika Swift; na Ubuntu i Windows
używa systemowego QEMU. Następnie uruchamia jednorazową VM
z nieszkodliwym PDF-em i wymaga prawdziwego wyniku od wszystkich trzech silników.
Po komunikacie `codesign` instalator pokazuje nazwę każdej próby.
Jeśli czeka dłużej, co 15 sekund wypisuje czas oczekiwania. To nie jest
pomiar postępu gościa. Każde uruchomienie testowe czeka na odpowiedź do
260 s; etap Custom uruchamia VM dwa razy. Nie ma połączenia z Internetem.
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
Na Ubuntu i Windows nie ma przełączenia do emulacji programowej (TCG),
jeżeli sprzętowy akcelerator nie działa.

### Docker i zapora hosta

**Docker buduje obraz; nie izoluje próbek.** Buildx może używać sieci do
pobrania obrazu bazowego, pakietów i sygnatur. Instalator wybiera lokalny
silnik, nie publikuje portów i nie przekazuje Dockerowi dowodów. Próbki
trafiają dopiero do oddzielnej VM: Apple Virtualization startuje bez
urządzenia sieciowego, a QEMU/KVM i QEMU/WHPX z `-nic none`. To brak
karty sieciowej, a nie reguła UFW, ma odcinać gościa. Jeśli VM nie działa,
Analizator nie zastępuje jej kontenerem ani analizą na hoście.

Na hoście linuksowym sam wynik `ufw status` (w tym domyślne blokowanie
ruchu przychodzącego) nie potwierdza, że porty opublikowane przez Dockera
są niedostępne. Jak opisuje
[Docker: filtrowanie pakietów i UFW](https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-and-ufw),
ruch przekierowany do kontenera może ominąć łańcuchy `INPUT` i `OUTPUT`
używane przez UFW. Nie publikuj portów, jeśli są zbędne. Jeżeli inne
usługi na tym hoście wymagają dostępu, ogranicz adres nasłuchu i ruch
przekazywany zgodnie z backendem: [iptables: `DOCKER-USER`](https://docs.docker.com/engine/network/firewall-iptables/)
albo [nftables: własne reguły przekazywania](https://docs.docker.com/engine/network/firewall-nftables/).
Nie wyłączaj reguł zarządzanych przez Dockera jako sposobu na izolację.

Przy odbiorze środowiska sprawdź, czy kontenery nie publikują zbędnych
portów. Dostęp do już wystawionych usług zweryfikuj z innego zaufanego
urządzenia (IPv4 oraz IPv6, jeśli włączony), nie tylko z localhost.
Osobno potwierdź na nieszkodliwym teście, że gość analityczny nie ma karty
sieciowej ani dostępu do sieci. Reguły dla Docker Engine na Linuksie
nie są instrukcją konfiguracji zapory macOS lub Windows. Instalator
Analizatora nie modyfikuje zapory ani konfiguracji demona.

### Podgląd tekstowy wpisu archiwum

W raporcie **VM → Zawartość archiwum** kliknij prawym przyciskiem wpis i wybierz **Pokaż jako tekst**.
Dla zapisanego raportu najpierw otwórz ten sam obraz, partycję, wolumin i migawkę.
Analizator porównuje SHA-256 archiwum, a worker w jednorazowej VM sprawdza numer, rozmiar i SHA-256 wpisu.
Nie jest tworzony plik na hoście; do widoku trafia tylko bezpiecznie wyświetlany fragment, bez aktywnych linków.
Treść nie jest dopisywana do raportu ani historii. VM pozostaje bez sieci.

Tekst ma numery linii. Dla binarek i PDF widok pokazuje tylko znalezione ciągi ASCII z przesunięciami,
nie renderuje stron PDF i nie robi OCR. Limit podglądu to 256 KiB początku wpisu (i 256 Ki znaków
po przetworzeniu), w porcjach do 4096 znaków. Kolejna porcja ponownie otwiera tę samą próbkę w VM,
bez uruchamiania skanerów. Wpisy bez zweryfikowanego skrótu, w tym niedostępne i zaszyfrowane, nie są odczytywane.
Po aktualizacji Analizatora przebuduj obraz VM, np. na macOS: `./install.sh --no-rules --with-vm`.

## Reguły Custom

Wbudowane pluginy **Standard** pozostają w zwykłym skanie. Reguła
**Custom** działa tylko w osobnej operacji **Pliki → prawy przycisk →
Uruchom regułę Custom w VM** dla jednego pliku po ukończeniu pełnego
skanu. Nie jest ładowana z katalogu dowodu, nie trafia do zestawów skanu
i nie uruchamia się automatycznie. Format i przykład:
[Standard i Custom](../plugins/README.md#standard-i-custom).

Reguła jest deklaratywna: nie pozwala uruchamiać cudzych skryptów,
programów ani bibliotek. Sprawdza dosłowne wzorce w surowych bajtach
wybranego pliku w offline VM. Nie rozpakowuje archiwum. Host dopuszcza
wyłącznie wynik logiczny **trafienie / brak trafienia**; analiza nie
zapisuje raportu z treścią do sprawy. Bez działającego gościa nie ma
analizy zastępczej na hoście.

Po aktualizacji **przebuduj VM instalatorem**. Obsługa Custom jest oznaczana
dla nowego obrazu dopiero po dwóch próbach startowych wewnątrz VM:
testowej z trafieniem i testowej bez trafienia. Starszy gość pozostaje
użyteczny dla Standard, ale nie zostanie użyty z regułą Custom.
