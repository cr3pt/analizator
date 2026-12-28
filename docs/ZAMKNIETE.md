# Zadania zamknięte bez pełnego wdrożenia

Poniższe pozycje zamknięto 18 grudnia 2026 r. W [planie](PLAN.md) mają status `CLOSED`. Nie wchodzą do liczby funkcji wdrożonych i zweryfikowanych.

## T-035 — artefakty Windows

Część pierwotnego zakresu zrealizowano w osobnych zadaniach. T-052b i T-052c obejmują rekordy NTFS `$MFT` i dziennik zmian `$UsnJrnl:$J`. T-056 obejmuje zdarzenia Windows EVTX. Zobacz [parser MFT](../src/analizator/plugins/standard/ntfs_mft.py), [parser USN](../src/analizator/plugins/standard/ntfs_usn.py) i [obsługę EVTX](../src/analizator/plugins/standard/windows_evtx.py).

Późniejsze prace rozszerzyły pokrycie. [Czytnik REGF](../src/analizator/artifacts/regf.py) obsługuje ule rejestru. [Skan aktywności](../src/analizator/plugins/standard/windows_activity.py) czyta Amcache (InventoryApplicationFile i wybrane Root/File), Shimcache i SRUM. Obejmuje też [Prefetch](../src/analizator/artifacts/windows_prefetch.py) oraz [LNK i wpisy Jump Lists](../src/analizator/artifacts/windows_links.py). [Zakres i ograniczenia interpretacji](WINDOWS.md) opisują znaczenie czasów i obsługiwane warianty.

Dostępne są również przeglądanie rekordów Windows, analiza Kosza, pliku stronicowania i minizrzutów oraz moduły NTFS dla metadanych, indeksów, `$LogFile` i `$Secure`. Szczegóły zawiera [wykaz formatów](FORMATY.md). Status T-035 pozostaje historyczny. Pełna walidacja usuniętych wpisów i `$I30` na obrazach referencyjnych jest nadal otwarta.

## T-068 — obrazy logiczne L01, Lx01 i AD1

Pierwotnie oba warianty zamknięto z powodu braku próbek. Rozpoznawanie nagłówków sprawdzono na [publicznych próbkach ewfprobe](https://github.com/abrignoni/ewfprobe/tree/d4d263dc060bf42424eaa5bfa376746bd4673f8b/tests/fixtures) — `ad1/lean-multi-ntfs-c9.ad1` z FTK Imager oraz `lx01-encase-imager-710.Lx01` i `lx01-encase-imager-710-nocomp.Lx01` z EnCase. Osobny [przegląd i odczyt L01/Lx01](FORMATY.md#encase-l01--lx01-dowód-logiczny) jest dostępny; nie zastępuje skanu dysku. Sygnatura [ADSEGMENTEDFILE](https://pronom.nationalarchives.gov.uk/fmt/842) identyfikuje segment, ale nie potwierdza kompletności ani poprawności kontenera.

| Wariant | Zakres pozostawiony poza produktem |
|---|---|
| T-068a, L01/Lx01 | Integracja dowodu logicznego z rejestracją do sprawy oraz ze standardowym skanem detektorów. |
| T-068b, AD1 | Odczyt struktury i plików kontenera FTK Imager Custom Content. |

### T-068b — walidacja czytnika wewnętrznego

[Moduł AD1](../src/analizator/imageio/ad1.py) odczytuje drzewo i zakresy danych przez Blob. Obsługuje nieszyfrowane obrazy v4 z blokami zlib 64 KiB, od jednego do 128 segmentów. Limity wynoszą 100 000 wpisów, 16 MiB nazw łącznie i 4 MiB na odczyt. Nazwy pozostają etykietami. Moduł nie weryfikuje integralności całego obrazu ani metadanych. [Sesja AD1](../src/analizator/isolated_ad1.py) zleca odczyt drzewa i podglądu izolowanemu procesowi. Każdy podgląd do 512 KiB uruchamia osobny proces i ponownie indeksuje drzewo. Brak izolacji blokuje odczyt. Z menu **Sprawa → Przeglądaj obraz (bez sprawy)** otworzysz [okno Pliki AD1](../src/analizator/gui/ad1_view.py). Rozwiń gałąź, zaznacz plik i wybierz **Podgląd**. Przyciski **Poprzednia** i **Następna** zmieniają stronę widoku szesnastkowego (16 KiB). Kolumna ID rozróżnia wpisy o identycznych nazwach. Przycisk **Oblicz sumy wszystkich strumieni** uruchamia jeden proces izolowany. Po zakończeniu wybierz wpis, aby zobaczyć MD5, SHA-1 i SHA-256. Skan uwzględnia puste pliki, strumienie alternatywne i dostępne dane usuniętych wpisów. Pomija katalogi. Wyniki pozostają w pamięci, bez zapisu do sprawy. Nie weryfikują integralności całego obrazu. Błąd odczytu lub przekroczenie limitów procesu (60 s CPU, 120 s czasu rzeczywistego) unieważnia cały wynik. Po obliczeniu sum wybierz **Porównaj z bazą sum** i wskaż lokalny indeks SQLite przygotowany przez `hashdb-import`. Program otwiera bazę tylko do odczytu i korzysta z sum w pamięci. Wynik pokazuje liczbę dopasowanych strumieni. Przycisk **Następne trafienie** przechodzi między nimi według ID. Najpierw pojawiają się wpisy z list `bad`, potem `info` i `good`. Dla każdego wpisu widać wszystkie zgodności, algorytmy i źródła. Brak trafienia nie potwierdza bezpieczeństwa. Limit porównania to 100 000 dopasowań i 16 777 216 znaków nazw list i etykiet łącznie. Przekroczenie limitu anuluje wynik.

### Zestawy wielosegmentowe

Wskaż pierwszy plik `.ad1`. Program otwiera do odczytu kolejne części w tym samym katalogu, z tym samym rdzeniem nazwy i pisownią rozszerzenia, np. `dane.AD1`, `dane.AD2`, `dane.AD3`. Wszystkie części poza ostatnią muszą mieć rozmiar zadeklarowany w nagłówku. Dodatkowe części muszą być zwykłymi plikami bez dowiązań symbolicznych. Program sprawdza numery, liczbę części i zgodność nagłówków. Nie wyklucza to podmiany części z innego zestawu o takich samych parametrach.

Przy odczycie danych logicznych czytnik pomija 512 bajtów nagłówka każdej części. Sumy fizyczne MD5, SHA-1 i SHA-256 obejmują natomiast wszystkie bajty kolejnych segmentów wraz z nagłówkami. Porównuj je z sumami obliczonymi w taki sam sposób. Dziennik audytu zapisuje rozmiary kolejnych części w `segment_sizes`. Program nie tworzy scalonego pliku.

### Dodawanie AD1 do istniejącej sprawy

Wybierz **Sprawa → Dodaj obraz** lub użyj `analizator add-ad1 --case KATALOG --examiner NAZWA PLIK.ad1`. Rejestracja wymaga działającej izolacji. Program oblicza sumy fizycznego zestawu i osobne sumy strumieni. Sprawdza też, czy tożsamość, rozmiar i znaczniki czasu pliku pozostały bez zmian. Nie kopiuje treści strumieni do sprawy.

W zakładce **Artefakty** znajdziesz wpisy `ad1_folder` i `ad1_stream`. Adres `ad1://ID_DOWODU/ID_WPISU` identyfikuje rekord. Pole `parent_id` wskazuje nadrzędny wpis. Metadane i sumy pozostają dostępne po odłączeniu obrazu. Porównania z lokalnymi listami sum z trybu podglądu nie są zapisywane.

Baza zapisuje dowód i drzewo w jednej transakcji. Ponowny import tej samej ścieżki z tą samą sumą SHA-256 nie powiela wpisów. Dziennik audytu rejestruje rozpoczęcie i wynik operacji oddzielnie od transakcji SQLite. Po przerwaniu procesu sprawdź stan bazy oraz dziennika.

### Porównanie sum zapisanych w sprawie

Zaznacz dowód AD1 i wybierz **Analiza → Porównaj zapisane sumy AD1**. Wskaż bazę SQLite utworzoną przez `hashdb-import`. W terminalu użyj `analizator match-ad1 --case KATALOG --evidence ID --hashdb BAZA`. Oryginalny obraz może być odłączony. Program korzysta z sum zarejestrowanych wcześniej w sprawie. Nie sprawdza ponownie zawartości obrazu.

Każde dopasowanie tworzy artefakt `ad1_hash_match`. Ponowne porównanie z tą samą bazą zachowuje identyczne wyniki i ich adnotacje. Zmienione dopasowania trafiają do historii obok wcześniejszych. Usunięcie wpisu z listy nie usuwa wyniku ze sprawy. Dziennik audytu podaje liczbę sprawdzonych strumieni, trafień i dodanych rekordów. Sekcja **AD1 hash matches** w HTML i PDF pokazuje historyczne trafienia, zaczynając od list `bad`. Obowiązuje osobny limit wierszy o wartości `--max-rows`. Raport zawiera ścieżkę bazy oraz etykiety list.

### Walidacja

Do testu użyto [próbki FTK Imager 4.7.3.61 i manifestu](https://github.com/abrignoni/ewfprobe/tree/d4d263dc060bf42424eaa5bfa376746bd4673f8b/tests/fixtures/ad1). Ustaw `ANALIZATOR_TEST_AD1` na ścieżkę do `lean-multi-ntfs-c9.ad1` i uruchom `python -m pytest tests/test_ad1.py`. Test porównuje 7 rozmiarów i sum SHA-1 z manifestem. Dla strumienia alternatywnego i usuniętego wpisu sprawdza strukturę oraz odczyt bez niezależnej sumy. Bez zmiennej środowiskowej uruchamiają się tylko testy syntetyczne.

Dla zestawu czteroczęściowego użyj `lean-src-c0-1mb.ad1`–`.ad4` z tego samego katalogu próbek. Są dwie niezależnie raportowane ścieżki:

- `ANALIZATOR_TEST_AD1_SET=/ścieżka/lean-src-c0-1mb.ad1 python -m pytest -q 'tests/test_ad1.py::test_ftk_four_segments[loopback]'`: transport IPC zastąpiony pętlą w pamięci, bez testu izolacji systemowej.
- `ANALIZATOR_TEST_AD1_SET_SANDBOX=/ścieżka/lean-src-c0-1mb.ad1 python -m pytest -q 'tests/test_ad1.py::test_ftk_four_segments[sandbox]'`: prawdziwy worker i transport, bez wyłączania sandboxa. Na Linuxie uruchom na hoście z działającym Landlock i seccomp oraz zainstalowanym pakietem; wskazanie próbki nie ukrywa błędu uruchomienia jako pominięcia.

Obie ścieżki porównują 100 000 bajtów podglądu z pełnym strumieniem zgodnym z sumą z manifestu FTK, rejestrują odczyty fizyczne po obu stronach pierwszej granicy i sprawdzają osiem sum strumieni, rozmiary segmentów, rejestrację oraz audyt. Fizyczna suma SHA-256 obejmuje połączone segmenty wraz z nagłówkami; nie jest tą samą wartością co logiczna suma obrazu z dziennika FTK.

Polecenie `add-ad1` oznacza ten zakres jako `digest_scope=physical_segments` i podaje
`ftk_logical_verification=not_performed`; te same wartości trafiają do nowych wpisów audytu.
Raport HTML/PDF wyjaśnia zakres także przy starszych rekordach AD1, bez zmieniania historii.
Porównanie sum plików zapisanych w sprawie nie jest weryfikacją logicznej sumy obrazu FTK.

### Osobna weryfikacja logiczna FTK

`analizator verify-ad1-ftk /ścieżka/obraz.ad1 --ftk-log /ścieżka/obraz.ad1.txt`
porównuje logiczne MD5 i SHA-1 nieszyfrowanego AD1 v4 z sekcją `[Computed Hashes]`
w jawnie wskazanym dzienniku FTK. Wynik JSON podaje `ftk_logical_image` oraz
`match` lub `mismatch` (kod 3 przy niezgodności). Brak jednej sumy, nieobsługiwany
układ i przerwanie workera nie dają wyniku pozytywnego. Nie zapisuje nic do sprawy,
nie eksportuje plików i nie ocenia autentyczności samego dziennika FTK. To polecenie
nie zastępuje fizycznej sumy segmentów ani kontroli każdego zapisanego skrótu strumienia.

Kolejność logicznego haszowania opisano w [dokumentacji formatu ewfprobe](https://github.com/abrignoni/ewfprobe/blob/d4d263dc060bf42424eaa5bfa376746bd4673f8b/README.md#L383-L391).
Znane wyniki obu publicznych zestawów FTK są sprawdzane przez `test_verify_ad1_ftk_against_reference`
z zastępstwem transportu IPC. Wariant `[four-sandbox]` wymaga działającego sandboxa
oraz ustawienia `ANALIZATOR_TEST_AD1_SET_SANDBOX` dla zestawu czteroczęściowego.

Test IPC dla pojedynczej części korzysta z `lean-multi-ntfs-c9.ad1`. Aby sprawdzić pełną ścieżkę z izolacją systemową, ustaw `ANALIZATOR_TEST_AD1_SANDBOX` na ścieżkę do próbki i uruchom `python -m pytest tests/test_ad1.py -k multi_sandbox` na hoście z działającą izolacją. Test wymaga odczytu przez proces roboczy i nie wyłącza ochrony.
