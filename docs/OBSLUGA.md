# Pierwsza sprawa w Analizatorze

Przykład wykorzystuje [syntetyczny obraz macOS](../scripts/macos_image/README.md).
Zrzuty pokazują polski interfejs z ukrytym panelem bocznym sprawy. Wyniki zależą od obrazu, wersji programu i wybranych detektorów.

## 1. Otwórz materiał

Po [instalacji](INSTALL.md) uruchom `analizator` bez argumentów. W kreatorze **Otwórz dowód** wybierz nową sprawę, podaj katalog, nazwę i osobę badającą. Do wznowienia pracy wybierz istniejący katalog zawierający `case.db`. Na macOS używaj końcówki `.noindex`. Dyski zewnętrzne wybierzesz w oknie plików przez skrót **Volumes** na pasku bocznym. Jeśli wolumin nie pojawia się na liście, sprawdź, czy macOS go zamontował, albo wklej pełną ścieżkę bezpośrednio w pole **Obraz**.

Otwórz dowód lub sprawę, dodaj obraz i rozpocznij skan. Już w etapie I możesz
[sprawdzać kolejność zdarzeń](#4-ustal-kolejność-zdarzeń). Po analizie przygotuj raport. **Rescan**, **Indeks sprawy** oraz pozostałe narzędzia
są w menu **Analiza**. Podpowiedź po najechaniu na zakładkę mówi, co znajdziesz w danym widoku.

Wskaż obraz i sprawdź partycję oraz wolumen. W przykładzie partycja 1 to EFI, a partycja 2 zawiera APFS. Dla obrazu szyfrowanego podaj wymagane dane odblokowania i podstawę prawną w kreatorze.

- **Rejestracja w sprawie** odczytuje cały dysk logiczny i oblicza sumy kontrolne. Pozostaw szybki podgląd wyłączony, jeśli potrzebujesz śladu audytowego.
- **Szybki podgląd poza sprawą** pozwala przejrzeć pliki bez zakładania sprawy. Pomija audyt, skan i liczenie sum całego obrazu.

Aby przejść do innej partycji z już zarejestrowanego obrazu E01/Ex01, wybierz **Dodaj obraz**
i wskaż ten sam plik. Jeśli obraz ma kilka partycji, Analizator pokaże ich listę i zaznaczy,
która jest teraz otwarta. Dopiero potwierdzenie otwiera wybraną partycję. Nie powstaje drugi wpis
dowodowy. Jeśli nie można użyć zapisanej weryfikacji, program zapyta o porównanie SHA-256
dysku logicznego z sumą w sprawie. Po anulowaniu dotychczasowy widok pozostaje otwarty.

Jeśli masz urządzenie lub katalog zamiast obrazu, zacznij od [akwizycji](ACQUISITION.md).

### Struktura plików i $BadClus:$Bad

Domyślnie drzewo plików pokazuje nazwę, rozmiar i czas modyfikacji. **Więcej kolumn** odsłania
pozostałe daty i flagi. Pełny znacznik czasu, wraz z ułamkiem sekundy i przesunięciem strefy,
pozostaje dostępny po najechaniu i przy kopiowaniu z drzewa; filtry nadal używają pełnego zapisu.

Na NTFS `$BadClus:$Bad` jest systemowym strumieniem opisującym klastry oznaczone przez system
plików jako uszkodzone. Duży rozmiar logiczny strumienia może odpowiadać całemu woluminowi,
nawet jeśli NTFS nie oznaczył żadnego klastra. Zobacz opis w [dokumentacji Microsoft](https://learn.microsoft.com/en-us/windows/win32/devnotes/master-file-table).
Kliknięcie tego wpisu otwiera domyślnie **Podgląd** z rozmiarem logicznym i liczbą klastrów
oznaczonych przez NTFS. Analizator liczy je z mapy przydziału w rekordzie MFT, bez odczytu
zawartości strumienia. Nieczytelną albo nieobsługiwaną mapę oznacza jako niedostępną, a nie jako
zero. Wynik nie ocenia kondycji dysku i nie jest liczbą błędów odczytu podczas tworzenia obrazu E01.
 Nie naprawiaj systemu plików
na oryginale. Jeśli widać tylko metaplik i katalogi systemowe, sprawdź najpierw, czy wybrano
właściwą partycję i czy nie są włączone filtry. Sam wpis `$BadClus:$Bad` nie dowodzi uszkodzenia.

### Zaszyfrowana nowa sprawa na macOS

1. W [Narzędziu dyskowym Apple](https://support.apple.com/pl-pl/guide/disk-utility/dskutl11888/mac)
   wybierz **Plik → Nowy obraz → Pusty obraz**. Ustaw format **APFS**,
   **AES‑256** i zapisywalny **pakiet rzadki** (*sparse bundle*). Dobierz limit
   pojemności do materiału. Użyj długiego, unikalnego hasła. Hasło wpisujesz
   tylko w oknie macOS. Nie zapisuj go w Pęku kluczy, jeśli chcesz odblokowywać ręcznie.
2. Otwórz obraz w Finderze. W kreatorze Analizatora zaznacz
   **Zapisz nową sprawę na zaszyfrowanym woluminie** i w polu **Zapisz w katalogu**
   wskaż zamontowany wolumin pod `/Volumes`, nie plik `.sparsebundle`.
   Analizator sprawdza, czy macOS identyfikuje to montowanie jako obraz szyfrowany;
   wariant AES wybiera się w Narzędziu dyskowym. Przy braku potwierdzenia nie ma
   zapisu do innego katalogu.
3. Po zakończeniu pracy zamknij Analizator i wysuń wolumin w Finderze.
   Przy następnym użyciu odblokuj obraz i otwórz istniejący katalog sprawy.
   Kopię zapasową rób z zamkniętego, zaszyfrowanego pakietu.

Chronione na dysku są pliki zapisane **wewnątrz** obrazu, np. baza sprawy,
notatki, audyt i katalogi wyników tworzone wewnątrz sprawy. Nie jest to
szyfrowanie pamięci, plików tymczasowych systemu, dowodów przechowywanych
gdzie indziej ani eksportów skierowanych poza wolumin. Jeśli chcesz chronić
również materiał źródłowy, rozpakowane kopie lub osobne raporty, zapisuj je
w zaszyfrowanym miejscu. Kreator wymaga takiego miejsca dla nowej akwizycji.
Podczas otwarcia obraz jest dostępny dla zalogowanego użytkownika.

### Zaszyfrowana nowa sprawa na Ubuntu / Linux

1. Użyj przygotowanego i w pełni zaszyfrowanego urządzenia LUKS2. Odblokuj je hasłem
   w systemie i zamontuj znajdujący się na nim bezpośrednio system plików ext4.
   Kreator niczego nie formatuje ani nie przechowuje hasła. Nie uruchamiaj go jako root.
2. Włącz **Zapisz nową sprawę na zaszyfrowanym woluminie** i wybierz dokładny punkt
   montowania, nie plik kontenera ani podkatalog. Analizator potwierdza w jądrze
   lokalne montowanie ext4 i identyfikator aktywnego mapowania LUKS2. Nie sprawdza
   algorytmu, siły hasła ani statusu konwersji; nie używaj woluminu w trakcie
   szyfrowania/odszyfrowywania. Układy z LVM pomiędzy LUKS2 a ext4 nie są tu obsługiwane.
3. Po pracy zamknij Analizator, odmontuj wolumin i zamknij mapowanie LUKS2 w systemie.
   Nie przenosimy istniejących spraw i nie szyfrujemy ich kopii znajdujących się poza woluminem.

Tak jak na macOS, ochrona obejmuje pliki na tym woluminie, nie pamięć, pliki
tymczasowe systemu ani dane wyeksportowane poza wolumin. Nie ma zapisu awaryjnego
na niezaszyfrowanym dysku, gdy wskazanego woluminu nie da się potwierdzić.
Opcja nie przenosi i nie szyfruje istniejących spraw.

Próba odbiorowa na macOS, bez prawdziwych materiałów: utwórz testowy pakiet
AES‑256 oraz zwykły obraz bez szyfrowania. Drugi musi zostać odrzucony. Na pierwszym
utwórz sprawę, zamknij ją i wysuń obraz. Sprawdź, że ponowne otwarcie prosi o hasło,
a po ponownym zamontowaniu baza i pliki wynikowe nadal są w zamontowanym obrazie. Wysunięcie
obrazu między krokami kreatora a utworzeniem sprawy ma zakończyć się błędem bez
zapisu do innego katalogu.

### Zaszyfrowana nowa sprawa na Windows

1. W systemie Windows przygotuj odrębny lokalny dysk NTFS chroniony funkcją
   BitLocker. Możesz użyć odblokowanego, zaszyfrowanego VHDX z przypisaną
   literą. Poczekaj na zakończenie szyfrowania. Analizator nie tworzy,
   nie szyfruje ani nie odblokowuje tego dysku i nie obsługuje jego kluczy.
2. W kreatorze włącz **Zapisz nową sprawę na zaszyfrowanym woluminie** i
   wskaż główny katalog dysku, np. `E:\`. Program porównuje rzeczywisty
   identyfikator woluminu i sprawdza czy wolumin jest w pełni zaszyfrowany,
   odblokowany i ma włączoną ochronę. Weryfikacja może wywołać systemowe
   pytanie o zgodę administratora, również po zakończeniu kreatora.
   Zgoda dotyczy tylko odczytu stanu BitLockera; Analizator nie jest
   uruchamiany jako administrator. Przy braku potwierdzenia nie ma
   zapisów w innym miejscu.
3. Po pracy zamknij Analizator i zablokuj lub wysuń dysk z poziomu
   Windows. Kolejnym razem odblokuj go w systemie i otwórz katalog sprawy.

Sprawdzanie stanu korzysta z [Win32_EncryptableVolume](https://learn.microsoft.com/en-us/windows/win32/secprov/win32-encryptablevolume).
BitLocker zabezpiecza dane na zamkniętym dysku, nie pamięć, pliki tymczasowe
systemu ani wyniki i dowody zapisane gdzie indziej. Ta opcja nie przenosi
wcześniejszych spraw. Kreator na Windows pozwala dodać istniejący obraz
lub zrzut pamięci, a nie wykonać akwizycję na tym woluminie. Na potrzeby
odbioru użyj pustego woluminu testowego:
odrzuć zwykły NTFS, ochronę zawieszoną i niepełną konwersję; na chronionym
woluminie utwórz i ponownie otwórz sprawę po odblokowaniu. Anuluj też
weryfikację i sprawdź, że program nie tworzy sprawy ani plików poza woluminem.

### Lokalizacje dowodów

W panelu **Sprawa** wybierz **Lokalizacje dowodów…**. Podczas skanowania
okno korzysta z ostatnio wczytanej listy dowodów tej sprawy, w tym zrzutów RAM
i plików AD1. **Sprawdź zapisane ścieżki** sprawdza ich bieżącą dostępność.
Po skanie otwórz okno ponownie, aby pobrać aktualną listę z bazy.

### Otwieranie wcześniejszych wyników

**Otwórz sprawę** od razu pokazuje zapisane artefakty i alerty. Nie otwiera
obrazu, nie prosi o hasło do pliku kluczy i nie pyta o uruchomienie skanu.
Panel **Sprawa** pokazuje ostatni otwarty nośnik i zakres. Kliknij
**Otwórz zapisany nośnik**, żeby przeglądać pliki, albo **Skanuj…**, żeby
otworzyć ten sam zakres i przejść do ustawień skanowania. Nie trzeba dodawać
obrazu ponownie. Nośnik i zakres są zapisywane po pomyślnym otwarciu także
bez wykonania skanu. Jeśli nośnika, partycji lub migawki nie ma, program
nie wybiera innego dowodu ani zakresu w ich miejsce.
Formularz skanowania tego samego obrazu, partycji, woluminu i migawki
podpowiada zapamiętane ustawienia.

W zakładce **Artefakty → Zapisane skany…** widać zakończone skany z
potwierdzonego audytu: tryb, zakres, detektory, liczbę artefaktów i ostrzeżeń.
Wynik częściowy jest oznaczony oddzielnie. Niezakończone próby nie są
prezentowane jako zakończone; ich podgląd jest w **Przerwane skany…**.

W kreatorze **Otwórz dowód**, po wybraniu partycji, na stronie **Tryb analizy**
są trzy wzajemnie wykluczające się opcje:

- **Szybki podgląd** (domyślnie): nie uruchamia skanu dysku. Dla niezarejestrowanego
  obrazu można obejrzeć pliki bez zakładania sprawy i liczenia sumy całego obrazu.
  Zaznacz **Zarejestruj obraz w sprawie bez skanowania**, jeśli chcesz go dodać.
  Dodanie obrazu nadal wymaga obliczenia jego sumy kontrolnej.
- **Skanowanie wstępne**: wymaga bazy skrótów i tak oznacza przebieg w historii.
- **Skanowanie pełne**: uruchamia wybrane detektory. Z wybraną bazą skrótów
  (np. NSRL) domyślnie także analizuje pliki spoza bazy przed plikami znanymi z bazy.

Wybrany tryb widać też w podsumowaniu przed uruchomieniem.

### Okno postępu skanów

Otwórz **Widok → Postęp skanów** albo kliknij **Postęp** na pasku obok
bieżącego skanu. Okno pokazuje czas, aktualny etap i przebieg skanów dysku
oraz pamięci w tej sesji. Możesz je zamknąć i otworzyć ponownie bez
przerywania pracy; zatrzymanie skanu nadal wymaga osobnego przycisku
**Anuluj**. Po zakończeniu aplikacji historia tego okna nie jest zapisywana.
W oknie wybierz **Przypnij pod dowodami**, aby przenieść ten sam widok do
lewego panelu sprawy, albo **Odepnij do osobnego okna**, aby go odłączyć.
Po przypięciu nad szczegółami widać aktywne skany, ich etapy, czas i procent
(gdy jest dostępny), także gdy zaznaczysz starszy skan. **×** lub **Zamknij**
usuwa widok spod Dowodów bez zatrzymywania skanów. Ponowne kliknięcie
**Postęp** otwiera osobne okno, które możesz znów przypiąć.

Na macOS zaznacz **Analiza → Nie usypiaj Maca podczas skanowania**, aby
wstrzymać automatyczne usypianie komputera podczas skanu dysku lub pamięci.
Opcja jest domyślnie wyłączona, zapamiętuje wybór i działa również po
zamknięciu okna postępu. Można ją przełączyć podczas skanu; blokada jest
zwalniana także po zakończeniu, anulowaniu lub błędzie skanu. Ekran nadal
może zgasnąć. Ręczne uśpienie, zamknięcie pokrywy i decyzje ochronne
systemu nadal działają. Opcja nie zmienia ustawień zasilania macOS.

W skanie z NSRL lista zadań jest podzielona na **ETAP I** (otwarcie obrazu,
skróty i sygnatury), **ETAP II** (pliki spoza NSRL oraz analizy całego woluminu),
**ETAP III** (pliki odłożone) i **Zakończenie skanu**. Osobny skan pogłębiony
ma nagłówek **ETAP IV – DEEP SEARCH**. Licznik **Ukończone zadania** pomija nagłówki.
Ten sam detektor w dwóch etapach ma osobny stan i czas w każdym z nich.

Ptaszek oznacza zakończone zadanie z zapisanymi wynikami. Niezależne zadania
mogą zapisywać wyniki w innej kolejności, niż pokazuje lista.
Etapy w toku są zielone, ukończone niebieskie, a przerwane z powodu błędu
czerwone. Oczekujące, pominięte i ręcznie przerwane etapy zachowują zwykły
kolor. Każdy stan ma też symbol i opis. Przy aktywnym detektorze liczba
procesów dotyczy jego własnej pracy, nie całego skanu. **1 proces** oznacza
brak podziału pracy tego etapu; **pula: do N procesów** oznacza przydział,
wliczając proces odczytujący listę plików, a nie chwilową zajętość CPU.
Zamknięcie okna nie zatrzymuje skanu.
Wznowienie korzysta z zachowanych etapów, a nie z liczby plików z ostatniego komunikatu.

Nadzór skanu pokazuje, ile czasu minęło od ostatniego postępu, ile procesów
potomnych widzi system i ile grup czeka na miejsce w kolejce zapisu wyników.
Jeśli kolejka danego etapu się zapełni, jego wiersz wskazuje oczekiwanie
na miejsce. To nie oznacza awarii detektora: zapis będzie kontynuowany po zwolnieniu miejsca.
Po 30 sekundach bez postępu okno ukrywa nieaktualną prędkość i szacowany czas.
Po 2 minutach pasek stanu ostrzega o braku postępu, a okno rozróżnia aktywne
użycie CPU, możliwe oczekiwanie na odczyt lub zastój oraz brak pomiaru.
To wskazówka diagnostyczna, nie dowód zawieszenia. Program sam nie przerywa
ani nie wznawia skanu.

Przycisk **Skanowane teraz pliki** otwiera osobne okno, które pokazuje próbki
bieżącej pracy w podziale na silnik i proces roboczy. Obejmuje haszowanie,
sygnatury plików, Mach-O, identyfikatory binarne, ClamAV oraz YARA. Pozostałe
etapy, w tym przetwarzanie metadanych i zapis wyników, nadal widać na liście
etapów. Podgląd zaczyna się przy następnej śledzonej operacji. Po jej zakończeniu
ścieżka zostaje w wierszu jako **Ostatnio sprawdzany**, aż worker zgłosi następną
próbkę. Kolumna **Od zmiany** podaje czas od aktualizacji stanu lub ścieżki.
Tabela odświeża się raz na sekundę, bez dodatkowych odczytów obrazu. Po jej
zamknięciu ścieżki są czyszczone, a śledzenie wyłącza się bez zmiany pracy skanu. Ścieżki podglądu nie trafiają
do historii, dziennika diagnostycznego ani akt sprawy.

### Trafienia na żywo

Podczas pełnego i wstępnego skanu dysku otwórz **Artefakty** albo kliknij
**Pokaż artefakty** na pasku skanu. U góry pojawia się podgląd kolejnych
trafień bez czekania na koniec etapu. **ALERTS** pokazuje w podglądzie
trafienia krytyczne, wysokie i średnie. Przy skanie równoległym kolejność
podglądu może być inna niż kolejność zapisu.

Po zakończeniu skanu podgląd znika, a zakładki wczytują wyniki z bazy sprawy.
Po kliknięciu **Anuluj** możesz skan kontynuować, przerwać i zachować
niezapisane podglądy lub przerwać i je odrzucić. **Przerwane skany…** w
**Artefaktach** i **ALERTS** pokazują zachowane podglądy z danego skanu,
również po ponownym otwarciu sprawy. Nie trafiają one do raportów.
Zapisane artefakty, alerty, notatki i punkty wznowienia pozostają w obu przypadkach.
Zamykanie programu w trakcie skanowania dysku daje ten sam wybór. Domyślna
opcja zachowuje podglądy; gdy zapis się nie uda, program zostaje otwarty
i można ponowić próbę przy zamykaniu.

Dwuklik trafienia lub **Szczegóły i notatka** otwiera podgląd wybranych
pól artefaktu. Z tego okna można podejrzeć plik, jeśli nadal jest otwarte
to samo źródło i aplikacja może odczytać tę ścieżkę. Dodaj notatkę, zaznacz
**Ważne** lub **Do eksportu** i zapisz. Szkic jest zapisywany w katalogu
sprawy od razu; po skanie jest przypisywany wyłącznie do dokładnie tego
artefaktu, jeśli znalazł się w bazie. Jeśli przerwiesz skan przed zapisem
artefaktu, notatkę znajdziesz w **Artefakty → Szkice notatek…**, ale szkic
nie jest dowodem ani nie zostaje przypisany na podstawie samej ścieżki.
Przycisk **Eksportuj oznaczone…** zapisuje do nowego JSON-a tylko zapisane
artefakty z oznaczeniem **Do eksportu**. Eksport zawiera pełne dane tych
artefaktów; nie zawiera treści notatek.

### Bezpieczna analiza PDF-ów z archiwum

Wybierz **Analiza → Sprawdź PDF-y w archiwum…**. Wskaż ZIP albo
nieskompresowany TAR, zaznacz wpisy do zbadania i kliknij **Sprawdź wybrane
pliki PDF**. Lista odczytuje metadane. PDF jest rozpoznawany później po
nagłówku pamięciowo, niezależnie od rozszerzenia pliku. Zmiana SHA-256
archiwum między tymi krokami zatrzymuje analizę.

Raport pokazuje SHA-256 archiwum i sprawdzonych PDF-ów, wskaźniki takie jak
JavaScript, akcje przy otwarciu, załączniki i odsyłacze oraz ograniczenia
odczytu. Nie renderuje stron, nie otwiera odsyłaczy i nie zapisuje plików
z archiwum na dysku. Wpisy zaszyfrowane, dowiązania i pliki specjalne są
pomijane. Archiwa zagnieżdżone nie są rozpakowywane. Brak wskaźników
nie dowodzi bezpieczeństwa dokumentu.

Limity: archiwum do 1 GiB, lista do 1000 wpisów, do 32 dokumentów na
przebieg, do 32 MiB na dokument i 128 MiB łącznie z próbami odczytu
nagłówków. Analiza wymaga działającej piaskownicy, bez trybu zastępczego.
W drzewie **Pliki** użyj **Kopiuj SHA-256** z menu po prawym kliknięciu.
Program oblicza skrót wybranego pliku bez eksportowania go i kopiuje go do
schowka. Skan nie zapisuje osobnego skrótu każdego pliku.

Inwentarz oznacza podejrzane nazwy, np. `CV.pdf .cmd`, już przed wyborem
wpisów do analizy. Oznacza też skróty o nazwie sąsiedniego katalogu,
np. `Zdjęcia.lnk` obok `Zdjęcia/`. W obu przypadkach to sygnał ostrzegawczy,
nie wynik skanowania antywirusowego. W zwykłym skanie nazwy plików o takim wzorcu
wykrywa detektor sygnatur; nie rozpakowuje on automatycznie archiwów.
Prawy przycisk w inwentarzu pozwala **Kopiuj SHA-256** także dla dostępnego
wpisu, który nie jest PDF-em. Analizator oblicza skrót w piaskownicy na
żądanie (do 32 MiB), weryfikuje tożsamość archiwum i niczego nie eksportuje.

Polecenie CLI `analizator archive-pdf ARCHIWUM --list` wypisuje inwentarz
w JSON. Wybierz wpisy przez powtarzane `--member N` i podaj
`--expect-sha256 HASH` z inwentarza. Bez tych opcji polecenie sprawdza
dostępne dokumenty w granicach tych samych limitów.

Na otwartym obrazie kliknij prawym przyciskiem archiwum w drzewie **Pliki**
i wybierz **Sprawdź PDF-y w tym archiwum…**. Nie eksportuje to ani
archiwum, ani dokumentów. Skaner czyta ZIP lub nieskompresowany TAR (do
128 MiB) do pamięci procesu w piaskownicy, z bieżącej partycji, woluminu
i migawki. Ten tryb działa na żądanie, nie przy każdym skanie obrazu.

W oknie wyboru możesz włączyć **YARA** i **ClamAV**. Używają zainstalowanych
reguł, niczego nie pobierają i nie wysyłają. Raport odróżnia wykonany
skan silnikiem od błędu i braku silnika lub reguł. Błąd jednego silnika nie
usuwa analizy struktury ani wyników drugiego. ClamAV może użyć prywatnej
przestrzeni roboczej w RAM; nie przełącza się na pliki tymczasowe na dysku.

Odpowiednik CLI: `analizator archive-pdf-image obraz.E01 --partition 9
--path /katalog/archiwum.zip --list`. Następnie zamiast `--list` podaj
`--member N --expect-sha256 HASH` z inwentarza oraz opcjonalne `--yara`
i `--clamav`. W obu wywołaniach zachowaj tę samą partycję i widok.

### Filtrowanie artefaktów i alertów

Nad tabelami **Artefakty** i **ALERTS** możesz połączyć wyszukiwanie tekstowe,
**wagę**, **rodzaj artefaktu**, **etap skanowania** oraz **oznaczenie**: *Ważne*, *Do eksportu*
lub *Z notatką*. Pasek działa na wynikach zapisanych i na trafieniach na
żywo w tej zakładce. Każda zakładka ma niezależne filtry. ALERTS nadal
obejmuje tylko trafienia krytyczne, wysokie i średnie.

Lista **Wszystkie etapy** pokazuje źródła dostępnych wyników, np. **Sygnatury
plików**, **YARA**, **ClamAV**, **EVTX** i **Reguły EVTX**. To filtr źródła
trafienia, a nie jego rodzaju. Jeśli wynik pochodzi spoza znanych etapów,
lista pokazuje nazwę modułu źródłowego.

Wybierz **Szukaj w ścieżkach** albo **Szukaj w szczegółach**, aby ograniczyć
wyszukiwanie do tego pola. Wystarczy fragment z dowolnego miejsca, także
ze środka ścieżki; wielkość liter nie ma znaczenia.
Kliknięcie nazwy kolumny w **Artefaktach** lub **ALERTS** sortuje
rosnąco, a kolejne kliknięcie malejąco. **Waga** sortuje według poziomu
ważności, nie alfabetu. Przycisk **▼** obok nazwy otwiera filtr; **✓** oznacza
aktywny filtr. To rozróżnienie działa w tabelach zapisanych i na żywo.
W **Trafieniach na żywo** trójkąt przy **Ścieżce** i **Szczegółach** pozwala
wpisać fragment, a przy **Rodzaju** wybrać odnotowany rodzaj. Szczegóły
oznaczają dane trafienia, a nie zawartość pliku na obrazie.

**Wyczyść filtry** usuwa wyszukiwany tekst, szybkie filtry i filtry kolumn
w tej zakładce. Zakres dat z zakładki **Archiwum sprawy** nadal może ograniczać
zapisane Artefakty. Zmień go osobno w archiwum. Przybliżanie wykresu w zakładce
**Oś czasu** dotyczy tylko tej osi. **Eksportuj widok…**
zapisuje tylko widoczne, zapisane artefakty i odnotowuje szybkie filtry
w metadanych. **Eksportuj oznaczone…** nadal działa niezależnie od widoku:
obejmuje wszystkie zapisane artefakty z oznaczeniem *Do eksportu*.

### Trzy etapy skanowania z NSRL

Wybierz bazę w oknie **Skanuj** lub użyj `scan --hashdb installed`. Opcja
**Analizuj pliki znane z NSRL w etapie III** jest domyślnie zaznaczona.
Odznaczenie jej w trybie pełnym (CLI: `--hashdb-last`) zachowuje starą kolejność
pełnego skanu, również przy wznawianiu jego wcześniejszego checkpointu.

1. **ETAP I – analiza obrazu**. Analizator oblicza skrót pliku i zachowuje do 512 pierwszych bajtów z tego
   samego odczytu. Po sprawdzeniu skrótu w NSRL odkłada pliki znane z NSRL do drugiej
   kolejki. Następnie określa typ z zachowanego nagłówka i zapisuje klasyfikację,
   bez ponownego odczytu nagłówka na tym etapie. Haszowanie obejmuje dostępne
   pliki zaalokowane bez limitu rozmiaru. Pusty plik otrzymuje skrót, ale nie jest
   odraczany na podstawie wspólnego skrótu wszystkich pustych plików. Błąd
   odczytu lub dopasowanie do listy ostrzegawczej również nie odracza pliku.
   Historia pliku w bazie sprawy zachowuje SHA-256, wynik porównania i typ.
   Surowy nagłówek nie jest zapisywany. Samo dopasowanie do NSRL nie dowodzi
   bezpieczeństwa.
2. **ETAP II – analiza plików o nieznanym pochodzeniu (brak w bazie NSRL)**.
   Detektory niezależnych plików (także EVTX, przeglądarki, logi serwerowe,
   ClamAV i YARA) dostają pliki spoza bazy oraz wyjątki opisane w etapie I. Etapy wymagające
   spójnego obrazu lub łączące kilka plików (MFT, USN, LogFile, indeksy NTFS,
   APFS, pagefile, ransomware, aktywność Windows, poczta, kosz i magazyny WWW)
   oraz logi z globalnym limitem wyników działają raz na pełnym materiale.
   W przeciwnym razie można stracić powiązania albo podwoić limit.
   GUI zapisuje wyniki etapu II i daje możliwość otwarcia lokalnego
   asystenta LLM. Samo otwarcie okna niczego nie wysyła. Asystent wymaga
   potwierdzenia zapytania i pokazuje opcje zakresu danych sprawy.
3. **ETAP III – analiza plików o znanym pochodzeniu (istnieją w bazie NSRL)**.
   Detektory plikowe pobierają pliki z kolejki utworzonej w etapie I.
   Wyniki etapu II pozostają w sprawie, a wyniki etapu III je uzupełniają.
   Możesz rozpocząć etap III od razu lub później z menu **Skanuj**.
   Jeśli kolejka jest pusta, skaner kończy etap bez przetwarzania plików.
   Powrót z okna LLM nie cofa checkpointu. Jeśli w międzyczasie zmienił się obraz,
   baza, reguły lub ustawienia, program nie wznawia w ciemno.

Po zakończeniu skanu standardowego GUI może zaproponować uzupełnienie
pominiętych modułów, a następnie osobny [DEEP SEARCH](SKAN.md#deep-search).
Wymaga on potwierdzenia i zakończonego skanu standardowego dla tego samego
źródła. W CLI uruchom go osobno w tej samej sprawie, dla tego samego obrazu i woluminu.

Rozmiar listy NSRL nie wyłącza już odkładania znanych plików. Duże kolejki
typów pobierają metadane partiami z bazy sprawy. Procesy skanujące mogą
ponownie wykorzystać bloki obrazu dostępne w pamięci RAM. Po usunięciu
bloku z pamięci program odczytuje go ponownie z obrazu. Stare
checkpointy trybu priorytetowego nie są zgodne z nowym podziałem detektorów;
zapisane wcześniej wyniki pozostają w sprawie.

### Menu kontekstowe wyników i lokalny LLM

W zakładkach **Artefakty**, **ALERTS** i **Niezgodne typy plików** kliknij wynik prawym przyciskiem.
**Przejdź do pliku** zaznacza go w zakładce **Pliki**. **Przejdź do utworzenia pliku na osi czasu**
odczytuje czas utworzenia (B w MACB) z otwartego woluminu. Gdy go brakuje, program wskazuje
najwcześniejszy dostępny ślad w metadanych lub zapisanych wynikach dla tej ścieżki i woluminu.
Ta opcja otwiera **Archiwum sprawy**. Wiersz odczytany z woluminu jest tymczasowy.
Program resetuje filtry i sortowanie archiwum, a w razie potrzeby usuwa ograniczenie dat.
Aby znaleźć najstarszy wpis w zapisanym indeksie, wybierz **Oś czasu → Pokaż pierwsze
wystąpienie**. [Porównaj dostępne sposoby nawigacji](#4-ustal-kolejność-zdarzeń).

Operacje na pliku (eksport, skróty, analiza w VM) wymagają otwartego właściwego nośnika, partycji i widoku.
Nie trzeba kończyć pełnego skanu. Podczas aktywnego skanu eksport i lista skrótów są niedostępne.
Jeśli starszy wynik nie ma zapisanego pochodzenia, program nie szuka pliku
o tej samej nazwie na innym nośniku.

Po ukończonym pełnym skanie bez błędów zaznacz do 64 pozycji i wybierz
**Wyjaśnij alert** / **Wyjaśnij alerty** albo w zakładce **Pliki**
**Wyjaśnij, skąd pochodzi i do czego służy ten plik**. Nowe skanowanie,
przerwanie lub wynik częściowy blokują te operacje dla danego zakresu.
Sprawdzanie PDF-ów jest oferowane dla plików ZIP/TAR, także gdy zapisany
wynik skanu rozpoznał ZIP pod innym rozszerzeniem. Inne obsługiwane archiwa
można sprawdzić przez analizę dokumentów w odłączonej VM.

Przed każdym zapytaniem zatwierdź wybrane dane w oknie asystenta. Program
łączy się tylko z lokalnym adresem LLM. Sam model nie otwiera plików;
otrzymuje zebrane metadane i pasujące zapisane wyniki, w tym dostępne
wyniki NSRL i VM, w granicach limitu kontekstu. Limit i niepewne źródło
mogą wykluczyć część rekordów; odpowiedź wskazuje takie pominięcia.
Treść zapytania i odpowiedź zostają w sprawie. Używaj zaufanego lokalnego
serwera, który nie przekazuje danych dalej. Sugestie LLM nie są dowodem.

### Kolejność i równoległość skanowania dysku

- **Szybki podgląd:** otwiera wybraną partycję do przeglądania bez uruchamiania
  detektorów. Weryfikacja sumy obrazu przy jego rejestracji jest osobną czynnością.
- **Skanowanie wstępne oraz pełne z bazą skrótów:** oba tryby domyślnie
  korzystają z dwóch kolejek opisanych wyżej. Bez bazy pełny skan ma jedną
  kolejkę. Reguły EVTX, jeśli skonfigurowane, działają na końcu na zapisanych zdarzeniach.

Na obsługiwanych woluminach od 1 GiB niezależne grupy (np. EVTX, MFT, dziennik NTFS
i detektory plików) mogą działać w tym samym czasie. YARA i ClamAV mogą pracować
jednocześnie i rozdzielać swoje pliki między własne procesy. Wspólny budżet takich
równoległych grup to maksymalnie liczba dostępnych procesorów logicznych minus jeden
(co najmniej jeden) i do 80% dostępnej pamięci. Gdy zabraknie zasobów na jednoczesne
uruchomienie grup, Analizator dzieli skan na kolejne partie lub używa trybu
pojedynczego. To nie jest dzielenie jednego pliku .evtx czy jednego rekordu między
procesy. Migawki i niektóre inne widoki obrazu pozostają w trybie pojedynczym.

Pliki systemowe NTFS nie są automatycznie wykluczone. Duży logiczny rozmiar
`/$BadClus:$Bad` może przekroczyć limity YARA, ClamAV lub haszowania. Podgląd tego
strumienia analizuje mapę klastrów zamiast traktować ją jak zwykły plik z danymi.

### Zaszyfrowany plik kluczy odzyskiwania BitLocker

Po poprawnym otwarciu zarejestrowanej partycji można zapisać klucz odzyskiwania w osobnym
pliku `bitlocker-keys.enc` w katalogu sprawy. Ustaw **osobne hasło** (co najmniej 16 znaków;
najlepiej kilka losowo wybranych słów). Klucz szyfrowania jest wyprowadzany z tego hasła
przez Argon2id, a plik jest szyfrowany i uwierzytelniany przez AES‑256‑GCM.

Samo otwarcie sprawy nie wymaga hasła. Po wybraniu nośnika z zapisanym kluczem
Analizator prosi o **hasło pliku** przed próbą otwarcia partycji. W kreatorze pytanie pojawia się
po zatwierdzeniu **Otwórz istniejącą sprawę**, na stronie **Sprawa**. Gdy plik kluczy
został odblokowany i wybierzesz dowód już w sprawie, kreator dla obrazu E01 pomija
stronę **Szyfrowanie**. Analizator sam dopasowuje klucz do zarejestrowanego SHA-256
obrazu, partycji, woluminu i identyfikatora klucza odzyskiwania. Pytanie o klucz pojawia
się tylko wtedy, gdy wybrany wolumin wymaga odblokowania, a zapisany klucz nie pasuje
lub nie działa. Ponowny skan jest domyślnie odznaczony. Plik działa w GUI na macOS, Windows i Linuksie;
po przeniesieniu sprawy i obrazu może być potrzebna rejestracja nowej ścieżki tego samego obrazu.
Hasło i klucze nie trafiają do dziennika ani raportu. Masz do trzech prób podania hasła
do pliku kluczy. Poprawne hasło od razu odblokowuje plik, a **Anuluj** kończy próby.
Żadna próba nie nadpisuje pliku; można nadal odblokować wolumin ręcznie. Jeśli anulujesz pytanie o hasło albo nie ma
pasującego wpisu dla partycji, zobaczysz zwykłe pytanie o klucz BitLockera. Bez hasła
nie odtworzysz pliku kluczy.

Wybierz **Sprawa → Zapomnij zapisany klucz BitLocker**, żeby usunąć wpis dla wybranej
partycji. Bieżące odblokowanie trwa do zamknięcia widoku. Wcześniejsze wpisy w Pęku kluczy
macOS nie są odczytywane, przenoszone ani usuwane automatycznie. Możesz je usunąć samodzielnie
w Dostępie do pęku kluczy. Zapamiętywanie dotyczy kluczy odzyskiwania BitLocker, nie plików
.BEK ani innych typów haseł. **Ten plik nie szyfruje całej sprawy.**

W karcie **Pliki** nad listą widać nazwę obrazu, otwartą partycję, system plików
i informację, czy oglądasz bieżący wolumen, czy migawkę. Wskazanie nazwy obrazu
pokazuje pełną lokalną ścieżkę. Pod wyszukiwarką widać folder zaznaczenia,
a nad prawym panelem nazwę i ścieżkę zaznaczonego pliku.

Na liście domyślnie są nazwa, rozmiar i data modyfikacji. Przycisk **Filtry**
odsłania zakres dat i przełącznik **Więcej kolumn**. Zamknięcie panelu nie
wyłącza filtrów; aktywność widać na przycisku. Po otwarciu widoku jako pierwszy
jest **Podgląd**. Zakładki **Metadane**, **Tekst** i **Hex** nadal są dostępne.

Panel **Sprawa** zwijasz strzałką w jego nagłówku, a przywracasz przyciskiem **Panel sprawy**
na głównym pasku (lub w menu **Widok**). W karcie **Pliki** strzałka nad drzewem zwęża
środkowy panel do listy nazw i zostawia więcej miejsca po prawej. Druga strona strzałki
przywraca wcześniejszy podział, wyszukiwanie i kolumny. Wybrany plik i filtry pozostają bez zmian.

## Aktualizacje

W menu **Pomoc → Aktualizacje** są dwa niezależne przełączniki. Domyślnie oba są wyłączone.
Można też wykonać jednorazowe sprawdzenie z tego samego menu.

- **Reguły i bazy.** Odświeżanie dotyczy tylko zainstalowanych źródeł. Niezmienione archiwa
  nie są pobierane ponownie, a błędne pobranie nie zastępuje działającej bazy. Zmiana
  zainstalowanego wydania NSRL może oznaczać duże pobranie i import. Aktualizacja czeka na
  zakończenie skanu, nie uruchamia ponownie programu, a pasek stanu informuje o jej pracy.
  W terminalu odpowiednik to `analizator rules update --installed-only`.
- **Program.** Pobranie zmian z `cr3pt/analizator` nie zmienia roboczych plików. Aktualizator
  obsługuje instalację `uv tool` z lokalnej kopii oficjalnego repozytorium na gałęzi `main`.
  Jeśli są lokalne zmiany albo gałąź się rozeszła, nie instaluje niczego i nie resetuje plików.
  Zamknij inne okna Analizatora przed aktualizacją programu.

**Zainstaluj i uruchom ponownie** zamyka dopiero bezczynne okno, aktualizuje do zaakceptowanego
commita przez fast-forward i uruchamia program z zapisanymi wynikami ostatniej sprawy.
**Zainstaluj przy następnym zamknięciu** robi to po normalnym zamknięciu, ale nie otwiera okna
ponownie. Instalacja programu nie uruchamia instalatora systemowego i nie pobiera reguł ani NSRL.
Aktualizator używa zatwierdzonego commita z oficjalnej gałęzi, nie podpisanych wydań dystrybucyjnych.
Dziennik ostatniej próby: `updates/last-update.log` w katalogu danych programu
(na macOS: `~/Library/Application Support/analizator`).

## 2. Wybierz detektory

W kreatorze lub po otwarciu wolumenu wybierz **Skanuj**. Dla historii przeglądarek pozostaw zaznaczone `browsers`, dla historii powłoki `shellhistory`, dla mechanizmów autostartu macOS `launchd`. W przykładzie użyto domyślnego zestawu bez dodatkowych baz.

![Okno skanowania z detektorami i polami na bazę skrótów, YARA oraz ClamAV](screenshots/skan.png)

W oknie skanowania i kreatorze Analizator domyślnie wybiera zainstalowane lokalnie zestawy NSRL, YARA i ClamAV. Brakująca baza pozostawia puste pole. Wyczyść pole, aby pominąć bazę w tym skanie, lub wskaż własny plik albo katalog. Pobrane zestawy możesz sprawdzić poleceniem `analizator rules verify`. Dopasowanie do NSRL oznacza obecność skrótu w bazie. Samo w sobie nie rozstrzyga, czy plik jest bezpieczny.

Przy wyniku częściowym przycisk **Pokaż błędy** na pasku stanu otwiera komunikaty z ostatniego skanu.
Ostrzeżenie o pominięciu strumienia z powodu rozmiaru nie oznacza błędu odczytu obrazu.

Po przerwaniu otwórz tę samą sprawę i wybierz to samo źródło, partycję i widok.
Kliknij **Skanuj**. Okno przywróci ostatnie ustawienia niedokończonego skanu
GUI, w tym tryb i użyte bazy. **Rescan** zaczyna od początku. Szczegóły
znajdziesz w [opisie wznawiania](SKAN.md#wznawianie-skanu-dysku-i-pamięci).

### MySQL i MariaDB

Pozostaw włączony detektor `mysql`, aby odczytać z obrazu UUID serwera z `auto.cnf`, dzienniki binarne, ogólne, wolnych zapytań i błędów oraz metadane kont z `mysql.ibd`. Program nie uruchamia serwera. W CLI możesz pominąć ten detektor poleceniem `analizator scan dysk.dd --case Analiza.noindex --no-mysql`.

W wynikach wybierz moduł `mysql`. Otwórz plik źródłowy, np. `binlog.000001`, i odszukaj w tabeli **Binlog** pozycję **Offset** oraz numer **Row**. Porównaj **Before** i **After** przy operacji UPDATE. **GTID** pozwala powiązać zmiany z transakcją. Sprawdź też wpis XID lub COMMIT przed wyciągnięciem wniosku o zatwierdzeniu zmian.

- Nazwy `@1`, `@2` oznaczają kolejne kolumny, gdy w pliku brakuje nazw. Brak pola oznacza, że obraz wiersza go nie zawiera. Wartość `null` oznacza jawny SQL NULL.
- Czas binlogu jest w UTC. Dla czasu lokalnego bez strefy w logu tekstowym sprawdź oryginalny wpis. Nie każdy wpis trafi na oś czasu.
- Po błędzie CRC32 odczyt zatrzymuje się. Sprawdź **Binlog warnings** i [limity odczytu](INTERFACES.md#binlogi-i-dzienniki-mysql).
- Artefakt konta nie zawiera skrótu hasła. Treść SQL i obraz wiersza mogą zawierać dane poufne. Sprawdź je przed udostępnieniem raportu.


### Drzewo procesów

Kliknij prawym przyciskiem plik w **Plikach**, zapisany wynik w **Artefaktach**, **ALERTS**
lub **Niezgodnych typach plików** i wybierz **Pokaż drzewo procesów**. Widok korzysta
z zapisanych wyników EVTX i historii pobrań. Wymaga zapisanego pochodzenia wyniku.
Dla alertu Sigma powiązanego ze zdarzeniem EVTX otwiera kontekst tego zdarzenia.

W tym samym menu i na węzłach drzewa możesz wybrać **Pokaż parent process**
lub **Pokaż child process**. Pierwsza opcja zaznacza bezpośredniego rodzica, druga rozwija
gałąź i udostępnia listę wszystkich bezpośrednich dzieci. Jeśli plik ma kilka dopasowań,
wybierz zdarzenie z górnej listy. Brak zapisanego powiązania nie wyklucza istnienia procesu.

1. Na liście dopasowań sprawdź komputer, czas, pełną ścieżkę i identyfikator zdarzenia.
   Sysmon 11 wskazuje proces tworzący lub nadpisujący plik. Sysmon 1 i Security 4688
   wskazują uruchomienie procesu. Ta sama ścieżka mogła należeć do różnych plików.
2. Przejdź do rodzica i rozwiń procesy potomne. Wybierz proces, a na liście jego zdarzeń
   najedź na wpis, aby podejrzeć szczegóły. Kliknij go, aby zachować szczegóły w panelu
   i wybrać wartość do skopiowania przyciskiem **Kopiuj IoC**.
3. Wybierz **Pokaż na osi czasu**, aby przejść do zaznaczonego zdarzenia. Jeśli brakuje go
   w indeksie, program szuka rekordu w **Archiwum sprawy**. Sprawdź wtedy filtry archiwum.
4. Porównaj ścieżki z pobraniami przeglądarki. Adres strony, odsyłacz i łańcuch pobrania
   są poszlakami. Samo pobranie nie dowodzi wykonania pliku ani złośliwości strony.

Sysmon łączy procesy przez ProcessGuid i ParentProcessGuid na tym samym komputerze i w tym
samym źródle. W Security 4688 dopasowanie PID i ścieżki do wcześniejszego procesu jest hipotezą.
Zdarzenie 4689 zamyka przypisanie PID. Brak zapisu startu, luki w dzienniku i brak litery dysku
ograniczają wnioskowanie. Drzewo nie przypisuje utworzenia pliku na podstawie samej daty MACB.

### Ślady działania ransomware

W skanie wstępnym i pełnym detektor `ransomware` czyta do końca każdy dostępny,
zaalokowany, niepusty plik TXT i MD, niezależnie od nazwy i wielkości liter.
Dla HTML i HTM nadal wybiera nazwy typowe dla notatek. Odczyt jest blokowy.
Historia pliku odróżnia pełny odczyt od błędu. Szybki podgląd nie uruchamia detektora.

W **Artefaktach** lub **ALERTS** wyszukaj `detect.ransomware` w trybie **Szukaj wszędzie**.
Licznik nad tabelą ALERTS dotyczy zapisanych alertów, a nie liczby infekcji.

| Wynik | Znaczenie |
|---|---|
| Niska waga, tylko Artefakty | Samo słowo DECRYPTION może wystąpić w zwykłej dokumentacji. |
| Średnia waga | DECRYPTION ID albo zestaw sygnałów typowych dla notatki, np. informacja o zaszyfrowaniu i dane kontaktowe. |
| Wysoka waga | Podejrzana treść oraz co najmniej trzy pliki z co najmniej dwoma pierwotnymi rozszerzeniami i wspólną nietypową końcówką w tym samym katalogu. |

Detektor uwzględnia m.in. wezwania do zapłaty, kontakt, identyfikatory i groźby ujawnienia danych.
Zapisuje kategorie dopasowań, bez treści notatki. Nie otwiera adresów ani nie wysyła próbek.
Po aktualizacji uruchom ponowny skan, aby sprawdzić pliki przeanalizowane poprzednią wersją.

To poszlaki, nie potwierdzenie zaszyfrowania ani identyfikacja rodziny. Detektor nie odtwarza historii
zmiany nazw i nie obejmuje wszystkich wzorców notatek, języków ani ataków bez notatek. Zwykłe szyfrowanie
woluminu, np. BitLocker, samo nie uruchamia alertu. Zobacz [MITRE ATT&CK T1486](https://attack.mitre.org/techniques/T1486/).
Wyłączenie: odznacz `ransomware` w opcjach skanu lub użyj `analizator scan --no-ransomware …`.


## 3. Sprawdź podejrzany plik

### Interaktywna rekonstrukcja incydentu

Otwórz zakładkę **Incydent**. Po wczytaniu zapisanych wyników program automatycznie
układa datowane zdarzenia od najwcześniejszego. Nie musisz budować eksportu osi czasu.
Podczas skanu bieżące trafienia sprawdzaj w **Trafieniach na żywo**. Kafelki zmieniają
się po odświeżeniu zapisanych artefaktów, w tym po zakończeniu przebiegu.

- Zawęź widok według wagi, modułu, techniki ATT&CK, tekstu lub kolumny. Kafelki
  odpowiadają przefiltrowanej tabeli. Wpisy bez daty pozostają tylko w tabeli.
- Przyciski **Wcześniejsze zdarzenia** i **Późniejsze zdarzenia** zmieniają stronę.
  Jednocześnie widać do czterech kafelków. Wybór datowanego wiersza w tabeli
  przenosi do odpowiedniego kafelka.
- Najedź na kafelek, aby podejrzeć dane. Kliknij, aby zaznaczyć rekord. Możesz
  wybrać **Szczegóły**, **Pokaż na osi czasu** lub wartość z listy i **Kopiuj IoC**.

Panel obejmuje całą sprawę. Przed powiązaniem zdarzeń sprawdź komputer i źródło.
Sąsiednie kafelki mogą pochodzić z różnych dowodów. Do sprawdzenia powiązań
procesów użyj [drzewa procesów](#drzewo-procesów).

#### Powiązania przyczynowe

Po otwarciu zakładki program w tle sprawdza zapisane zdarzenia Windows.
Na kafelku widać liczbę powiązań każdego rodzaju. Kliknij kafelek i wybierz
powiązanie z listy pod nim. Zapis `#12 → #35` wskazuje kierunek od wcześniejszego
artefaktu do późniejszego. Obok numerów widnieje podstawa dopasowania.

| Oznaczenie | Jak je interpretować |
| --- | --- |
| **Automatyczne** | Sysmon łączy uruchomienie procesu z jego działaniem przez `ProcessGuid` albo uruchomienie rodzica i dziecka przez `ProcessGuid` i `ParentProcessGuid`. To zapis relacji procesów, bez oceny ich intencji. |
| **Do weryfikacji** | Security 4688 wskazuje zgodny PID i ścieżkę rodzica lub Sysmon 11 poprzedza uruchomienie z tej samej pełnej ścieżki w Sysmon 1. Sprawdź możliwość ponownego użycia PID, podmiany pliku i luk w logach. |

**Otwórz powiązane zdarzenie** przenosi do drugiego rekordu. Jeśli filtr ukrywa
ten rekord, program szuka go na osi czasu, zachowując filtry panelu.
Analiza wymaga datowanych wpisów z rozpoznanym komputerem i źródłem.
Sama kolejność wpisów nie tworzy powiązania. Brak etykiety nie wyklucza związku.

### Przykład analizy alertu

W **Panelu incydentu** kliknij **Wysoka**. W przykładzie sześć wpisów spełnia filtr. Pierwszy dotyczy `obraz.jpg`. Detektor `extension_mismatch` wskazuje rozbieżność między rozszerzeniem a rozpoznaną zawartością.

![Panel incydentu z wpisem extension_mismatch i identyfikatorem 5](screenshots/incydent.png)

Otwórz **Artefakty** i wpisz `obraz.jpg` w filtr. Porównaj ścieżkę, czas, moduł i szczegóły. ID 5 identyfikuje rekord w tej konkretnej sprawie. Gdy obraz jest dostępny, sprawdź też zawartość pliku w podglądzie. Wybierz **Eksportuj JSON**, aby zachować szczegóły wybranego rekordu.

![Artefakty przed filtrowaniem z kolumnami ID, waga, ścieżka i szczegóły](screenshots/artefakty.png)

### Szukanie fragmentów tekstu w nieprzydzielonej przestrzeni NTFS

Jeżeli znasz nazwę funkcji lub kawałek kodu, ale nie ma go już w drzewie plików,
użyj dokładnego tekstu (bez wyrażeń regularnych):

```bash
analizator carve obraz.E01 --partition 9 --case odzysk.noindex --text 'def nazwa_funkcji' --json
```

Analizator szuka w UTF-8 i UTF-16LE tylko w zakresach, które mapa NTFS pozwala
uznać za nieprzydzielone. Nie odczytuje strumienia `$BadClus:$Bad` w poszukiwaniu
tekstu, nie zmienia obrazu i nie łączy trafień przez przerwy w wolnej przestrzeni.
Próba wymaga bieżącego woluminu NTFS; `--all`, migawki i kopie VSS nie działają w tym trybie.

Pliki `.txt` zawierają oryginalne bajty trafienia i do 256 bajtów czytelnego
kontekstu z każdej strony. `manifest.json` podaje kodowanie, SHA-256 oraz osobno
położenie początku fragmentu i samego trafienia względem partycji i logicznego
obrazu. To fragmenty, nie odtworzone w całości pliki. Parametr `--max-hits` ogranicza
wyniki (domyślnie 1000); gdy istnieją dalsze trafienia, raport zgłasza wynik częściowy.

### Eksport plików i strumieni NTFS (ADS)

W zakładce **Pliki** wybierz plik lub folder i użyj **Eksportuj pliki**. Aby dołączyć ukryte pod nazwą pliku strumienie NTFS, zaznacz **Dołącz alternatywne strumienie danych NTFS (ADS)**. Bez tej opcji eksport folderu pomija ADS. Strumień wybrany bezpośrednio można wyeksportować bez tej opcji.

```sh
analizator export obraz.E01 --case sprawa.noindex --path /Users -r --include-ads
```

Wyniki znajdziesz w `exported/` w katalogu sprawy. ADS trafiają do zwykłych plików `streams/*.bin`, także po włączeniu zachowywania oryginalnych nazw. W `manifest.json` sprawdź plik źródłowy, nazwę strumienia, sumy i ewentualny błąd odczytu. Analizator nie odtwarza ADS w systemie plików komputera.

### Eksport atrybutów rozszerzonych (xattr)

Na obrazie ext2/3/4, APFS lub HFS+ zaznacz **Dołącz atrybuty rozszerzone** w oknie eksportu. W terminalu dodaj flagę `--include-xattrs`. Opcja obejmuje zwykłe pliki i katalogi wybrane w tym eksporcie, w tym katalog źródłowy.

Wartości trafiają do zwykłych plików `xattrs/*.bin`. Manifest wskazuje ścieżkę źródłową, nazwę atrybutu, deklarowany rozmiar i sumy zapisanej wartości. Analizator nie ustawia tych atrybutów w systemie plików komputera. Limit na wartość wynosi 1 MiB lub mniej, jeśli ustawisz mniejsze `--max-size`. Zbyt duże wartości oraz nieobsługiwane wartości przechowywane w zewnętrznym i-węźle ext mają wpis z błędem bez pliku, a nie pusty wynik.

#### Ustal źródło ADS lub xattr w manifeście

`source_view` wskazuje ścieżkę użytego obrazu, rzeczywiście wybraną partycję
(numer, przesunięcie i długość w bajtach), indeks woluminu oraz wybraną migawkę APFS
lub kopię VSS. Nie jest to ponowna weryfikacja skrótu obrazu.
Wiersz ADS albo xattr zawiera `source_entry`: oryginalną ścieżkę i numer rekordu
systemu plików (i-węzeł) **w tym widoku**. `source_record_seq` odsyła do pola `seq`
zwykłego pliku w tym samym manifeście tylko przy jednym dokładnym dopasowaniu obu
pól. Brak pliku głównego w eksporcie, katalog lub niejednoznaczność daje `null`.

`read_status: complete` z rozmiarem zero oznacza rzeczywiście pustą wartość;
`unavailable` oznacza brak zapisanego pliku i brak skrótu, a `partial` oznacza,
że skróty opisują tylko zapisany fragment.

### ALERTS: pojedyncze znaleziska

Zakładka **ALERTS** pokazuje po jednym wierszu na zapisane znalezisko o wadze krytycznej,
wysokiej lub średniej, zaczynając od najważniejszych. Lista korzysta z wyników sprawy, więc
działa również bez podłączonego obrazu i nie uruchamia skanu. Kliknij dwukrotnie znalezisko
albo wybierz **Szczegóły**, aby sprawdzić zapis i jego źródło bez otwierania pliku z bieżącego obrazu.
**Artefakty** nadal pokazują pełną listę, a **Panel incydentu** podsumowanie.
Brak alertów nie jest dowodem braku zagrożeń.

### Czytaj szczegóły wyniku bez składni JSON

Zaznacz artefakt i kliknij **Szczegóły** lub kliknij dwukrotnie komórkę ze szczegółami.
W **Polach rekordu** rozwiń grupę albo listę i zaznacz pole, aby przeczytać jego wartość.
**Cały wiersz** pokazuje także metadane widoczne w tabeli. **Oryginalny JSON** zachowuje
postać komórki do porównania, a **Kopiuj oryginał** kopiuje pełną treść komórki niezależnie
od ograniczeń wyświetlania. To nie jest eksport surowego pliku dowodowego.

W zakładkach **Artefakty** i **Archiwum sprawy** domyślnie widać najważniejsze kolumny. **Więcej kolumn**
pokazuje pola techniczne. Zamiast bloku JSON w głównej tabeli widać krótki opis albo
**Otwórz szczegóły**; kopiowanie i filtrowanie nadal korzystają z pełnych danych.

### Pochodzenie artefaktu i odnośnik w sprawie

Wybierz zapisany artefakt i kliknij **Szczegóły**. Karta **Pochodzenie dowodu**
pokazuje identyfikator artefaktu, zapisany lokalizator oraz podstawę czasu.
Dla EVTX pokazuje także identyfikator dowodu (jeśli w sprawie istnieje pasująca
rejestracja), partycję, ścieżkę dziennika, numer i przesunięcie rekordu.
Dla bezpośrednio powiązanego trafienia reguły lub importu opisuje osobno rekord
EVTX i pochodzenie pól alertu. Brak zapisu pozostaje jawny; otwarty obraz
lub zgodna nazwa pliku nie są podstawą przypisania dowodu. Powiązanie z
rejestracją nie jest ponowną weryfikacją skrótu obrazu.

**Kopiuj odnośnik w sprawie** kopiuje np. `artifact:42`. Liczba odpowiada
kolumnie **ID** w widoku artefaktów (włącz **Więcej kolumn**). Odnośnik
jest ważny tylko w tej sprawie; nie zawiera ścieżki hosta ani nazwy dowodu.
**Oryginalny JSON** nadal umożliwia odczyt i kopiowanie zapisanych danych.

## 4. Ustal kolejność zdarzeń

Jeśli zaczynasz od alertu, kliknij go prawym przyciskiem i wybierz **Oś czasu →
Pokaż pełną historię pliku**. Jeśli zaczynasz od incydentu, zaznacz datowany wpis
i wybierz **Pokaż na osi czasu**. Sprawdź źródło i strefę czasową przed porównaniem zdarzeń.

| Widok | Kiedy go użyć |
| --- | --- |
| **Oś czasu** | Do analizy jednego źródła. Wybierz numer dowodu, partycję, wolumin i właściwą migawkę. W tym widoku możesz prześledzić historię pliku lub procesu, zawęzić czas i zapisać zakładkę. |
| **Archiwum sprawy** | Do przeglądania datowanych artefaktów całej sprawy, także bez przypisania do źródła dyskowego. Tu możesz wczytać istniejący eksport JSON lub po otwarciu woluminu wybrać **Zbuduj eksport z dysku…**. |

Od etapu I program zapisuje czasy plików MACB w indeksie sprawy. Podczas skanu
otwarta oś odświeża się po zapisie kolejnych partii. Po anulowaniu pozostają
zatwierdzone wyniki. Wznów skan, aby uzupełnić brakujące dane. Jeśli starsza
sprawa nie ma indeksu MACB, do odtworzenia pełnej osi potrzebny jest ponowny
skan dysku. Dotychczasowe wyniki możesz nadal przeglądać w archiwum.

### Jak ustalić, skąd pochodzi plik

Podmenu **Oś czasu** znajdziesz pod prawym przyciskiem w **Plikach**, **Artefaktach**,
**ALERTS**, **Niezgodnych typach plików** i na węźle [drzewa procesów](#drzewo-procesów).
Na samej osi kliknij zdarzenie prawym przyciskiem. Przejście wymaga jednoznacznego
źródła dla pliku lub wpisu w indeksie dla wybranego artefaktu.

1. Wybierz **Pokaż pierwsze wystąpienie** lub **Pokaż ostatnie wystąpienie**.
   Program zaznaczy najstarszy lub najnowszy datowany wpis z historii pliku.
   Najwcześniejszy ślad może pochodzić np. z pobrania. Jeśli szukasz czasu
   utworzenia z metadanych systemu plików, użyj osobnej opcji
   **Przejdź do utworzenia pliku na osi czasu** opisanej w [menu wyników](#menu-kontekstowe-wyników-i-lokalny-llm).
2. Wybierz **Pokaż źródło pobrania** i sprawdź adresy zapisane przez przeglądarkę.
   Następnie wybierz **Pokaż proces, który utworzył plik**. Zdarzenie Sysmon 11
   może oznaczać zarówno utworzenie, jak i nadpisanie pliku.
3. Na znalezionym zdarzeniu wybierz **Pokaż pełną historię procesu**,
   **Pokaż aktywność użytkownika** lub **Pokaż powiązane połączenia sieciowe**.
   Możesz też zaznaczyć wpis, wybrać rodzaj powiązania na dole osi i kliknąć **Koreluj**.
4. Na datowanym wpisie wybierz **Pokaż łańcuch wcześniejszych zdarzeń** albo
   **Pokaż następstwa tego zdarzenia**. Sprawdź identyfikatory procesu i rodzica
   oraz komputer. Zgodność ścieżki, sesji lub czasu sama nie dowodzi związku przyczynowego.
5. Aby zobaczyć również inne zdarzenia z tego źródła, wybierz **Zawęź czas**.
   Dostępne są zakresy ±1 s, ±5 s, ±30 s i ±5 min. W opcji **Własny przedział…**
   wpisz liczbę sekund po każdej stronie zdarzenia.

### Szczegóły zdarzenia i kopiowanie IoC

Na osi czasu lub na liście zdarzeń procesu najedź na wpis, aby zobaczyć podgląd.
Kliknij wpis, aby szczegóły pozostały widoczne po odsunięciu kursora. Na liście
obok **Kopiuj IoC** wybierz pole i kliknij przycisk. Do schowka trafi sama wartość,
bez nazwy pola. Przycisk jest nieaktywny, gdy lista jest pusta.

| Zdarzenie | Co sprawdzić |
| --- | --- |
| Zapytanie DNS | Nazwę domeny w `QueryName` oraz poszczególne odpowiedzi w `QueryResults`, jeśli dziennik je zawiera. |
| Połączenie sieciowe | Docelowy adres IP, port i nazwę hosta. Możesz skopiować sam adres lub parę adres i port, np. `192.0.2.10:443`. Pole `Initiated` określa kierunek. Jeśli go brakuje, program pokazuje ogólne określenie „Połączenie sieciowe”. |
| Utworzenie zadania harmonogramu | Na osi sprawdź nazwę `TaskName` w zdarzeniu Security 4698 albo TaskScheduler 106. Osobny wpis **Definicja zadania w Harmonogramie** pokazuje URI lub ścieżkę i dostępne akcje. Sama definicja nie potwierdza wykonania zadania. |

### Wykres, zakładki i kompletność danych

- Wyszukaj fragment ścieżki, nazwę procesu, użytkownika, IP lub URL.
  Tabela pokazuje do 300 wpisów na stronę. Licznik nad wykresem obejmuje cały
  wybrany zakres. Użyj przycisków **Poprzednia strona** i **Następna strona**.
- Kliknij słupek wykresu, aby otworzyć jego przedział. Wysokość słupków ma skalę
  logarytmiczną. Zaznacz zdarzenie i wybierz **Przybliż** lub **Oddal**.
  **Wszystkie zdarzenia** przywraca pełny zakres bieżącego źródła.
- Wybierz **Oznacz zdarzenie** lub **Oznacz przedział** i wpisz opis. Zakładki
  są zapisane w bazie sprawy. Wybierz opis z listy **Zakładki**, aby wrócić do czasu
  zdarzenia lub przedziału. Zakładka przedziału zapisuje granice czasu, bez filtrów wyszukiwania.
- Sprawdź liczbę artefaktów bez czasu, plików bez MACB i błędów operacji ostatniego
  przebiegu. Porównaj te liczby z ostrzeżeniami skanu. **Anomalie czasowe** pomagają
  znaleźć m.in. zmiany czasu utworzenia, rozbieżności zegarów i luki w numeracji EVTX.
  Sama luka nie przesądza o usunięciu wpisów.

Więcej informacji zawierają [opis indeksu osi czasu](TIMELINE-INDEX.md)
i [przewodnik po znacznikach MACB](MACB.md).

### Czas w artefaktach i na osi

Strefa wybrana w GUI oraz `timeline --tz` zmieniają wyłącznie widok pola `timestamp`.
Obok istniejącego zapisu w CSV/JSON dochodzą cztery pola:
`timestamp_utc` (czas rekordu na osi), `source_time` (zachowany zapis źródłowy),
`source_time_utc` (niezależna konwersja tylko z rozpoznanym przesunięciem)
i `source_zone_status` (podane przesunięcie, nieznana strefa lub brak zapisu).
Czas trafienia w pliku eksportu może się różnić od czasu powiązanego zdarzenia EVTX;
nie zastępuj jednego drugim.

Klasyczny syslog i authlog bez przesunięcia zachowują oryginalny zapis, a rok
z mtime jest tylko wskazówką. Takiego wpisu nie umieszczamy na chronologicznej osi,
ale jest widoczny w Artefaktach. Stare wpisy tych dwóch parserów bez zapisanego
czasu źródłowego wymagają ponownego skanu, aby wiarygodnie trafić na oś.
Nie przepisujemy ich w bazie. Brak czasu tekstowego w pozostałych parserach,
np. dla natywnych znaczników liczbowych, oznacza brak takiej reprezentacji,
nie domyślną strefę analityka.

W szczegółach wyniku (**Cały wiersz**) osobno widać podstawę daty, rozdzielczość
zapisu zdarzenia i rozdzielczość zapisu źródła. W CSV/JSON służą do tego
`timestamp_basis`, `timestamp_precision_ns` i `source_precision_ns`.

Kolumna **Status rekordu EVTX** w Artefaktach, Archiwum sprawy i Powiązaniach rozróżnia
rekord aktywny, odzyskany z wolnego miejsca w bloku oraz rekord spoza liczby bloków
zadeklarowanej w nagłówku pliku. Odzysk z dodatkowych bloków jest przydatny np. wtedy,
gdy Windows nie zdążył zaktualizować nagłówka. Nie potwierdza to jednak, że rekordy
należą do aktywnego dziennika. Podgląd i eksport rozróżniają te przypadki; w CSV/JSON
pole `evtx_record_status` ma wartość `active`, `recovered`,
`outside_declared_chunks` albo `unknown`.

Rekordy spoza zadeklarowanego zakresu pozostają dostępne do przeglądania i dopasowania
pojedynczych reguł. Nie zasilają korelacji logowań ani agregacji reguł EVTX.
Istniejąca baza sprawy nie jest przepisywana. Żeby ponownie ocenić wyniki starszego
skanu, wykonaj skan w **nowej sprawie**; ponowny skan w tej samej sprawie zachowuje
również stare wyniki.

FILETIME ma jednostkę 100 ns; pole **TimeCreated** i zapasowy czas z nagłówka
rekordu EVTX są rozróżniane w nowo odczytanych zapisach. Nie oznacza to,
że zegar był tak dokładny. Dla źródła tekstowego rozdzielczość wynika
z zapisu, nie z liczby cyfr wyświetlanych przez Analizator. Brak podstawy
lub rozdzielczości pozostaje jawny. Brak daty nie jest epoką uniksową:
prawdziwy znacznik równy zero pozostaje na osi.

### Rekordy źródłowe korelacji

W **Logowaniach sieciowych** wybierz sesję, możliwe przejście między hostami, trafienie reguły
EVTX albo pozostały alert. **Rekordy źródłowe** pokazują wszystkie zapisane odnośniki, nie tylko
najnowsze zdarzenie. Identyfikatory brakujących rekordów są wypisane osobno. **Pokaż rekord
źródłowy** otwiera szczegóły nawet wtedy, gdy oś czasu ma włączone filtry. W Logowaniach i
Powiązaniach **Pokaż dowód źródłowy** wyświetla wpis z rejestru sprawy bez otwierania obrazu.

Nowy skan wiąże EVTX z wpisem tylko wtedy, gdy ścieżka skanowanego obrazu ma dokładnie jedną
rejestrację w sprawie. To pochodzenie zapisu, nie ponowna weryfikacja bajtów. Wpis pozostaje
widoczny po odłączeniu obrazu; starsze rekordy bez zapisanego powiązania nie są dopasowywane
na podstawie nazwy dziennika ani aktualnie otwartego obrazu.


### Zakres dzienników EVTX

W **Logowaniach** przycisk **Zakres dzienników EVTX** pokazuje zapisane rekordy całej sprawy,
niezależnie od filtrów osi. Wiersz rozróżnia zapisany dowód, identyfikator źródła skanu,
partycję/wolumen/migawkę, plik, i-węzeł, kanał oraz status rekordu. Przedział UTC
to najwcześniejszy i najpóźniejszy zapis w danej grupie, nie zakres kompletnego pozyskania.
Rekordy aktywne i odzyskane mają oddzielne wiersze. Brak czasu i brak powiązania z dowodem
są jawne; starsze rekordy bez identyfikatora źródła nie dostają wspólnego przedziału.
Lista dowodów bez powiązanych rekordów nie rozstrzyga, czy kanał był niedostępny,
pominięty, pusty czy jeszcze nie został zeskanowany.

### Notatki o aliasach hostów i zegarach

W **Logowaniach** wybierz rekord EVTX albo wynik korelacji, a następnie
**Notatka analityka → Możliwy alias hosta** lub **Możliwa różnica zegarów**.
Zapisz przesłankę i niepewność; przy rozbieżności czasu wskaż też kierunek różnicy.
Wpis trafia do **Notatek i tagów** jako adnotacja do konkretnego rekordu i jest audytowany.
Nie łączy hostów, nie przelicza czasów i nie zmienia korelacji ani ich wagi.

### Przesłanki korelacji logowań

Dla nowych sesji i alertów przycisk **Pokaż przesłanki korelacji** oddziela warunki, które
zostały spełnione, od tego, czego reguła nie weryfikuje (np. zgodności zegarów lub kompletności
logów). Wersjonowane pole `basis` jest też w wyniku `correlate --json`; raport HTML pokazuje
wyjaśnienie tekstowo. To nie jest ocena, czy logowanie było autoryzowane. Starsze zapisane wyniki
bez przesłanek pozostają bez zmian. Ponowne uruchomienie `correlate --json` może wyjaśnić bieżący
wynik na tym samym materiale, ale nie dopisuje przesłanek do wcześniejszego alertu.

Analizator nie koryguje automatycznie rozbieżności zegarów między hostami. Dla alertu o
możliwym przejściu między hostami czas użycia poświadczeń musi poprzedzać czas logowania
docelowego według zapisanych czasów; remis, odwrotna kolejność i przekroczenie okna nie
spełniają tego warunku. Zgodność IP i nazwy konta to osobna obserwacja, nie dowód przejścia.
Członek agregatu Chainsaw bez przesunięcia strefy pozostaje bez powiązania czasowego,
nawet jeśli czas podsumowania agregatu podaje UTC.

`unavailable_checks` liczy przypadki, w których wybranych warunków nie dało się sprawdzić:
np. brak czasu, użytecznego zdalnego IP, identyfikatora sesji lub pasującej sesji źródłowej.
Liczniki opisują rekordy dostępne w sprawie. Nie są liczbą wykrytych alertów ani dowodem, że
brakujących zdarzeń nie było. Jeden rekord może zasilić więcej niż jeden licznik.



## 5. Dołącz zrzut RAM, jeśli jest dostępny

W kreatorze wybierz zrzut pamięci. Wyniki znajdziesz na karcie **Pamięć**. W terminalu najpierw sprawdź format, a następnie zapisz wyniki w tej samej sprawie.

```bash
analizator memory info host.lime
analizator memory scan host.lime --case APFS-Demo.noindex --examiner Demo --progress
```

Dla surowego pliku bez nagłówka potwierdź pochodzenie zrzutu. Błąd braku systemu plików sam nie wystarcza do rozpoznania RAM.

## 6. Przygotuj raport

Wybierz **Raport**, format HTML, PDF lub JSON i nowy plik docelowy. W oknie
**Sprawdź raport przed zapisem** przejrzyj próbki, limit wierszy i ustawienie
dołączania odpowiedzi LLM. Raport obejmuje całą sprawę. Do zapisania widocznych
wierszy po filtrowaniu użyj **Eksportuj widok…** w Artefaktach lub Archiwum sprawy.
[Przewodnik po eksporcie i przekazaniu wyników](DFIR-48-50-RAPORT.md) opisuje też
tworzenie i weryfikację manifestu.

W terminalu możesz wygenerować raport i sprawdzić dziennik.

```bash
analizator report --case APFS-Demo.noindex --out APFS-Demo.noindex/raport.pdf --examiner Demo
analizator audit-verify APFS-Demo.noindex/audit.jsonl
```

Wynik `OK` dotyczy łańcucha wpisów audytu. Integralność obrazu sprawdzaj osobno, porównując sumy z rejestracji. Przy błędzie zachowaj dziennik i komunikat diagnostyczny. Przed przekazaniem raportu sprawdź zakres danych, autorstwo [reguł zewnętrznych](LICENCJE.md) i ewentualne pominięcia.

### Parametry raportu i skanu

Raport pokazuje strefę czasu, limit szczegółowych wierszy artefaktów i stan
opcji LLM. Wpis audytu `report_export` zapisuje też format, czas wygenerowania
i głowę audytu zweryfikowaną przed eksportem. Łącznie z sumą wyjściowego
pliku ułatwia to powtórzenie ustawień, nie obiecuje identycznego pliku bajt w bajt.

Z zapisanego audytu raport może odtworzyć bezpieczny podzbiór ustawień skanów
dyskowych: partycję, wolumen, sposób odczytu, włączone detektory, znany skrót
reguł YARA i limit ClamAV. Nie kopiuje poleceń, ścieżek programów, nazw migawek,
argumentów ani sekretów ze środowiska. Gdy audyt się nie weryfikuje,
zestawienie parametrów nie jest pokazywane. Ustawienia startu same nie dowodzą,
że skan został dokończony.


### Ile workerów używa skan wstępny?

Na zwykłym obrazie dysku, niezależnie od formatu kontenera, od woluminu
o wielkości co najmniej 1 GiB faza **NSRL** może haszować pliki równolegle.
Przechodzi drzewo katalogów raz i przydziela paczki bez wczytywania całego
obrazu. Limit to liczba procesorów dostępnych dla aplikacji minus jeden
(nie mniej niż jeden), z budżetem pamięci do 80% dostępnego RAM-u dla tej
fazy. Proces odczytujący drzewo też liczy się do limitu. Pamięć jest
przydzielana na żądanie, nie z góry.

Na małym woluminie albo gdy są zasoby na mniej niż cztery procesy,
pozostaje jeden worker. Wolumin odblokowany kluczem BitLockera korzysta
z tych samych progów: każdy worker otwiera tę samą partycję w piaskownicy.
Klucz nie trafia do kolejki z plikami, raportu ani do argumentów procesu.
VeraCrypt, zaszyfrowany DMG, migawki i odczyt żywego urządzenia pozostają
seryjne. Po fazie skrótów pasek pokazuje liczbę workerów, jeśli użyto puli.

Sygnatury plików, YARA i ClamAV mogą równolegle badać różne pliki z dużego
woluminu. Dotyczy to skanu wstępnego i pełnego. Każdy silnik korzysta z osobnych procesów
w piaskownicy, bez dzielenia pliku na fragmenty do dopasowania reguł.
Przy włączonej kolejności NSRL skanery kończą etap II przed
przejściem do etapu III. Nie wznawiają ukończonego etapu po
przerwaniu. Liczba workerów pojawia się w oknie **Postęp skanów**;
ClamAV może wybrać mniej procesów, ponieważ na każdy przypada osobna baza
sygnatur i przestrzeń robocza w pamięci. Przy zbyt małym budżecie skan
pozostaje seryjny.

EVTX, TCC, KnowledgeC, .DS_Store, Mach-O, minidumpy, profile macOS,
pozycje działające w tle (BTM) i Biome mogą dzielić niezależne pliki między
procesy jednego etapu. Pojedynczy plik EVTX nadal czyta jeden proces.
Kolejka wyników jest ograniczona, ale liczny dziennik nie musi mieścić
wszystkich zdarzeń w pamięci na raz. Wznowienie może przejść z puli do
jednego procesu bez ponownego odczytu zapisanych już plików. Detektory
składające dane z całego woluminu, np. MFT i USN, pozostają niepodzielone.

Gdy system plików pozwala listować bezpośrednią zawartość katalogów,
TCC sprawdza tylko systemowe `/Library` i katalogi `Library` użytkowników
pod `/Users`, schodząc do znanej lokalizacji bazy. Nie przechodzi np.
`/Windows` ani dokumentów użytkowników. Błąd lub niejednoznaczność
odczytu przywraca pełne wyszukiwanie; wznowienie rozpoczętego etapu
weryfikuje zapisany punkt na zwykłym przejściu drzewa.

Samo wyszukiwanie plików wejściowych ma osobny licznik przejrzanych
wpisów i kandydatów. Dlatego etap może wykazywać postęp mimo zera kandydatów
i pustej listy **Skanowane teraz pliki**. Rzadkie detektory wybierające pliki
po ścieżce (np. TCC) używają na ten etap do dwóch procesów, a nie całej
puli. Pozostałe procesy mogą dostać następny etap. Silnik plikowy może
uruchomić mniejszą pulę, jeżeli procesy lub RAM są chwilowo zajęte.

Niezależne detektory strukturalne trafiają do kolejki w ustalonej
kolejności. Po zwolnieniu miejsca scheduler uruchamia kolejny etap, jeśli
mieści się on w budżecie CPU i RAM-u; nie czeka na zakończenie statycznie
przydzielonej grupy. Detektor, który korzysta z całego woluminu, nadal
widzi go w całości. Sąsiednie etapy NTFS korzystające z mapy ścieżek
MFT zachowują jeden wspólny odczyt tej mapy. Przy zwykłym skanie dysku
nie ma osobnego zliczania plików tylko na potrzeby paska postępu.
Bez znanej liczby plików interfejs pokazuje postęp bez szacowanego końca.
Każdy niezależny etap zapisuje wyniki razem z własnym punktem wznowienia.
Kolejność zapisu odzwierciedla dostępność wyników, nie kolejność na liście etapów.
Bufory wyników pozostają ograniczone. Tryb wznowienia z zapisanego kursora
sygnatur oraz awaryjny odczyt po wyczerpaniu pamięci zachowują ścieżkę seryjną.

Sygnatury plików mają na starcie pierwszeństwo. Pula otrzymuje co najmniej
80% miejsc z limitu **liczba rdzeni minus jeden**, zaokrąglone w górę i
liczone łącznie z procesem odczytującym drzewo plików (np. 14 z 17 przy
18 rdzeniach). Na pozostałych miejscach startują kolejne etapy strukturalne.
Gdy pula sygnatur zakończy pracę, jej miejsca stają się dostępne dla
oczekujących detektorów w ramach wspólnego budżetu. Jeśli pamięci nie
wystarcza na wspólną grupę, najpierw pracuje największa pula sygnatur, jaka
mieści się w budżecie, albo jeden proces. YARA i ClamAV mogą
korzystać z tej samej kolejki i ruszyć, gdy dojdzie ich kolej i są wolne
procesy oraz pamięć, bez czekania na zakończenie wszystkich
detektorów strukturalnych. Jeżeli w budżecie nie mieści się nawet
najmniejsza pula kolejnego silnika, dostaje osobny plan po tej grupie. Podział nie
oznacza rezerwacji 80% RAM-u dla samych sygnatur.

Na systemach z odczytem pozycyjnym (`pread`) niezależne żądania do zwykłego
pliku RAW i kontenerów ze stałym zestawem deskryptorów nie czekają na jedną
wspólną blokadę. System korzysta z własnej pamięci podręcznej; Analizator
nie kopiuje całego obrazu do RAM-u przed skanem. Niestosujące `pread`
źródła i katalogowe sparsebundle nadal chroni blokada. Piaskownica
workerów, zakres dozwolonych bajtów i dostęp tylko do odczytu są bez zmian.

## Analiza próbek w VM (prototyp)

Zakładka **VM** pokazuje, czy środowisko jest gotowe, nieskonfigurowane czy
niedostępne. Jeśli go brakuje, opcje analizy pozostają widoczne i po użyciu
pokazują instrukcję konfiguracji. Nie ma zastępstwa na hoście.

W otwartej sprawie kliknij prawym przyciskiem plik archiwum i wybierz
**Sprawdź dokumenty i skrypty w tym archiwum (VM)…**. To analiza statyczna
PDF, Office, RTF i PowerShell, bez uruchamiania zawartości. Ograniczenia
formatów i wymagania aktualizacji obrazu gościa opisano poniżej.

[Zakres, ograniczenia i procedura testu VM na Apple silicon](VM.md).
