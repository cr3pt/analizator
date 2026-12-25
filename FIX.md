# FIX.md — plan poprawek bezpieczeństwa Analizatora

Punkt odniesienia: [przegląd statyczny main, 23.12.2026](https://github.com/cr3pt/analizator/commit/496ce1fd16ce0b30338266231a1a828afdb872b1). Poniżej zachowano pierwotny plan i kryteria akceptacji. Stan wdrożenia znajduje się w osobnej tabeli. Wyniki przeglądu nie oznaczają incydentu ani potwierdzenia działania na wszystkich platformach. Przed każdym PR-em sprawdź bieżący main i otwarte zmiany, aby nie dublować prac.

| Kolejność | Priorytet | Zadanie |
| --- | --- | --- |
| 1 | Wysoki | FIX-01: zgodność manifestu rozpakowania z odczytem i zapisem |
| 2 | Wysoki | FIX-02: spójne zakończenie skanu i wpisu w audycie |
| 3 | Średni | FIX-03: zapis wyłącznie w zatwierdzonym katalogu |
| 4 | Średni | FIX-04: świadoma zgoda na przekazanie kontekstu sprawy do LLM |

## Stan wdrożenia — 25.12.2026

| Pozycja | Co jest na `main` | Co pozostało |
| --- | --- | --- |
| FIX-01 | Jeden uchwyt źródła i rozliczanie faktycznie zapisanych bajtów ([#290](https://github.com/cr3pt/analizator/pull/290)); GUI używa wyniku bieżącego zadania ([#294](https://github.com/cr3pt/analizator/pull/294)). | Sprawdzenie z rzeczywistym workerem systemowym. |
| FIX-02 | Trwały stan finalizacji i odzyskanie przerwanej aktualizacji audytu ([#291](https://github.com/cr3pt/analizator/pull/291), [#294](https://github.com/cr3pt/analizator/pull/294)). | Testy obejmują kontrolowane przerwania zapisu, nie utratę zasilania ani naprawę historycznych uszkodzeń. |
| FIX-03 | Zapis względem uchwytów na POSIX ([#292](https://github.com/cr3pt/analizator/pull/292)) i atomowa publikacja manifestu ([#295](https://github.com/cr3pt/analizator/pull/295)). Na Windows zapis względem uchwytów, bez nadpisywania, wyłącznie w lokalnym katalogu NTFS ([#300](https://github.com/cr3pt/analizator/pull/300)). | Dwa testy natywne na Windows 11 / NTFS: zapis i zgodność manifestu oraz wybór wyniku bieżącego zadania w GUI. Nie uruchomiono ich przed scaleniem. Zob. [instrukcję testów](docs/INTERFACES.md#rozpakowywanie-archiwow-t-048-pakiet-unpack). |
| FIX-04 | Zgoda i wybór kategorii kontekstu ([#293](https://github.com/cr3pt/analizator/pull/293)); prywatny plik tymczasowy przy zapisie klucza ([#295](https://github.com/cr3pt/analizator/pull/295)). | Lokalna historia nadal zachowuje wysłany prompt i odpowiedź. Adres lokalny nie gwarantuje pracy offline. |

Po ponownym audycie [#295](https://github.com/cr3pt/analizator/pull/295) rozróżnia wyniki akwizycji zweryfikowane, niezweryfikowane i niezgodne. Historyczny test gotowego AppImage obejmował kompilację i `--version`; zgodnie z [aktualnym zakresem](docs/ROADMAP-DFIR.md#f-stabilność-wydania-5160) nie budujemy ani nie walidujemy gotowego AppImage.

25.12.2026 [natywna próba CLI na macOS 15.8.3 arm64](docs/VALIDATION.md#stan-macos) potwierdziła czystą instalację, odczyt qcow2/ext2 przez Seatbelt, lokalny eksport, raport i audyt. Nie była to próba rozpakowania archiwum z FIX-01/FIX-03, natywnego GUI ani Windows. Oddzielnie pozostają m.in. natywna próba Linux/AD1 z Landlock, Windows/NTFS oraz aktualizacja Pillow, gdy będą dostępne zgodne pakiety z poprawką.

[DFIR-58](docs/VALIDATION.md#dfir-58-raport-przy-braku-miejsca) sprawdził ochronę poprzedniego raportu przy zasymulowanym braku miejsca. Nie jest to próba utraty zasilania ani natywny test rozpakowania. [Macierz DFIR-59](docs/VALIDATION.md#dfir-59-macierz-potwierdzonych-możliwości) rozdziela wdrożone funkcje, testowe I/O oraz potwierdzoną izolację systemową.

## FIX-01 — Manifest rozpakowania

**Problem.** [Rozpoznawanie, haszowanie i przekazywanie archiwum do workera](src/analizator/unpack/run.py) nie korzystają z jednego otwarcia. [Zapis wyników](src/analizator/unpack/writer.py) nie sprawdza liczby zapisanych bajtów przed uwzględnieniem całej porcji w sumie.

**Zmiana.** Rozpoznawaj, haszuj i czytaj archiwum przez ten sam otwarty uchwyt, z odczytem pozycyjnym lub synchronizacją na każdej platformie. Sprawdzaj stan źródła przed i po pracy; wykryta zmiana przerywa operację bez publikowania manifestu sukcesu. Tam gdzie wymagane jest zapewnienie niezmienności, użyj zatwierdzonego źródła tylko do odczytu lub migawki, nie samych metadanych. Obsłuż częściowe zapisy i błędy zapisu; do potwierdzonej długości i sumy wliczaj wyłącznie zapisane bajty. Nie oznaczaj niekompletnego pliku jako poprawnego.

**Akceptacja.** Dla małych syntetycznych ZIP i archiwum jednoplikowego porównaj rozmiar i sumę niezależnie odczytanego pliku wyjściowego z manifestem. W teście jednostkowym zasymuluj krótszy zapis oraz błąd wejścia/wyjścia. Sprawdź odmowę potwierdzenia źródła zgłoszonego przez warstwę odczytu jako zmienione. Po błędzie nie pozostaje finalny plik ani manifest udanego rozpakowania dla niepełnego wyniku.

## FIX-02 — Trwałe zakończenie skanu

**Problem.** [Publikacja wyników SQLite i wyczyszczenie stanu wznowienia](src/analizator/scan_resume.py) poprzedzają [zapis zdarzenia końcowego](src/analizator/commands_fs.py). Poprawna baza i poprawny łańcuch [dziennika audytu](src/analizator/audit.py) nie wystarczają do potwierdzenia wzajemnej spójności.

**Zmiana.** Zapisuj trwały identyfikator przebiegu i stan finalizacji razem z wynikami w transakcji SQLite. Rozróżnij zatwierdzenie wyników bazowych od wykonania opcjonalnych reguł EVTX. Przy ponownym otwarciu uzgadniaj zapis końcowy bez duplikatów i bez dopisywania sukcesu, gdy wynik etapu jest nieznany. Zachowaj historię celowego Rescan; nie przepisuj istniejących wpisów audytu. Migracja ma zachować możliwość otwarcia istniejących spraw.

**Akceptacja.** W tymczasowej sprawie porównaj zwykły Scan z kontrolowanym przerwaniem przed zatwierdzeniem bazy, po zatwierdzeniu przed wpisem końcowym i po wpisie przed zamknięciem polecenia. Po ponownym otwarciu użyj Scan, nie Rescan. Sprawdź kompletność wyników, stan wznowienia, stan reguł EVTX, poprawność łańcucha oraz najwyżej jeden wpis końcowy na przebieg. To test odporności na przerwanie procesu, nie deklaracja odporności na utratę zasilania.

## FIX-03 — Zakotwiczony katalog wyjściowy rozpakowania

**Problem.** [Walidacja katalogów i zapis](src/analizator/unpack/writer.py) są oddzielnymi operacjami. Wymóg dotyczy również sprzątania plików częściowych i zmiany ich uprawnień, nie tylko otwarcia do zapisu.

**Zmiana.** Domyślnie twórz nowy prywatny katalog; zachowaj zasady macOS dotyczące .noindex. Operacje wykonuj względem zatwierdzonego uchwytu katalogu, odmawiaj przechodzenia przez dowiązania i punkty ponownej analizy. Na platformie bez bezpiecznej ścieżki odmów zapisu do katalogu, którego nie można tak zabezpieczyć. Zachowaj brak nadpisywania i bezpieczne sprzątanie.

**Akceptacja.** Zwykła struktura z podkatalogami rozpakowuje się poprawnie. Istniejące pliki pozostają nietknięte, a nieobsługiwany katalog docelowy jest odrzucany z czytelnym komunikatem. Oceniaj osobno Linux, macOS i Windows; nie oznaczaj platformy jako sprawdzonej na podstawie testu z innej.

## FIX-04 — Poufność danych sprawy w funkcjach LLM

**Problem.** [Sprawdzenie adresu loopback](src/analizator/llm/endpoint.py) ogranicza połączenie Analizatora, lecz nie gwarantuje, że usługa nie przekazuje dalej [kontekstu sprawy](src/analizator/llm/run.py). Pełny prompt i odpowiedź są też zapisywane lokalnie.

**Zmiana.** Przed wysłaniem pokaż punkt docelowy i kategorie danych, umożliw wyłączenie notatek i metadanych identyfikujących oraz wymagaj wyraźnej zgody. Nie opisuj usługi jako offline wyłącznie na podstawie adresu. Osobno określ retencję pełnych promptów i odpowiedzi; nie zmieniaj bez zgody historycznych rekordów.

**Akceptacja.** Z atrapą lokalnej usługi potwierdź brak żądania po odmowie, zgodność wysłanych kategorii z wyborem oraz brak sekretów w logach. GUI i CLI stosują te same zasady.

## Zasady wdrożenia

- Małe oddzielne PR-y; FIX-01 i FIX-02 jako pierwsze. Zmiany w tym samym module skoordynuj z otwartymi PR-ami.
- Testy na syntetycznych danych w tymczasowych sprawach, bez eksportu materiału dowodowego i bez wyłączania sandboxa. Zapisz sprawdzony commit, platformę, wyniki i pominięcia.
- Zamkniętego [R1 z #193](https://github.com/cr3pt/analizator/issues/193), naprawionego w [#194](https://github.com/cr3pt/analizator/pull/194), nie otwieraj od nowa. Ten plan nie potwierdza testów produkcyjnego AppImage, macOS ani Windows i nie przywraca D1/D2.
