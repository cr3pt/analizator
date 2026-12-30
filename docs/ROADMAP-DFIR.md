# Analizator: plan rozwoju DFIR

Punkt odniesienia: [main po #309](https://github.com/cr3pt/analizator/commit/64cfa1edabda0a686cc664ee11d6905a0f048ff4).
Cel: od zabezpieczonego materiału przejść do wniosku, który drugi analityk może sprawdzić. Wynik ma wskazywać źródło, sposób uzyskania i ograniczenia. Alert to hipoteza, a brak trafienia nie dowodzi braku aktywności.

Plan obejmuje **60 kandydatów na samodzielne zmiany na main** (zakres 50–70). Numery opisują kolejność i kryteria, nie wymuszają sztucznego dzielenia kodu. Każdy punkt zaczyna się od sprawdzenia main, otwartych PR i historii. Gdy funkcja już działa, zalicz lukę jako pokrytą, nie dopisuj drugiej implementacji. Zależne zadanie z niedostępną platformą, próbką lub niepotwierdzonym formatem oznacz jako zablokowane; kontynuuj niezależne. Jeżeli nie ma wystarczającej liczby wartościowych zmian, zakończ wcześniej.

## A. Przyjęcie dowodu i niezmienność (01–10)

- [x] **01** Wybór lokalnego NTFS przez wspólne okno Qt bez natywnego podglądu ([#302](https://github.com/cr3pt/analizator/pull/302)); natywna próba logiki rozpakowania w DFIR-54.
- [x] **02** Windows GUI po odrzuceniu katalogu przed rozpakowaniem pozwala wybrać inny, zachowując wskazane archiwum. Bez automatycznej zmiany celu.
- [x] **03** Odczytowe `evidence-status` rozdziela wynik historycznej weryfikacji od dostępności ścieżki; nie modyfikuje zapisów sprawy.
- [x] **04** Zakres skrótów jest jawny w CLI, audycie i nowych manifestach rozpakowania; przegląd sprawy nie domyśla się pochodzenia.
- [x] **05** Przed analizą odrzuć zestaw E01/Ex01, gdy ostatni dostępny segment wymaga kolejnego; w AD1 podaj brakujący plik z zestawu zadeklarowanego w nagłówku. Nieznany znacznik nie potwierdza kompletności.
- [x] **06** Oznacz niedostępną zapisaną ścieżkę przy ponownym otwarciu; w GUI udostępnij odczytowy przegląd pozostałych lokalizacji. Nie wyszukuj i nie podmieniaj dowodu po nazwie.
- [x] **07** Odczyt stanu sprawy rozróżnia pełny odczyt źródła, sektory zastąpione zerami i brak danych. Nowe akwizycje zachowują znane zakresy w audycie.
- [x] **08** Manifest ADS/xattr wskazuje widok obrazu i źródłową ścieżkę z i-węzłem, a przy jednoznacznym dopasowaniu także wiersz pliku głównego. Pusta wartość, brak wartości i odczyt częściowy mają osobne statusy.
- [x] **09** Regresja CLI akwizycji, odczytu i eksportu próbki ext4 używa niezależnych skrótów i sprawdza je przed oraz po. [Wariant loopback i odrębna próba natywna](VALIDATION.md#dfir-09-od-akwizycji-raw-do-manifestu-eksportu).
- [x] **10** Regresja przerwania RAW/E01 i ponownego odczytu sprawy. Niepełne pliki nie są rejestrowane, ponowna próba zachowuje starsze fragmenty, a brak wpisu końcowego nie daje statusu zweryfikowany.

**Odbiór:** kopia częściowa, brakujący segment i pełny, zweryfikowany obraz nigdy nie mają tego samego statusu.

## B. Import detekcji i pochodzenie (11–20)

- [x] **11** [Profile eksportu Zircolite v4.11.0](ZIRCOLITE-EXPORT.md) sprawdzone na kodzie wydania i wynikach jego CLI. Wzorce odróżniają rekordy źródłowe, odnośniki i samą liczność.
- [x] **12** [Import podsumowań alertów Zircolite](ZIRCOLITE-EXPORT.md#wniosek-dla-importu-analizatora) z domyślnego JSON, bez przypisywania do EVTX i bez fikcyjnych członków.
- [x] **13** [Dopasowanie członków Zircolite](ZIRCOLITE-EXPORT.md#wniosek-dla-importu-analizatora) używa ścisłej ścieżki EVTX współdzielonej z Chainsaw i własnego czasu członka, nigdy czasu alertu.
- [x] **14** [Pochodzenie importu](DETEKCJA.md#pochodzenie-importu) zapisuje wersję parsera, rozpoznany profil i SHA-256 eksportu oddzielnie od wersji silnika.
- [x] **15** [Podgląd importu w CLI](DETEKCJA.md#podgląd-importu) liczy możliwe dopasowania, duplikaty i przyczyny pominięcia wierszy bez zapisu do SQLite i audytu.
- [x] **16** [Atomowy zapis importu](DETEKCJA.md#zapis-importu) w SQLite: blokada zapisu obejmuje końcową deduplikację i wszystkie nowe wpisy.
- [x] **17** [Odzyskiwanie audytu importu](DETEKCJA.md#zapis-importu): oczekujący wpis zapisuje się razem z wynikami i jest dopisywany raz po przerwaniu, bez przepisywania historii.
- [x] **18** [Liczniki importu w GUI i CLI](DETEKCJA.md#liczniki-importu) odróżniają powtórzone pozycje, potwierdzone powtórzenia z wcześniejszych eksportów i brak pewnego powiązania.
- [x] **19** [Ponowne dopasowanie po skanie EVTX](DETEKCJA.md#ponowne-dopasowanie-po-skanie-evtx) zapisuje osobną relację bez zmiany źródłowego trafienia.
- [x] **20** [Regresja całej ścieżki importu](DETEKCJA.md#regresja-całej-ścieżki-importu) łączy skan binarnych EVTX, trzy profile eksportu, podgląd, ponowny import i weryfikację zapisanej sprawy.

**Odbiór:** można wytłumaczyć, skąd pochodzi każde trafienie, dlaczego jest powiązane i dlaczego ewentualnie nie utworzono nowego wpisu.

## C. Oś czasu i korelacje (21–30)

- [x] **21** [Czas oryginalny, UTC i strefa źródła](OBSLUGA.md#czas-w-artefaktach-i-na-osi) są rozdzielone w GUI oraz eksporcie; klasyczny syslog i authlog nie otrzymują zgadywanej strefy.
- [x] **22** [Podstawa daty i rozdzielczość](OBSLUGA.md#czas-w-artefaktach-i-na-osi) są jawne w szczegółach i eksporcie; prawdziwa epoka odróżnia się od braku czasu.
- [x] **23** [Aktywny, odzyskany lub nieznany status EVTX](OBSLUGA.md#czas-w-artefaktach-i-na-osi) jest widoczny w Artefaktach, na osi, w Powiązaniach i w eksporcie CSV/JSON.
- [x] **24** [Z wyniku korelacji do każdego zapisanego rekordu EVTX i jego dowodu](OBSLUGA.md#rekordy-źródłowe-korelacji); brakujące odnośniki są jawne.
- [x] **25** [Przesłanki i ograniczenia istniejących korelacji logowań](OBSLUGA.md#przesłanki-korelacji-logowań) oraz liczniki brakujących danych; bez zmian progów i decyzji reguł.
- [x] **26** [Regresja rozbieżnych zegarów i nieznanej strefy](OBSLUGA.md#przesłanki-korelacji-logowań): syntetyczne osobne EVTX, granica okna co 100 ns, brak czasu, brak GUID i członek agregatu bez strefy.
- [x] **27** [Zakres obserwowanych rekordów EVTX](OBSLUGA.md#zakres-dzienników-evtx): daty, kanały i brak powiązania według źródła, nie według nazwy komputera. To nie deklaracja kompletności.
- [x] **28 (zamknięty w ograniczonym zakresie)** [Korelacja logowania w syntetycznych EVTX obu hostów](VALIDATION.md#dfir-28-para-rzeczywistych-dzienników-logowań): poprawne powiązanie zgodnej sesji i brak powiązania przy innym GUID. Próbę na dwóch rzeczywistych systemach Windows odłożono.
- [x] **29** [Notatka o aliasie hosta lub możliwej różnicy zegarów](OBSLUGA.md#notatki-o-aliasach-hostów-i-zegarach) jest audytowaną hipotezą przypisaną do rekordu, bez zmiany danych ani korelacji.
- [x] **30** Regresja ponownego otwarcia sprawy, także z pamięcią podręczną: stabilna kolejność przy równym czasie, bez utraty rekordów. Skok z korelacji zachowuje identyfikator artefaktu.

**Odbiór:** każda relacja wraca do materiału, a niepewność jest widoczna przed wyciągnięciem wniosku.

## D. Reguły, pokrycie i limity (31–40)

- [x] **31** [Porównanie sześciu reguł Sigma z przypiętym Chainsaw](DFIR-31-SIGMA.md): cztery zgodne próby i dwie różnice wskazujące utratę spacji w projekcji danych.
- [x] **32** [Wersjonowane kategorie pomijania reguł EVTX](DETEKCJA.md#powody-pomijania-reguł-evtx) w CLI i audycie, odrębne od wadliwych lub niepełnych zdarzeń.
- [x] **33** [Zachowanie odstępów w projekcji tekstu do Sigma](DFIR-31-SIGMA.md#dfir-33-poprawka-i-powtórzenie-porównania): zgodne próby dodatnie, ujemne i brak pola na tym samym EVTX.
- [x] **34** [Porównanie Hayabusa i Chainsaw na tych samych rekordach i regułach](DFIR-34-SILNIKI.md): pięć zgodnych prób i dwie różnice przy końcowych spacjach.
- [x] **35** [Rozróżnienie brakującego i pustego UserID w regułach Chainsaw](DFIR-34-SILNIKI.md#dfir-35-brakujący-a-pusty-identyfikator-użytkownika-w-regułach-tau): usunięto dwa fałszywe trafienia, zachowano trafienia kontrolne.
- [x] **36** [Porównanie z wersjonowanym Zircolite](DFIR-36-ZIRCOLITE.md): zgodne trafienia po obsłużeniu diagnostyki niedomkniętego okna; brakujące pola zachowują odrębne liczniki.
- [x] **37** [Pochodzenie zestawu reguł EVTX](DETEKCJA.md#zestaw-reguł-zapisany-przy-wyniku-evtx): identyfikator i SHA-256 przy nowych trafieniach, w JSON i audycie bez nadpisywania historii.
- [x] **38** YARA-X na granicy bloku i pliku 64 MiB: te same pozycje co bezpośrednio w YARA-X, zakres i skrócone listy raportowane.
- [x] **39** Zakres YARA-X w JSON i audycie: osobno limity, brak analizy wnętrza archiwów i surowej nieprzydzielonej przestrzeni oraz błędy odczytu.
- [x] **40** [Pomiar i ograniczenie szczytowej pamięci YARA-X](DFIR-40-YARA-POMIAR.md): 37,5% mniej RSS na identycznym pliku 64 MiB, identyczne trafienia i pokrycie.

**Odbiór:** liczba trafień ma kontekst wersji reguł, materiału, błędów i zakresów pominiętych.

## E. Praca analityka i przekazanie wyników (41–50)

- [x] **41** [Pochodzenie w szczegółach artefaktu](OBSLUGA.md#pochodzenie-artefaktu-i-odnośnik-w-sprawie): zapisany lokalizator, dowód i źródło pól; brak powiązania pozostaje jawny.
- [x] **42** Odnośnik `artifact:ID` kopiuje tylko identyfikator artefaktu w danej sprawie, bez nazwy ani ścieżki dowodu.
- [x] **43** [Eksport widoku Artefaktów i Archiwum sprawy](DFIR-48-50-RAPORT.md#eksport-widoku): widoczne wiersze z zastosowanymi filtrami, źródłem i zakresem UTC, oddzielone od raportu sprawy.
- [x] **44** [Wnioski analityka](WNIOSKI-RAPORT.md): jawne, podpisane oddzielnie od alertów w HTML/PDF, ze źródłem i ograniczeniami.
- [x] **45** [Parametry raportu i skanu](OBSLUGA.md#parametry-raportu-i-skanu): ustawienia eksportu w audycie, wybrane ustawienia skanu w raporcie bez poleceń, ścieżek programów i sekretów.
- [x] **46** [Manifest przekazania](DFIR-48-50-RAPORT.md#manifest-przekazania): wersjonowany zakres, rozmiary i SHA-256 wybranych eksportów; bez kopiowania dowodów lub pamięci.
- [x] **47** [Weryfikacja manifestu](DFIR-48-50-RAPORT.md#weryfikacja) tylko do odczytu: wynik zgodny, brak, różnica lub niemożliwy odczyt. Zgodność nie dowodzi autentyczności.
- [x] **48** [Podgląd przed zapisem raportu](DFIR-48-50-RAPORT.md#sprawdź-przed-zapisaniem): zakres i próbki danych, limit wierszy oraz jawna, domyślnie wyłączona opcja LLM.
- [x] **49** [Porównanie znaczenia raportów HTML/PDF/JSON](DFIR-48-50-RAPORT.md#porównaj-formaty): te same sprawdzone fakty, brak czasu i status audytu; ograniczenia PDF opisane.
- [x] **50** [Odtworzenie wniosku z raportu i manifestu](DFIR-48-50-RAPORT.md#odtwórz-wniosek): niezależny odczyt bajtów i rekordu 755 z publicznego EVTX.

**Odbiór:** odbiorca wie, co dostał, czego nie dostał i jak sprawdzić wybrany wniosek bez zaufania do samego alertu.

## F. Stabilność wydania (51–60)

- [x] **51** [Macierz weryfikacji](VALIDATION.md#dfir-515255-co-rzeczywiście-potwierdza-próba): jednostki, testowe I/O, natywny worker i czysta instalacja opisane osobno.
- [x] **52** [Krótka regresja CLI](VALIDATION.md#krótka-próba-czystej-instalacji): potwierdzona na macOS arm64; Linux zablokowany przed odczytem przez Landlock w środowisku testowym.
- [x] **53** [Natywny Linux/AD1](VALIDATION.md#dfir-53-natywny-linuxad1): zainstalowane koło, workery Landlock/seccomp, cztery segmenty FTK, rejestracja i audyt sprawy. [#397](https://github.com/cr3pt/analizator/pull/397).
- [x] **54** [Windows 11 ARM64 / NTFS](VALIDATION.md#dfir-54-windows-11-arm64--ntfs): odmowa złego celu, manifest z sumą i wybór obrazu z bieżącego zadania ([#398](https://github.com/cr3pt/analizator/pull/398)).
- [x] **55** [Natywny scenariusz macOS](VALIDATION.md#stan-macos): worker Seatbelt, lokalny eksport i audyt w czystej instalacji CLI na macOS 15.8.3 arm64.
- **56 (poza zakresem)** Nie budujemy, nie publikujemy i nie walidujemy gotowego AppImage w ramach planu. Nie liczymy tego jako zaliczonej próby; sprawdzamy zwykłą instalację i natywny worker osobno.
- **57 (poza zakresem)** Nie sprawdzamy zgodności wstecznej ani otwierania spraw ze starszych wersji przed rozpoczęciem użytkowania produktu. Sprawa utworzona na czystej instalacji bieżącej wersji pozostaje częścią testu końcowego (60).
- [x] **58** [Raport przy braku miejsca](VALIDATION.md#dfir-58-raport-przy-braku-miejsca): 2500 artefaktów, zasymulowane ENOSPC po częściowym zapisie, brak uszkodzonego raportu i niezmieniony dowód.
- [x] **59** [Macierz możliwości i ograniczeń](VALIDATION.md#dfir-59-macierz-potwierdzonych-możliwości) i [stan FIX](../FIX.md#stan-wdrożenia--25122026) rozróżniają testowe I/O, natywną izolację, próby zablokowane i wyłączenia.
- [x] **60** [Końcowa próba z bazą](VALIDATION.md#dfir-60-porównanie-końcowe-z-bazą): zgodny wynik na macOS arm64/Seatbelt, raporty i audyt zweryfikowane osobno. Punkt 28 zamknięto po próbie syntetycznej; próba natywna została odłożona. Bez publikowania wydania.

**Odbiór:** procedura działa na wskazanych platformach albo jawnie mówi, czego nie potwierdzono.

## Zasady scalania i śledzenia

- Jeden cel PR i zgodne z nim testy. Istotna zmiana w zachowaniu wymaga regresji przez właściwe wejście GUI/CLI lub wskazania konkretnej brakującej platformy. Dla zmian platformowych brak próby podczas developmentu nie oznacza, że można ogłosić ich walidację.
- Przed scaleniem: sprawdź bazę, dokładny HEAD, diff, testy i stan dostępnych kontroli GitHub. Nie omijaj ochrony gałęzi i nie scalaj po nieudanych wymaganych kontrolach. Jeśli repo nie uruchamia CI, podaj rzeczywistą weryfikację lokalną. Nie zmieniaj zaufanych domyślnych ustawień izolacji ani polityki prywatności.
- Oznacz PR numerem planu, a status zapisuj tutaj lub w łatwo rozpoznawalnym PR/commicie. Łącz bliskie punkty, rozdzielaj większe tylko gdy oba kroki są użyteczne. Nie licz zmian osób trzecich ani pustych aktualizacji statusu jako własnej realizacji.
- Nie wykonuj działań na żywych celach. Testuj na materiałach publicznych, syntetycznych lub wyraźnie autoryzowanych. Nie wysyłaj dowodów poza sprawę i nie uruchamiaj niezaufanych plików. Nie zastępuj nieznanej wartości domysłem tylko dla lepszego pokrycia.
- Historyczne [PLAN](PLAN.md), [FIX](../FIX.md) i zadania [zamknięte](ZAMKNIETE.md) zachowują własny zakres. #215 nie jest częścią tej serii. Rozwój w Rust albo kolejny format jest środkiem, nie celem.
- Zakończ po rozliczeniu etapów, osiągnięciu 70 użytecznych commitów albo gdy zostaną wyłącznie rzeczy zablokowane. W podsumowaniu wymień zmiany na main, odstępstwa i nieuruchomione próby, nie sam licznik.
