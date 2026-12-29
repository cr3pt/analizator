# Analiza wyników i praca offline

[Dokumentacja](README.md) · [Pierwsza sprawa](OBSLUGA.md) · [Formaty podglądu](FORMATY.md#podgląd-zawartości)

## Przeglądanie dowodów

- Na karcie Pliki wyszukuj fragment nazwy lub ścieżki w całym wolumenie. Wyszukiwanie
  w treści wymaga sprawy. Działa w tle, zapisuje trafienia w artefaktach i obejmuje
  UTF-8 oraz UTF-16LE. Limit to 1 GiB na plik, 100 trafień na plik i 10 000 łącznie.
- Kolor katalogu oznacza jego bezpośrednią zawartość. Szary oznacza pusty katalog,
  niebieski same podkatalogi, zielony same pliki, fioletowy oba rodzaje.
  Domyślny kolor pozostaje przy braku danych. Metadane zawierają typ z sygnatury.
- Kliknij nagłówek kolumny, aby filtrować. W podglądzie bazy filtr dotyczy bieżącej
  strony. W drzewie katalogi pozostają widoczne, aby nadal można było je rozwinąć.
- Kliknij **×** u góry podglądu pliku, aby go zamknąć. W zakładce **Pliki**
  zaznaczenie zostaje; **Pokaż podgląd pliku** przywraca panel.
- Ctrl+F (na macOS Cmd+F) szuka w widocznym podglądzie. Tryby całego pliku
  przeszukują surowe bajty UTF-8 albo hex. Kolejne trafienia otwierają odpowiedni wiersz Hex.
- Kopiuj komórkę lub użyj Ctrl+C / Cmd+C na zaznaczeniu. Eksport pliku lub folderu
  otworzysz z menu podręcznego. Na karcie Artefakty zaznacz wiersz i wybierz Eksportuj JSON.
  W terminalu użyj `analizator export-artifact 42 --case sprawa.noindex --out wynik.json`.

Autor: Cr3pT[MM] 2026

## Rozszerzona oś czasu (Super Timeline)

Karta łączy datowane artefakty całej sprawy, w tym pamięć i dzienniki, ze zdarzeniami
MACB z jednego wybranego eksportu dysku. Przy otwieraniu sprawy program wybiera
ostatnio zmodyfikowany eksport. Możesz zmienić plik albo wybrać same artefakty.
Przycisk budowania osi tworzy nowy eksport dla otwartego wolumenu.

Kopie artefaktów w eksporcie są pomijane. Tabela pokazuje aktualne wpisy bazy po
odświeżeniu sprawy. Osobny licznik wskazuje, ile artefaktów nie miało daty. Użyj
kolumn pochodzenia, modułu, ważności i ATT&CK oraz filtra czasu. ID wskazuje rekord
w sprawie, do którego można dodać notatkę lub tag.

Zobacz [oś czasu MACB w praktyce](MACB.md): jak odczytać znaczniki
plików i sprawdzić, co działo się wokół podejrzanego archiwum.

## Panel incydentu

Liczniki obejmują całą sprawę, również artefakty bez daty. Kliknij poziom ważności,
wybierz moduł lub technikę ATT&CK i zawęź tabelę tekstem. Domyślnie najpierw widać
najwyższą wagę przypisaną przez detektory, a w jej obrębie najnowsze wpisy.
Wybierz datowany wpis i kliknij **Pokaż na osi czasu**, aby przejść do jego ID.
Filtry osi pozostają aktywne. Każdy zapisany artefakt jest liczony osobno,
również po ponownym skanowaniu. Waga znaleziska sama nie potwierdza incydentu.

## Korelacje

Otwórz **Korelacje**, aby pogrupować artefakty całej sprawy według wspólnego
SHA-256, identyfikatora binarnego, URL, ścieżki lub polecenia. GUID procesu
porównywany jest w obrębie nazwy komputera, a PID między wtyczkami dla tej samej
ścieżki zrzutu. Grupa wymaga różnych typów źródeł albo tego samego SHA-256
pod różnymi ścieżkami. Powtórne skany mogą zwiększyć liczebność grupy.

Wybierz grupę, sprawdź pola w dolnej tabeli i przejdź z datowanego wpisu na oś czasu.
Wspólna wartość może wystąpić na wielu komputerach lub w różnych okresach.
Zweryfikuj źródło i czas przed wyciągnięciem wniosków. Grupy są wyliczane
lokalnie po otwarciu zakładki i nie zmieniają zapisanych artefaktów.

## Ciekawe pliki i Złośliwe pliki

Otwórz wolumin i wybierz **Ciekawe pliki** obok raportu. W tle powstaje lista
przydzielonych plików z bieżącej partycji, woluminu lub migawki. Obejmuje do
200 000 dopasowań. Zakładki z licznikami pojawiają się tylko dla znalezionych
kategorii. Filtry korzystają z nazw i rozszerzeń. Na przykład plik
`places.sqlite` może pojawić się w historii przeglądarek i bazach danych.
DoubleExt obejmuje też legalne nazwy wieloczłonowe.

Dwuklik otwiera podgląd. Zaznacz plik do 32 MiB i wybierz **Analiza statyczna**,
żeby policzyć SHA-256 i sprawdzić zawartość. Skrypty dokumentu i makra nie są
uruchamiane. Wynik można przeszukiwać klawiszem Enter i kopiować. Odczyt
obiektów PDF obejmuje m.in. skrypty JavaScript i nazwy załączników. W dokumentach
Office sprawdzane są m.in. powiązania zewnętrzne, VBA i osadzone obiekty.
Sprawdź komunikaty o błędach, limitach i brakujących narzędziach.

- `python -m pip install '.[gui,documents]'` instaluje dodatki pypdf i oletools
  (olevba, oleid, mraptor, rtfobj). Opcja `.[all]` również je zawiera.
- Ustaw `ANALIZATOR_DOCUMENT_TOOLS` na bezwzględną ścieżkę zaufanego katalogu
  ze skryptami `pdfid.py`, `pdf-parser.py` i `oledump.py`. Używaj zweryfikowanych
  kopii narzędzi. Nie wskazuj katalogu z badanymi plikami.
- Lista załączników przez `pdfdetach -list` wymaga Popplera. Na Linuksie
  program korzysta z bubblewrap i prlimit w /usr/bin, a na macOS z sandbox-exec
  i Popplera z Homebrew. Przy braku izolacji narzędzie jest pomijane z komunikatem.
  Na Windows pozostaje analiza obiektów PDF przez pypdf.
- Opcjonalny ClamAV korzysta z lokalnej biblioteki i bazy systemowej lub
  zainstalowanej w Analizatorze. Nie wysyła plików do sieci.

**Do sprawdzenia** grupuje sygnały wymagające oceny. **Złośliwe pliki**
pojawiają się przy trafieniach ClamAV o wysokiej wadze albo zgodności z listą
szkodliwych skrótów w sprawie. Dwuklik pokazuje szczegóły. Przycisk wyszukania
na bieżącym woluminie wymaga sprawdzenia źródła, bo ścieżki mogą się powtarzać.
Ręczne analizy są tymczasowe. Zmiana woluminu usuwa je z widoku. Wyniki pełnych
skanów zapisane w sprawie są wczytywane niezależnie od wybranej partycji.

## Historia przeglądarek

Wybierz **Ciekawe pliki → HISTORIA PRZEGLĄDAREK**. Dwuklik w bazę albo
**Wizyty i pobrania** otwiera przeszukiwalną tabelę z maksymalnie 50 000
rekordów wybranego pliku. **Podgląd** otwiera sam plik. Można to zrobić
bez ponownego skanowania sprawy. Odczyt ręczny nie dopisuje zdarzeń do bazy sprawy.

Obsługiwane są bazy SQLite Chromium, Firefoksa i Safari, starszy plik
History.plist i kontenery History w WebCache Windows. Skan rozpoznaje też
profile Windows. Skan i „Wizyty i pobrania” korzystają z odczytu stron SQLite
bez limitu rozmiaru bazy lub WAL i uwzględniają zatwierdzone ramki dostępnego
WAL. Osobny „Podgląd” nadal ma własne ograniczenia. Dzienniki transakcyjne
ESE nie są odtwarzane. Dla starszego index.dat dostępny jest podgląd pliku.

## Eksport wyników pamięci

Wybierz wiersz w zakładce **Pamięć** i kliknij **Eksportuj znaleziska**.
Pełny rekord JSON zawiera zapisane pola artefaktu bez skrótu z tabeli.
Eksport wszystkich znalezisk obejmuje jeden zrzut, niezależnie od filtrów,
w tym powiązania, wyniki YARA i Volatility. Eksport BIN dotyczy dokładnych
trafień wyszukiwania z pozycją i długością. Odczytuje zrzut w celu weryfikacji
SHA-256 i może potrwać. Nie rekonstruuje całych plików z samych nagłówków.

## Opisy ATT&CK

Najedź na identyfikator w tabeli lub w selektorze technik panelu incydentu.
Wbudowane wskazówki po polsku działają bez internetu. Aby pobrać opisy i listy
platform dla dodatkowych technik, zaktualizuj katalog attack-enterprise w oknie
reguł. Wcześniej zbudowane katalogi mogą nie zawierać opisów.

## Powrót do analizy

Otwórz tę samą sprawę (.noindex). Artefakty i trafienia pełnego wyszukiwania są w pliku case.db.
Po zamknięciu lub zmianie sprawy program zapamiętuje ostatnią kartę, źródło, filtry i sortowanie
głównych tabel. Nie zapisuje w ustawieniach hasła do obrazu.

- **Ciekawe pliki** budują indeks przy pierwszym otwarciu zarejestrowanego woluminu.
  Indeksowanie uruchamia się też w tle po udanym skanie dysku w GUI, jeśli ten sam wolumin
  jest nadal aktywny i nie trwa inna analiza dokumentów. Pierwsze przejście wymaga odczytu
  nagłówków plików. W starszej sprawie może być potrzebne ponowne policzenie SHA-256.
- **Indeks sprawy** działa również po odłączeniu obrazu. Wybierz zapisany wolumin i wpisz
  frazę. SQLite FTS5 przeszukuje ścieżki i pierwsze 64 KiB wybranych plików tekstowych
  (m.in. TXT, MD, LOG, CSV, JSON, XML, HTML). Bez FTS5 program szuka podciągu przez SQL.
  Filtry kolumn dotyczą bieżącej strony 500 wpisów. Zaznacz plik, by zobaczyć metadane,
  zapisany raport lub historię. Odczyt pozostałej treści i eksport oryginału wymagają obrazu.
- **Pliki → Zawartość plików** wyszukuje w obrazie z limitami 1 GiB na plik i 10 000 trafień.
  Identyczne zapytanie korzysta z zapisanych identyfikatorów, także dla zera trafień.
  Stare trafienia bez powiązania z zapytaniem pozostają w Artefaktach. Ponowne uruchomienie
  wyszukiwania z CLI czyta obraz. Ręczna analiza statyczna odświeża raport.
- **Przebuduj indeks** sprawdza SHA-256 i tworzy nową bazę plików. Przerwanie nie zastępuje
  poprzedniej bazy. **Rescan** dotyczy skanowania artefaktów. Przy zwykłym otwarciu program
  sprawdza zapisany SHA-256, ścieżkę, metadane segmentów, partycję, wolumin i migawkę,
  bez ponownego haszowania wszystkich danych.

Pliki volume-*.sqlite i analysis.sqlite w katalogu sprawy zawierają dane pochodne, w tym
fragmenty treści, raporty, korelacje i zapytania. Nie są szyfrowane przez program. Chroń
i archiwizuj cały katalog jak materiał dowodowy, również gdy obraz źródłowy jest zaszyfrowany.
