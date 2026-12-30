# Eksport widoku, raport sprawy i przekazanie wyników

Wybierz [eksport widoku](#eksport-widoku), aby zapisać przefiltrowane wiersze,
lub [raport](#sprawdź-przed-zapisaniem), aby podsumować sprawę. Przed przekazaniem
wybranych plików przygotuj [manifest](#manifest-przekazania).

## Eksport widoku

**Eksportuj widok…** w kartach **Artefakty** i **Archiwum sprawy** zapisuje nowy
plik JSON w kolejności tabeli po filtrach. Nie eksportuje wszystkich danych
sprawy nawet wtedy, gdy żadnego filtra nie ustawiono. To przenośne
zestawienie widocznych wierszy: nie zawiera kolumny ścieżek, surowych szczegółów
artefaktów, tagów ani notatek. Nie pobiera obrazów ani pamięci.

JSON ma wersjonowany zakres `schema_version: 1`, `scope: "table_view"`
i typ widoku (`artifacts`/ `timeline`). Zapisuje zastosowane wyszukiwanie,
dopuszczone wartości kolumn, kolejność, strefę wyświetlania, źródła widoku
i dwa odrębne przedziały czasu:

- `filters.date`: granice UTC faktycznie zastosowanego filtra, włącznie z
  podaną nanosekundą; zapisane są już rozstrzygnięte granice, nie tekst
  edytowany w polu daty. Archiwum uwzględnia wybrany rodzaj daty (MACB);
  w tabeli artefaktów filtr działa według znacznika zdarzenia.
- `observed_time_range`: najwcześniejszy i najpóźniejszy czas w zapisanych
  wierszach oraz ich liczba bez czasu. Brak wierszy z czasem to `null`,
  a nie potwierdzenie braku zdarzeń w sprawie. Archiwum pomija
  artefakty niedatowane. Stan `sources.disk_events` odróżnia brak wyboru
  od wczytanego lub niedostępnego zestawu zdarzeń dyskowych.

**Wartości filtrów są częścią pliku.** Mogą zawierać tekst wprowadzony lub
wybrany przez analityka, w tym wyszukiwany fragment ścieżki lub szczegółu.
Uwzględnij to przy przekazywaniu pliku. Raport z menu **Raport** jest
osobną operacją dla całej sprawy: nie stosuje filtrów tabel. Eksport
pojedynczego artefaktu to również osobne polecenie.

## Sprawdź przed zapisaniem

Polecenie **Raport** w GUI pozwala wybrać HTML, PDF lub JSON, a potem
pokazuje okno **Sprawdź raport przed zapisem**. Widać format, miejsce
zapisu, strefę czasu, liczność głównych sekcji oraz próbki ścieżek
dowodów, źródeł artefaktów i treści notatek lub wniosków. Próbki pochodzą
z lokalnej bazy sprawy, odczytanej bez zapisu. Każda kategoria
pokazuje najwyżej trzy skrócone wpisy; nie otwiera plików dowodowych.

Można ustawić limit wierszy artefaktów (ten sam co `report --max-rows`)
oraz zdecydować o dołączeniu **zapisanych** odpowiedzi LLM. Ta opcja jest
domyślnie wyłączona, a gdy nie ma odpowiedzi, jest niedostępna. Podgląd nie
czyta zapisanych promptów i odpowiedzi, nie uruchamia modelu ani połączeń
sieciowych. Dołączenie odpowiedzi dotyczy istniejącego lokalnego wyniku
raportu i nie wysyła go dalej. **Anuluj** nie zapisuje raportu i nie dodaje
wpisu audytu.

Podgląd nie jest pełną kopią ani anonimizacją. Raport obejmuje całą sprawę,
a nie bieżące filtry tabel. Limity nie ukrywają notatek, lokalnych ścieżek
ani danych osobowych z innych sekcji: podsumowania nadal liczone są z całej
sprawy. Wygenerowany plik korzysta z jej bieżącego stanu; jeśli sprawa
zmieniła się od momentu pokazania podglądu, wynik może być inny.
Przed przekazaniem sprawdź ostateczny plik. Tryb CLI pozostaje skryptowalny
i nie otwiera okna.

## Porównaj formaty

```sh
analizator report --case sprawa.noindex --out raport.json --tz UTC
```

Tak jak HTML i PDF, JSON korzysta z tych samych ustawień limitu i wyboru LLM.
`schema: "analizator.case-report"`, `version: 1` oznaczają uporządkowane bloki
raportu, a nie zrzut bazy sprawy. `audit_integrity` opisuje wynik weryfikacji
audytu wejściowego. JSON zapisuje brak czasu jako `null`; w HTML i PDF pole
pozostaje puste. HTML pokazuje tekst jako tekst, a nie znaczniki. PDF używa
widocznych zapisów znaków spoza WinAnsi i może zawijać lub skracać długie
komórki tabel; JSON jest dogodniejszy do dalszego porównywania pól.
Wynik testu dotyczy zgodności znaczenia sprawdzonych pól, nie wyglądu,
całego alfabetu ani identyczności bajtowej formatów.

HTML, PDF i JSON sprawdzono niezależnymi czytnikami na kopiach tej samej
sprawy, z tym samym wejściowym audytem. Porównano zdarzenie z precyzyjnym
czasem, artefakt bez czasu, tekst z dowodu (w tym znacznik HTML, znak
spoza WinAnsi i znak sterujący) oraz stan poprawnego i uszkodzonego audytu.

## Manifest przekazania

Manifest `handoff.json` opisuje **wybrane, gotowe wyniki**, nie kompletną sprawę
ani kopię dowodów. Narzędzie niczego nie wysyła, nie tworzy archiwum, nie
kopiuje ani nie rozpakowuje plików. Nie otwiera też bazy sprawy, nie przeszukuje
katalogów ani nie dołącza automatycznie obrazów lub zrzutów pamięci.
Eksporty przygotowujesz wcześniej i umieszczasz w osobnym katalogu przekazania.

### Przygotowanie

1. Wybierz eksporty (np. CSV z filtrem i raport PDF), przejrzyj ich zawartość,
   nazwy i osadzone metadane. Usuń z przeznaczonej do przekazania kopii dane,
   które nie powinny trafić do odbiorcy. **`--reviewed` potwierdza Twój przegląd,
   nie wykonuje anonimizacji; nazwa i rozszerzenie nie weryfikują zawartości.**
2. Podaj każdą nazwę oddzielnie. W opisie zakresu zaznacz zastosowane filtry
   lub przedział czasu ze strefą oraz czego brakuje, bez wklejania danych
   osobowych, notatek, kluczy ani lokalnych ścieżek:

   ```sh
   analizator handoff-create ./przekazanie.noindex \
     --file logowania.csv --file raport.pdf \
     --scope 'Logowania typu 3: 10:00–11:00 UTC; bez notatek i danych pamięci' \
     --reviewed
   ```

3. Przekaż **tylko wymienione pliki i manifest** uprawnionemu odbiorcy. Inne
   pliki w katalogu nie są częścią przekazania i nie są sprawdzane. Na macOS
   domyślna ochrona Spotlight wymaga katalogu `.noindex` lub jawnego wyjątku.

Schemat v1 zapisuje typ zakresu `selected_results`, opis, nazwy bez ścieżek,
bajty i SHA-256. Dopuszczone są tylko zwykłe pliki CSV, TSV, HTML, JSON,
Markdown, PDF i TXT, bez podkatalogów, aliasów i dowiązań. Rozmiary są ograniczone
do 256 plików, 256 MiB na plik i 1 GiB łącznie. Manifest nie nadpisuje istniejącego
pliku i jest publikowany dopiero po odczytaniu wybranych wyników. Używaj zaufanego,
lokalnego katalogu; na Windows wymagany jest lokalny NTFS. Na POSIX tworzony
manifest ma prawa prywatne, a na Windows dziedziczy uprawnienia katalogu.

### Weryfikacja

```sh
analizator handoff-verify ./przekazanie.noindex --json
```

Weryfikacja nie zapisuje plików, nie łączy się z siecią i nie uruchamia
parserów eksportów. Nie wychodzi poza wskazany katalog. Raportuje każdy plik
oddzielnie:

- `match`: rozmiar i SHA-256 zgadzają się z manifestem;
- `missing`: pliku nie ma;
- `mismatch`: inny rozmiar lub skrót;
- `unreadable`: odczyt niemożliwy, plik zmienił się w trakcie odczytu lub
  wskazuje niedozwolony typ (w tym dowiązanie).

Kod wyjścia to 0 przy zgodności wszystkich pozycji, 3 przy którymkolwiek
niezgodnym wyniku i 1, gdy nie można odczytać ani przyjąć manifestu. Zgodność
potwierdza wyłącznie bajty względem przekazanego manifestu, **nie jego
autentyczność, kompletność sprawy ani prawdziwość wniosków**. Kto może zmienić
wynik i manifest, może też podać nowy skrót. Pochodzenie manifestu potwierdź
odrębnym, zaufanym kanałem lub zewnętrznym podpisem.

## Odtwórz wniosek

1. Zweryfikuj paczkę zaufanym [manifestem](#weryfikacja).
   Zgodność potwierdza bajty pliku względem manifestu, nie autentyczność
   nadawcy ani prawdziwość wniosku.
2. W sekcji wniosków odczytaj treść, ograniczenia i numer artefaktu. Dla
   źródłowego rekordu EVTX obecnego w raporcie powinien być oddzielny
   lokalizator: powiązany numer dowodu, partycja, numer i bajtowa pozycja
   rekordu w dzienniku. Nie zastępuj brakującej informacji domysłem.
3. Jeżeli masz osobną autoryzację i dostęp do dowodu, potwierdź jego sumę
   właściwą dla formatu. Otwórz dziennik z właściwego woluminu tylko do odczytu,
   przejdź pod zapisany offset, a następnie porównaj numer i treść rekordu.
   Dopiero wtedy oceń, czy wniosek wynika z materiału i czy jego ograniczenia
   nadal obowiązują. Manifest raportu nie zawiera automatycznie dowodu.

Próba referencyjna sprawdza zwykłe logowanie typu 2 w rekordzie 755 z
publicznego dziennika Security dołączonego do testów. Analizator dekoduje
oryginał przez testowy system plików, zapisuje wniosek i eksportuje raport
po akceptacji podglądu GUI, a następnie tworzy manifest. Drugi odczyt nie bierze danych z bazy: sprawdza SHA-256
pliku raportu i znaną sumę osobno udostępnionego dziennika, a
`python-evtx 0.8.1` odczytuje rekord pod offsetem z raportu. Potwierdza
EventID 4624, EventRecordID 755 i LogonType 2, lecz nie tożsamość osoby
przy klawiaturze. Oryginał nie zmienia się. Nie jest to próba E01,
montowania woluminu ani natywnego workera.

```sh
python -m pip install pypdf python-evtx==0.8.1 PySide6
python -m pytest -q tests/test_report_semantic_parity.py tests/test_report_handoff_trace.py
```
