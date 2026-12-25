# DFIR-46 i DFIR-47: przekazanie wybranych wyników

Manifest `handoff.json` opisuje **wybrane, gotowe wyniki**, nie kompletną sprawę
ani kopię dowodów. Narzędzie niczego nie wysyła, nie tworzy archiwum, nie
kopiuje ani nie rozpakowuje plików. Nie otwiera też bazy sprawy, nie przeszukuje
katalogów ani nie dołącza automatycznie obrazów lub zrzutów pamięci.
Eksporty przygotowujesz wcześniej i umieszczasz w osobnym katalogu przekazania.

## Przygotowanie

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

## Weryfikacja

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
