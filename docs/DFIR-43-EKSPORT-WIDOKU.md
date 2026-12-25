# DFIR-43: eksport widoku a raport sprawy

**Eksportuj widok…** w kartach **Artefakty** i **Oś czasu** zapisuje nowy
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
  edytowany w polu daty. Oś czasu uwzględnia wybrany rodzaj daty (MACB);
  w tabeli artefaktów filtr działa według znacznika zdarzenia.
- `observed_time_range`: najwcześniejszy i najpóźniejszy czas w zapisanych
  wierszach oraz ich liczba bez czasu. Brak wierszy z czasem to `null`,
  a nie potwierdzenie braku zdarzeń w sprawie. Oś czasu sama pomija
  artefakty niedatowane. Stan `sources.disk_events` odróżnia brak wyboru
  od wczytanego lub niedostępnego zestawu zdarzeń dyskowych.

**Wartości filtrów są częścią pliku.** Mogą zawierać tekst wprowadzony lub
wybrany przez analityka, w tym wyszukiwany fragment ścieżki lub szczegółu.
Uwzględnij to przy przekazywaniu pliku. Raport z menu **Raport** jest
osobną operacją dla całej sprawy: nie stosuje filtrów tabel. Eksport
pojedynczego artefaktu to również osobne polecenie.
