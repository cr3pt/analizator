# Wnioski analityka w raporcie

Alert, dopasowanie reguły lub korelacja to zapis wyniku narzędzia. Nie oznacza,
że analityk potwierdził przyczynę zdarzenia. Wniosek do raportu zapisz jawnie,
wskaż rekord źródłowy w sprawie i opisz, czego materiał nie pozwala ustalić:

```sh
analizator note --case sprawa.noindex --examiner Anna --artifact 81 \
  --limitations 'W sprawie nie ma dziennika z drugiego hosta.' \
  'Rekord potwierdza logowanie na hoście A, ale nie ustala hosta źródłowego.'
```

Zamiast `--artifact ID` możesz użyć `--evidence ID` bez `--file`. Pole
ograniczeń nie może być puste. Zwykła notatka bez `--limitations` (w tym
wcześniejsze hipotezy o zegarach i aliasach) pozostaje notatką.

Raport HTML i PDF mają osobną sekcję **Examiner conclusions**, zawierającą autora
zapisanego w sprawie, datę, treść, źródło i ograniczenia. Jeśli rekord źródłowy
nie jest pokazany w danym raporcie, np. przez limit liczby artefaktów, sekcja
podaje jego identyfikator i brak w raporcie. Nie przypisuje innego źródła i nie
powiela szczegółów pominiętego rekordu. Dane w sprawie pozostają bez zmian.
