# Oś czasu MACB w praktyce

[Dokumentacja](README.md) · [Analiza wyników](WYNIKI.md#rozszerzona-oś-czasu-super-timeline)

Gdy masz alert, oś MACB pomaga odpowiedzieć na pytanie: **co zmieniło się na
dysku tuż przed i po tym zdarzeniu?** Pokazuje czasy zapisane przez system
plików. W Analizatorze możesz je zestawić na jednej osi z datowanymi
artefaktami sprawy, np. z dziennika Windows.

## Jak czytać litery

| Litera | Co oznacza |
|---|---|
| **M** (*Modified*) | Zapisany czas modyfikacji zawartości. |
| **A** (*Accessed*) | Zapisany czas dostępu. Może się nie aktualizować przy każdym odczycie. |
| **C** (*Changed*) | Zapisany czas zmiany metadanych, np. uprawnień lub nazwy. Nie oznacza utworzenia pliku. |
| **B** (*Birth*) | Zapisany czas utworzenia wpisu na tym woluminie. Po skopiowaniu pliku może wskazywać czas kopiowania, choć **M** pozostanie starsze. |

Kilka liter w wierszu, np. `M..B`, oznacza, że te znaczniki mają tę samą
wartość. Kropka oznacza, że dany znacznik nie przypada na ten wiersz, a nie
że plik na pewno go nie ma. Brak zapisanego czasu nie jest dowodem, że
operacja nie nastąpiła.

## Przykład: co działo się wokół `CV.rar`?

1. Otwórz właściwy wolumin sprawy. Na karcie **Oś czasu** wybierz **Zbuduj oś
   czasu**, jeśli nie masz jeszcze jej eksportu. W polu **Zdarzenia z dysku**
   wybierz eksport tego woluminu, nie **Tylko artefakty sprawy**.
2. Wyszukaj `CV.rar` i odczytaj jego **B**. Jeśli go nie ma, zacznij od
   datowanego alertu lub innego potwierdzonego zdarzenia. Zanotuj strefę
   czasową i źródło wybranego czasu.
3. Wyczyść wyszukiwanie nazwy. Na pasku **Data** wybierz **dowolna data** oraz
   **pomiędzy**. Ustaw kilka minut przed i po wybranej godzinie, a następnie
   kliknij **Zastosuj**. Możesz jeszcze zawęzić widok np. do katalogu pobrań.
4. Sprawdź, czy obok archiwum pojawił się nowy plik, np. `.cmd` lub skrót
   `.lnk`. Jeżeli plik jest tylko w środku archiwum i nie ma go osobno na
   woluminie, sama oś MACB nie pokaże jego wypakowania. Zawartość archiwum
   sprawdź osobno. Możesz zapisać wybrany wycinek przez **Eksportuj widok…**.

Wspólna ścieżka i zbliżony czas to wskazówki, nie dowód wykonania pliku.
Jeśli podejrzewasz uruchomienie skryptu, sprawdź np. Prefetch programu
uruchamiającego i zdarzenia tworzenia procesów, jeżeli są dostępne.
Ślad uruchomienia `cmd.exe` sam w sobie nie dowodzi wykonania konkretnego
skryptu; szukaj powiązania z jego ścieżką lub wierszem poleceń.
