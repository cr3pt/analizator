# Oś czasu sprawy

Od etapu I Analizator zapisuje czasy MACB plików z historii skanu. Każdy punkt wznowienia
publikuje datowane wyniki dla danego źródła. Widok **Oś czasu** odświeża zatwierdzone
dane podczas skanowania. Po anulowaniu pozostają zatwierdzone partie. Odzyskanie danych
sprzed ostatniego zatwierdzenia może wymagać wznowienia. Stare skany bez znaczników MACB
wymagają ponownego skanu dla pełnej osi.

Wybierz źródło według numeru dowodu, partycji, woluminu, migawki i identyfikatora.
Wykres przedstawia liczność w skali logarytmicznej. Kliknij słupek, aby zawęzić czas.
Przybliżanie działa wokół zaznaczenia. Dodaj zakładkę do zdarzenia albo wyświetlanego
przedziału. Zakładki są przechowywane w bazie sprawy. Zestawienie błędów dotyczy operacji
z historii ostatniego przebiegu, nie wszystkich możliwych błędów obrazu. Sprawdź również
ostrzeżenia skanu. Status running po awarii oznacza ostatni zapisany stan.

**Koreluj** wyszukuje m.in. zdarzenia dla ścieżki, pary numer rekordu i sekwencja NTFS,
komputera i GUID procesu, użytkownika lub sesji, adresów sieciowych oraz URL.
Sysmon 11 wskazuje zapis lub nadpisanie. Kierunek zależności należy sprawdzić w rekordach.
Ścieżki Windows bez litery dysku, zbieżne nazwy, sesje i czasy mogą dawać mylące dopasowania.
Anomalie obejmują m.in. SI/FN, różnicę między B i USN CREATE, zmiany czasu Sysmon 2,
nieciągłość numeracji EVTX i rozbieżności zegarów. Luki w logu nie dowodzą jego usunięcia.

**Archiwum sprawy** zachowuje dostęp do pozostałych artefaktów, w tym bez przypisania
do źródła dyskowego, i do ręcznie wybranych eksportów JSON. W tym widoku wyniki
pochodzą z całej sprawy. Użyj go także do jawnego eksportu ze starszego obrazu.
