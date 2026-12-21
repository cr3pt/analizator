# Zadania zamknięte bez pełnego wdrożenia

Poniższe pozycje zamknięto 18 grudnia 2026 r. W [planie](PLAN.md) mają status `CLOSED`. Nie wchodzą do liczby funkcji wdrożonych i zweryfikowanych.

## T-035 — artefakty Windows

Część pierwotnego zakresu zrealizowano w osobnych zadaniach. T-052b i T-052c obejmują rekordy NTFS `$MFT` i dziennik zmian `$UsnJrnl:$J`. T-056 obejmuje zdarzenia Windows EVTX. Zobacz [parser MFT](../src/analizator/artifacts/ntfs_mft.py), [parser USN](../src/analizator/artifacts/ntfs_usn.py) i [obsługę EVTX](../src/analizator/artifacts/windows_evtx.py).

Późniejsze prace rozszerzyły pokrycie. [Czytnik REGF](../src/analizator/artifacts/regf.py) obsługuje ule rejestru. [Skan aktywności](../src/analizator/artifacts/windows_activity.py) czyta Amcache (InventoryApplicationFile i wybrane Root/File), Shimcache i SRUM. Obejmuje też [Prefetch](../src/analizator/artifacts/windows_prefetch.py) oraz [LNK i wpisy Jump Lists](../src/analizator/artifacts/windows_links.py). [Zakres i ograniczenia interpretacji](WINDOWS.md) opisują znaczenie czasów i obsługiwane warianty.

Dostępne są również przeglądanie rekordów Windows, analiza Kosza, pliku stronicowania i minizrzutów oraz moduły NTFS dla metadanych, indeksów, `$LogFile` i `$Secure`. Szczegóły zawiera [wykaz formatów](FORMATY.md). Status T-035 pozostaje historyczny. Pełna walidacja usuniętych wpisów i `$I30` na obrazach referencyjnych jest nadal otwarta.

## T-068 — obrazy logiczne L01, Lx01 i AD1

Zamknięto oba warianty z powodu braku reprezentatywnych próbek do sprawdzenia poprawności odczytu.

| Wariant | Zakres pozostawiony poza produktem |
|---|---|
| T-068a, L01/Lx01 | Odtwarzanie drzewa plików logicznego EWF z sekcji `ltree`, odczyt zawartości i udostępnienie jej w widoku Pliki oraz podczas skanowania. |
| T-068b, AD1 | Odczyt struktury i plików kontenera FTK Imager Custom Content. |

Obsługa obrazów dyskowych E01 nie oznacza obsługi tych kontenerów. Przy ewentualnym wznowieniu potrzebne będą legalnie udostępnione próbki z informacją o wersji narzędzia źródłowego, listą plików, rozmiarami i sumami kontrolnymi. Pozwoli to porównać wyniki odczytu i skanowania z oryginałem.
