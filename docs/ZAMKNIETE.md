# Zadania zamknięte bez pełnego wdrożenia

Poniższe pozycje zamknięto 18 grudnia 2026 r. W [planie](PLAN.md) mają status `CLOSED`. Nie wchodzą do liczby funkcji wdrożonych i zweryfikowanych.

## T-035 — artefakty Windows

Część pierwotnego zakresu zrealizowano w osobnych zadaniach. T-052b i T-052c obejmują rekordy NTFS `$MFT` i dziennik zmian `$UsnJrnl:$J`. T-056 obejmuje zdarzenia Windows EVTX. Zobacz [parser MFT](../src/analizator/artifacts/ntfs_mft.py), [parser USN](../src/analizator/artifacts/ntfs_usn.py) i [obsługę EVTX](../src/analizator/artifacts/windows_evtx.py).

Zamknięty zakres obejmuje pozostałe dedykowane parsery rejestru Windows, Prefetch, skrótów LNK, Jump Lists i Amcache. Samo rozpoznanie pliku lub nagłówka w pamięci nie zapewnia pełnej interpretacji wpisów. Brak wyniku dla tych źródeł nie świadczy o braku aktywności użytkownika.

Ewentualne wznowienie wymaga osobnego zakresu dla każdego formatu i próbek z oczekiwanymi wynikami. Decyzja dotyczy analizy artefaktów. Obsługa Windows jako systemu uruchomieniowego pozostaje w projekcie.

## T-068 — obrazy logiczne L01, Lx01 i AD1

Zamknięto oba warianty z powodu braku reprezentatywnych próbek do sprawdzenia poprawności odczytu.

| Wariant | Zakres pozostawiony poza produktem |
|---|---|
| T-068a, L01/Lx01 | Odtwarzanie drzewa plików logicznego EWF z sekcji `ltree`, odczyt zawartości i udostępnienie jej w widoku Pliki oraz podczas skanowania. |
| T-068b, AD1 | Odczyt struktury i plików kontenera FTK Imager Custom Content. |

Obsługa obrazów dyskowych E01 nie oznacza obsługi tych kontenerów. Przy ewentualnym wznowieniu potrzebne będą legalnie udostępnione próbki z informacją o wersji narzędzia źródłowego, listą plików, rozmiarami i sumami kontrolnymi. Pozwoli to porównać wyniki odczytu i skanowania z oryginałem.
