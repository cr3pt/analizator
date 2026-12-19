# Korelacja logowań Windows

Po skanie z włączonym detektorem `evtx` uruchom polecenie w katalogu, w którym chcesz utworzyć raport. Wskaż istniejącą sprawę. Obraz dysku nie jest już potrzebny.

```sh
analizator correlate --case sprawa.noindex --out logowania.html --json
```

W pliku HTML rozwiń adres IP, aby sprawdzić konta, hosty, typy logowania i liczbę prób. Raport działa lokalnie i zawiera dane osobowe. Program nie nadpisuje istniejącego pliku. Bez `--out` pomija eksport. Opcja `--json` wypisuje podsumowanie i alerty na standardowe wyjście.

## Zakładka Logowania sieciowe

Otwórz sprawę po skanie EVTX. Rozwiń adres IP, konto i komputer. Wybierz węzeł, a po prawej zobaczysz zdarzenia w kolejności czasu. Zaznacz rekord i kliknij **Pokaż na osi czasu**. Możesz dołączyć notatkę lub znacznik do zaznaczonego artefaktu. Zakres dat ustaw na osi czasu. Wyszukiwarka przyjmuje kilka słów, np. `alice 4624`. Przy ponad 500 ścieżkach drzewo, liczby przy węzłach i ich rekordy dotyczą bieżącej strony.

Filtr **Udane logowania do wielu hostów** wybiera pary IP i konto, dla których istnieją udane logowania do co najmniej dwóch różnych hostów w widocznym okresie. Dla tych par pokazuje także odmowy i wpisy Kerberos. Zdarzenia 4768, 4769 i 4771 wskazują serwer KDC, który zarejestrował żądanie lub błąd. Nie liczymy go jako celu udanego logowania na podstawie samego biletu. Wspólne konto i adres IP nie przesądzają o tożsamości osoby ani ruchu bocznym.

Przycisk **Koreluj całą sprawę** uruchamia w tle analizę wszystkich zapisanych zdarzeń, niezależnie od filtrów widoku. Ustaw próg i okno przed uruchomieniem. **Importuj detekcje** odczytuje wybrany eksport. Wyniki są dostępne w artefaktach. W zakładce korelacji grupa **Ta sama reguła i zdarzenie** łączy trafienia różnych silników, także wbudowanej Sigmy, przy zgodnym UUID i ID artefaktu. Waga grupy jest najwyższą wagą źródłową. Powtórzenie wyniku przez kolejny silnik samo w sobie nie podnosi wagi.

## Interpretacja

Domyślne okno przesuwne obejmuje 300 sekund, łącznie z granicą. Próg to 5. Zmieniają je `--window` (1–86400 sekund) oraz `--threshold` (2–1000). Dla pierwszych trzech reguł każda grupa ma wspólny adres źródłowy, komputer docelowy i typ logowania 3 (sieciowe) albo 10 (zdalne interaktywne).

| Alert | Kryterium w oknie |
|---|---|
| repeated_failures | Liczba odmów 4625 dla jednego konta osiąga próg. |
| success_after_failures | Po co najmniej tylu odmowach nastąpił sukces 4624 dla tego samego konta. Sukces zeruje serię dla konta. |
| possible_spray | Liczba różnych kont z odmową osiąga próg. Nie wiadomo, czy użyto tego samego hasła. |
| multiple_hosts | Dla tego samego IP i konta liczba różnych komputerów z udanym logowaniem 4624 osiąga próg, łącznie dla typów 3 i 10. Powtórzenie ostatniego zestawu w tym samym oknie nie tworzy kolejnego alertu. |

Zweryfikuj alerty na podstawie `artifact_ids` w sprawie. Sprawdź m.in. wspólny NAT, konta usługowe i stare hasła w zadaniach. Przy jednakowym czasie kolejność wyznacza ID artefaktu. Nazwy kont obejmują dostępną domenę. Różnice nazw domen lub komputerów mogą rozdzielić serię, identyczne nazwy hostów mogą ją połączyć.

Licznik `skipped` dotyczy tylko Security 4624/4625. Obejmuje inne typy logowania, rekordy odzyskane, brak czasu, konta lub hosta, niepoprawne, lokalne zwrotne i nieokreślone IP oraz duplikaty z tym samym czasem, grupą, kontem, zdarzeniem i numerem rekordu. IPv4 zapisany jako IPv6 mapped jest normalizowany.

Przy poprawnym audycie polecenie dopisuje artefakty `logon_alert` i wpis audytu. Powtórzenie z tymi samymi ustawieniami nie dopisuje alertu dla tej samej reguły i zdarzenia wyzwalającego. Zmiana parametrów tworzy osobny zestaw. Przy uszkodzeniu audytu polecenie zwraca kod 3 i pomija zapis wyników w sprawie.

## Import wyników zewnętrznych

Wskaż jeden plik JSON (tablica obiektów) lub JSONL. Program odczytuje gotowy eksport. Nie uruchamia zewnętrznych silników ani zapytań SQL z pliku.

```sh
analizator import-detections --case sprawa.noindex --engine hayabusa --input hayabusa.jsonl --json
analizator import-detections --case sprawa.noindex --engine chainsaw --input chainsaw.json --json
analizator import-detections --case sprawa.noindex --engine zircolite --input detected_events.json --json
```

Obsługiwane są [Hayabusa](https://github.com/Yamato-Security/hayabusa/blob/main/config/profiles.yaml) z RuleTitle, [Chainsaw hunt](https://github.com/WithSecureOpenSource/chainsaw/blob/master/src/cli.rs) z kind individual i document.data.Event.System oraz [Zircolite](https://github.com/wagga40/Zircolite/blob/master/docs/Usage.md) z title i listą matches. Limity na plik wynoszą 16 MiB oraz 50 000 trafień. Podziel większe eksporty na kompletne dokumenty. Licznik skipped_rows obejmuje wiersze bez obsługiwanego trafienia.

Importer szuka jednego żywego rekordu o zgodnym komputerze, kanale, EventID i numerze rekordu. Takie skojarzenie wymaga sprawdzenia czasu, zwłaszcza po wyczyszczeniu dziennika. Przy braku jednoznacznego dopasowania zachowuje wynik bez czasu na osi i bez artifact_id. Oryginalny czas, jeśli dostępny jako tekst, trafia do source_time.

Każde trafienie zachowuje silnik, sumę SHA-256 eksportu i pozycję w pliku. Ponowny import identycznego pliku tym samym silnikiem pomija istniejące pozycje. Zmieniony eksport jest nowym źródłem. Wspólny UUID reguły i ID artefaktu dają wspólny group_key. Licznik shared_rule_event pokazuje kolejne trafienia w takiej grupie. Zachowujemy osobne artefakty external_detection. Import wykonaj po skanie EVTX, ponieważ ponowny import nie zmienia wcześniejszych powiązań.

## Plan rozbudowy detekcji

1. **Korelacja** — dostępne cztery reguły powyżej. Dalej weryfikacja rzeczywistych spraw wielohostowych i identyfikatorów sesji. Sam typ 3 nie rozstrzyga protokołu.
2. **Graf logowań** — dostępne drzewo w GUI, filtr dat, zdarzenia Kerberos i przejście do osi czasu. Dalej ustalanie kierunku przejść na podstawie danych o sesjach.
3. **Sigma** — dodano `cidr` dla IPv4 i IPv6 oraz `base64` dla tekstu UTF-8 z rozróżnianiem wielkości liter. Dalej agregacje i korelacje czasowe z testami zgodności. Polecenie correlate działa niezależnie od Sigma.
4. **Hayabusa i Chainsaw** — import podstawowych profili działa. Dalej testy na rzeczywistych eksportach, obsługa agregatów i porównanie czasu.
5. **YARA-X** — skaner dyskowy zapisuje do 20 lokalizacji na regułę i oznacza skróconą listę polem `matches_truncated`. Dalej sprawdzić duże pliki, archiwa z limitami zasobów i przestrzeń nieprzydzieloną. Zweryfikować trafienia na granicy bloków przed zmianą limitów.
6. **Zircolite** — import pojedynczych trafień działa. Dalej obsługa alertów korelacyjnych i wersjonowanie profili.
7. **Scalanie wyników** — dostępne grupy w GUI dla wspólnej reguły i zdarzenia. Dalej analiza równoważnych reguł z różnymi identyfikatorami.
