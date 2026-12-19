# Korelacja logowań Windows

Po skanie z włączonym detektorem `evtx` uruchom polecenie w katalogu, w którym chcesz utworzyć raport. Wskaż istniejącą sprawę. Obraz dysku nie jest już potrzebny.

```sh
analizator correlate --case sprawa.noindex --out logowania.html --json
```

W pliku HTML rozwiń adres IP, aby sprawdzić konta, hosty, typy logowania i liczbę prób. Raport działa lokalnie i zawiera dane osobowe. Program nie nadpisuje istniejącego pliku. Bez `--out` pomija eksport. Opcja `--json` wypisuje podsumowanie i alerty na standardowe wyjście.

## Interpretacja

Domyślne okno przesuwne obejmuje 300 sekund, łącznie z granicą. Próg to 5. Zmieniają je `--window` (1–86400 sekund) oraz `--threshold` (2–1000). Każda grupa ma wspólny adres źródłowy, komputer docelowy i typ logowania 3 (sieciowe) albo 10 (zdalne interaktywne).

| Alert | Kryterium w oknie |
|---|---|
| repeated_failures | Liczba odmów 4625 dla jednego konta osiąga próg. |
| success_after_failures | Po co najmniej tylu odmowach nastąpił sukces 4624 dla tego samego konta. Sukces zeruje serię dla konta. |
| possible_spray | Liczba różnych kont z odmową osiąga próg. Nie wiadomo, czy użyto tego samego hasła. |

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

1. **Korelacja** — dostępne trzy reguły powyżej. Dalej testy na wielohostowych sprawach, Kerberos i identyfikatory sesji. Sam typ 3 nie rozstrzyga protokołu.
2. **Graf logowań** — dostępny rozwijany widok IP → konto → host. Dalej filtrowanie czasu, przejścia między hostami i widok GUI.
3. **Sigma** — dodano `cidr` dla IPv4 i IPv6 oraz `base64` dla tekstu UTF-8 z rozróżnianiem wielkości liter. Dalej agregacje i korelacje czasowe z testami zgodności. Polecenie correlate działa niezależnie od Sigma.
4. **Hayabusa i Chainsaw** — import podstawowych profili działa. Dalej testy na rzeczywistych eksportach, obsługa agregatów i porównanie czasu.
5. **YARA-X** — skaner dyskowy zapisuje do 20 lokalizacji na regułę i oznacza skróconą listę polem `matches_truncated`. Dalej sprawdzić duże pliki, archiwa z limitami zasobów i przestrzeń nieprzydzieloną. Zweryfikować trafienia na granicy bloków przed zmianą limitów.
6. **Zircolite** — import pojedynczych trafień działa. Dalej obsługa alertów korelacyjnych i wersjonowanie profili.
7. **Scalanie wyników** — dostępny wspólny klucz reguły i zdarzenia. Dalej połączyć trafienia w widoku GUI z zachowaniem pochodzenia i wszystkich odniesień do dowodów. Sprawdzić, czy liczba silników nie zawyża oceny ryzyka.
