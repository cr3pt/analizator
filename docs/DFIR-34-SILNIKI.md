# DFIR-34: wspólny podzbiór Hayabusa i Chainsaw

Porównanie offline dwóch rzeczywistych silników, na **tych samych bajtach
EVTX i tych samych plikach reguł**. Do porównania służą UUID reguły i
`EventRecordID` (z uwzględnieniem liczby powtórzeń), nie tytuł ani liczba alertów.

## Powtórzenie

1. Weź próbkę Security, Chainsaw 2.18.1 i jego mapę z [DFIR-31](DFIR-31-SIGMA.md).
2. Pobierz [Hayabusa 4.5.2][release], archiwum `hayabusa-4.5.2-lin-x64-gnu.zip`.
   [SHA-256 opublikowany dla archiwum][assets]:
   `2e8b61c3ec33bb28648c8449a312a8cf83883052be8994cec6e811a65f12680f`.
   Sprawdź skróty obu archiwów przed rozpakowaniem. Użyj kompletnej dystrybucji
   Hayabusa, bez aktualizacji konfiguracji i bez podmieniania jej reguł.
3. Uruchom w katalogu Analizatora z zainstalowanymi Analizatorem i PyYAML:

   ```sh
   python scripts/check_hayabusa_chainsaw.py \
     /cache/security_sample.evtx /cache/chainsaw/chainsaw \
     /cache/chainsaw/mappings/sigma-event-logs-all.yml \
     /cache/hayabusa/hayabusa-4.5.2-lin-x64-gnu
   ```

Skrypt nie pobiera plików. Weryfikuje skróty binarek, dziennika i mapy.
Hayabusa czyta jeden miejscowy plik przez `dfir-timeline` w trybie bez
kreatora. `-a` wyłącza wstępną selekcję pliku zależną od reguł; **każda
reguła ma jednak jawny warunek `Channel`**, sprawdzony też negatywnie.
Każdy silnik dostaje po jednym YAML na próbę. W Hayabusa raport bez
załadowanej reguły jest błędem, nawet gdy program zwraca kod 0. Kontrola
zakresu musi wskazać wszystkie dziesięć rekordów, inaczej nie porównujemy
trafień. JSON zawiera skrót i UUID każdej reguły. Kod 1 oznacza co najmniej
jedną różnicę względem zapisanych oczekiwań; w tym pomiarze jest spodziewany.

## Wynik na Linux x86-64

| Próba | Chainsaw 2.18.1 | Hayabusa 4.5.2 |
| --- | --- | --- |
| Kontrola zakresu | 31791–31800 | 31791–31800 |
| Security, 4624, SYSTEM, typ 5 | 31794, 31799 | 31794, 31799 |
| Ten sam warunek, typ 10 | brak | brak |
| Wartość nieistniejącego w próbce pola `NewProcessName` | brak | brak |
| `LogonProcessName` równe `"Advapi"` | brak | 31794, 31799 |
| `LogonProcessName` równe `"Advapi  "` | 31794, 31799 | brak |
| Nieprawidłowy kanał `System` | brak | brak |

Różnica w dwóch wierszach dotyczy dokładnej równości tekstu z końcowymi
spacjami. Nie wynika z liczby odczytanych rekordów ani z różnych reguł.
DFIR-33 zachowuje zgodność Analizatora z Chainsaw dla zwykłej Sigma.
Sam ten pomiar nie rozstrzyga, w której warstwie Hayabusa powstaje różnica,
ani nie uzasadnia globalnego przycinania tekstu w Analizatorze.

Zakres: jeden jawny plik Security i siedem wąskich prób zwykłych logowań,
łącznie z kontrolą zakresu. Bez domyślnych pakietów reguł, korelacji,
skanowania hosta czy oceny skuteczności detekcji. Binarek i danych upstream
nie dołączamy do repozytorium.

[release]: https://github.com/Yamato-Security/hayabusa/releases/tag/v4.5.2
[assets]: https://github.com/Yamato-Security/hayabusa/releases/expanded_assets/v4.5.2

## DFIR-35: brakujący a pusty identyfikator użytkownika w regułach Tau

Na tym samym EVTX natywna reguła Chainsaw dla zwykłego 4624 dała w obu
silnikach rekordy 31794 i 31799. Po dodaniu warunku
`Event.System.Security_attributes.UserID: ""` rzeczywisty Chainsaw 2.18.1
nie dał trafień, a Analizator dał dwa: traktował brak atrybutu jako pusty
tekst używany w widoku rekordu.

Projekcja natywnych reguł Chainsaw pomija teraz pustą wartość zastępczą.
Jeżeli dekoder zapisał jawny atrybut `UserID`, ten zachowany atrybut nadal
trafia do reguły, nawet gdy jest pusty. Nie zmieniamy odczytu, prezentacji
zdarzeń, zwykłych reguł Sigma i wcześniejszych zapisanych trafień.

Po poprawce kontrola 4624 nadal zwraca oba rekordy, a reguła z pustym
`UserID` nie zwraca żadnego w obu silnikach. Powtórzenie przy zainstalowanym
Analizatorze i PyYAML oraz przypiętym archiwum z DFIR-31:

```sh
python scripts/check_chainsaw_optional_field.py \
  /cache/security_sample.evtx /cache/chainsaw/chainsaw
```
