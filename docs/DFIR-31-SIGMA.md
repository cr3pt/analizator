# DFIR-31: Sigma porównana z Chainsaw

Porównanie offline dwóch silników na **tych samych bajtach EVTX** i tych samych
sześciu syntetycznych regułach diagnostycznych. Dziennik to publiczna próbka testowa
Security z Chainsaw, nie nowo wygenerowany dziennik. Reguły badają zwykłe logowania
usług. Nie wykrywają ani nie symulują ataku.

## Dokładne wejścia i pochodzenie

- Analizator: silnik natywnych reguł EVTX, baza pomiaru `5c54bbc`. Harness ładuje
  reguły zwykłym loaderem, nie zastępuje parsera ani dopasowania.
- Niezależny wzorzec: [Chainsaw 2.18.1][release], commit
  `a9501263afe05c6ecc7bb9d04e492f9492dfadb4`. Archiwum Linux x86-64
  `chainsaw_x86_64-unknown-linux-gnu.tar.gz`: SHA-256
  `903c993dcf43455992863437b0215e6d79a7746d6a362c50401ed3373073f901`
  (digest [opublikowany w metadanych wydania][api]).
- Mapa referencyjna `chainsaw/mappings/sigma-event-logs-all.yml` z tego archiwum:
  SHA-256 `7a8d08a56665520d9db22fa5399079571ba32f640e4ddbd61a824168b5061b71`.
- [`tests/evtx/security_sample.evtx`][sample] od Chainsaw, commit
  `4a37bb184298fd55b626effa0f98d9d48e3cef06`, SHA-256
  `f6a166616d7463c29ff49210bb9323a948a9f109102ba0ab8f1bbca992390d4c`.
  [Licencja repozytorium przy rewizji próbki][license]: GPL-3.0. Próbka jest
  częścią upstreamowego zestawu testów; nie kopiujemy jej, mapy ani binarki do
  Analizatora. Test lokalnie odczytuje pliki pobrane bezpośrednio od upstreamu.
  Nie używamy zewnętrznego katalogu reguł Sigma.

Po pobraniu powyższych plików i sprawdzeniu skrótu archiwum uruchom w katalogu
repozytorium (Analizator z lokalnego źródła i PyYAML już zainstalowane):

```sh
PYTHONPATH=src python scripts/check_sigma_differential.py \
  /cache/security_sample.evtx /cache/chainsaw/chainsaw \
  /cache/chainsaw/mappings/sigma-event-logs-all.yml
```

Skrypt nie łączy się z siecią. Weryfikuje skróty dziennika i mapy oraz wersję
binarki; zaufane pochodzenie samej binarki należy zweryfikować skrótem archiwum.
Oba dekodery muszą odczytać wszystkie 10 rekordów (31791–31800). Każda reguła
jest ładowana i uruchamiana osobno, a identyczność trafień porównywana po
numerze rekordu z zachowaniem liczby powtórzeń, nie tylko liczby alertów.
Kod 1 oznacza wykrytą rozbieżność. Tabela poniżej zachowuje wyniki bazowe sprzed DFIR-33.

## Wynik

| Próba | Analizator | Chainsaw | Wniosek |
| --- | --- | --- | --- |
| Security, 4624, SYSTEM, typ 5 | 31794, 31799 | 31794, 31799 | Zgodne |
| Ta sama reguła, typ 10 | brak | brak | Ujemna kontrola dopasowania |
| Pole `NewProcessName` przy 4624 | brak | brak | Pole nie występuje w żadnym z tych rekordów w obu dekoderach |
| Te same warunki dla źródła Sysmon | brak | brak | Oba profile wykluczają rekordy Security |
| Równość `LogonProcessName` z `"Advapi"` | 31794, 31799 | brak | Różnica w projekcji danych |
| Równość `LogonProcessName` z `"Advapi  "` | brak | 31794, 31799 | Różnica w projekcji danych |

Wszystkie sześć reguł przechodzi oba parsery; odrzucenie ładowania jest
raportowane oddzielnie od braku trafienia. Różnica w ostatnich dwóch próbach
występuje **przed dopasowaniem**: Chainsaw zwraca `Advapi` z dwiema końcowymi
spacjami, natomiast Analizator przekazuje Sigma wartość po przycięciu.
### DFIR-33: poprawka i powtórzenie porównania

Dla zwykłych reguł Sigma w silniku EVTX używamy zachowanych odstępów, jeżeli
dekoder zapisał oryginalną wartość i jej skrócenie odpowiada dotychczasowemu
polu. Nie zmieniamy sposobu porównywania tekstu, widoku rekordu, reguł
w formacie natywnym Hayabusa ani wyników wcześniejszych uruchomień. Starszy
rekord bez zachowanych danych nadal korzysta z dostępnego pola.

Po poprawce rzeczywisty Chainsaw 2.18.1 i Analizator dały **6/6 zgodnych prób**:
oba odrzuciły `"Advapi"`, zwróciły 31794 i 31799 dla `"Advapi  "`
i nie zwróciły wyniku dla brakującego pola. Dotychczas zapisane trafienia
pozostają historią; uruchom porównanie w nowej sprawie, by ocenić wyłącznie
wyniki aktualnego kodu.

Zakres: jeden jawny plik Security i sześć celowo wąskich reguł. Wynik nie
dowodzi zgodności z całą specyfikacją, produkcyjnymi zestawami reguł, innymi
kanałami ani korelacjami. Wcześniejsze porównanie czterech formatów (PR #239)
nie uruchamiało zewnętrznych binarek; PR #258 używało niezależnego dekodera,
nie drugiego silnika Sigma. Żaden test nie skanuje systemu użytkownika.

[release]: https://github.com/WithSecureOpenSource/chainsaw/releases/tag/v2.18.1
[api]: https://api.github.com/repos/WithSecureOpenSource/chainsaw/releases/tags/v2.18.1
[sample]: https://github.com/WithSecureOpenSource/chainsaw/blob/4a37bb184298fd55b626effa0f98d9d48e3cef06/tests/evtx/security_sample.evtx
[license]: https://github.com/WithSecureOpenSource/chainsaw/blob/4a37bb184298fd55b626effa0f98d9d48e3cef06/LICENCE
