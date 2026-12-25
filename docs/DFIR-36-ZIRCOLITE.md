# DFIR-36: plany korelacji Zircolite na danych syntetycznych

Punktem odniesienia jest [Zircolite 4.11.0][release] z commitu
`b5e15df09eb0e1eb9d812b36a11a8ecef97817e3`, pySigma 2.5.0 i
pySigma SQLite 2.4.0, uruchomiony na Linux x86-64 z Pythonem 3.13.5
i SQLite 3.46.1. Dwie reguły dotyczą fikcyjnego cyklu przyjęcia i zakończenia
zadania. Nie korzystają z cudzych reguł, śladów incydentu ani żywego systemu.

## Wynik

W [próbce](../tests/data/zircolite-dfir36/) są trzy kontrole granic i dwie
kontrole niekompletnych danych:

- Liczenie przyjęć uwzględnia dokładną granicę dwóch minut (rekordy 101–102),
  ale nie zdarzenia oddalone o 121 s (103–104).
- Zakończenie dokładnie na granicy (107) wyklucza alert braku zakończenia dla
  rekordu 106.
- Brak `Computer` (105) daje `missing_group_key: 1` dla każdej reguły;
  nie tworzy grupy ani trafienia.
- Ostatnie zdarzenie wyznacza koniec obserwacji, nawet jeżeli nie spełnia
  warunków reguł. Dla rekordu 108 okno pozostaje otwarte: Zircolite raportuje
  `incomplete_window: 1`, nie alert.
- Pozostałe zamknięte okna dają cztery alerty braku zakończenia. To wynik
  warunków fikcyjnej reguły, a nie dowód, że w rzeczywistym systemie zakończenie
  na pewno nie nastąpiło.

Przed poprawką Analizator zapisywał jeden alert z planu liczącego zdarzenia
i odrzucał cały plan wykrywający brak zakończenia: lista dozwolonych
diagnostyk nie zawierała `incomplete_window`. Teraz ta konkretna
[diagnostyka Zircolite][diagnostics] jest przyjmowana i pojawia się oddzielnie
w `plan_diagnostics` polecenia `evtx-rules`. Nadal nie jest alertem. Nie
zmieniono SQL planu, walidacji nieznanych powodów ani limitów projekcji.

Po poprawce rzeczywista sprawa i polecenie `evtx-rules` zwracają te same
pięć alertów: porównujemy identyfikatory reguł, dokładne granice okien,
metryki, klucze grup i numery rekordów źródłowych (nie wewnętrzne identyfikatory
SQLite). Porównanie pomija kolejność prezentacji i liczniki diagnostyczne o
wartości zero. Nie potwierdza wszystkich typów planów, precyzji podmilisekundowej,
projektowania kolumn z rzeczywistych EVTX ani działania innych wersji Zircolite.

## Powtórzenie

W przypiętym katalogu źródłowym Zircolite, z jego odrębnymi zależnościami:

```sh
FIX=/ścieżka/do/analizator/tests/data/zircolite-dfir36
python -m zircolite -q -e "$FIX/dfir36.jsonl" --json-input \
  -r "$FIX/dfir36.yml" -sr -o dfir36-result.json -l dfir36-run.log
```

Archiwalny `plans.json` jest niezmienionym plikiem z opcji `-sr`,
SHA-256 `2549d46a6b1a8414b1ac943c16759765467d6513bbe85c6b378b640e32337397`.
`reference.json` zachowuje z wyników wyłącznie powyższe pola porównania.
Bez instalacji Zircolite w środowisku Analizatora:

```sh
python -m pytest -q tests/test_zircolite_differential.py
```

[release]: https://github.com/wagga40/Zircolite/releases/tag/v4.11.0
[diagnostics]: https://github.com/wagga40/Zircolite/blob/b5e15df09eb0e1eb9d812b36a11a8ecef97817e3/zircolite/correlations.py#L43-L47
