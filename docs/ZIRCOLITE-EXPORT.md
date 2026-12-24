# Zircolite: profile eksportu a dowody korelacji

Sprawdzono wydanie [v4.11.0](https://github.com/wagga40/Zircolite/releases/tag/v4.11.0)
(`b5e15df09eb0e1eb9d812b36a11a8ecef97817e3`) z pySigma 2.5.0 i backendem SQLite 2.4.0.
Poniższe rozróżnienia dotyczą tego wydania i wbudowanych profili, nie wszystkich
szablonów użytkownika. [Zapisane próbki](../tests/data/zircolite-4.11/) wygenerowano z
czterech fikcyjnych rekordów JSONL: dwa stanowią dowody korelacji, trzeci ma pojedyncze
trafienie innej reguły, a czwarty nie ma trafień. Nie są to dane z rzeczywistego EVTX.

| Profil | Co rzeczywiście zawiera | Czego nie wolno wnioskować |
| --- | --- | --- |
| Domyślne `-o detections.json` | Tablica reguł. Dla zwykłej reguły `matches[]` zawiera zdarzenia. Przy korelacji `result_type: correlation` oznacza regułę i jej alerty, a `matches[].evidence[].event` niesie rekordy źródłowe. | `count` / `alert_count` liczą alerty, nie członków. `event_count` w regule liczy unikalne zdarzenia z alertów, a w pojedynczym alercie opisuje ten alert. Ani `event_ids`, ani `event_id` opakowania nie są Windows EventID ani EventRecordID. |
| Detekcje `--csv` | Po jednym wierszu zdarzenia lub alertu. Dla alertu `result_type` i pole `evidence` jako tekst JSON w komórce. | `rule_count` nie identyfikuje członków. CSV nie gwarantuje zachowania tekstu źródłowego bajt w bajt. W standardowym nagłówku próbki nie ma `rule_id`. |
| Wbudowany `exportNDJSON.tmpl` | Po jednym obiekcie na dopasowanie, z metadanymi reguły na poziomie rekordu. Przy korelacji `result_type` i zagnieżdżone `evidence[].event` są na poziomie wiersza, bez `matches`. | Rozszerzenie NDJSON nie wystarcza do rozpoznania semantyki: to nie to samo co oś czasu, spłaszczony eksport ani dowolny własny szablon. |
| `exportSummaryCSV.tmpl` | Po jednym wierszu na regułę, z `count`, bez typu wyniku i bez listy rekordów. | Dwa wiersze z `count=1` mogą oznaczać zwykłe trafienie i alert oparty na dwóch zdarzeniach. Nie wolno tworzyć z nich fikcyjnych członków ani identyfikować typu po tytule. |
| Oś JSONL, `--timeline-scope detections --timeline-profile minimal/standard` | Projekcja/tekst podsumowujący. Dla próbki korelacji liczność jest w `Details`, bez jawnego typu wiersza i bez listy członków. | Tekst `Details` ani brak EventID nie są stabilnym znacznikiem typu. |
| Oś JSONL, `--timeline-scope detections --timeline-profile full` | W próbce `AllFields` zachowuje `result_type` oraz `evidence[].event` alertu. | Czas głównego wiersza osi jest czasem alertu. Przy odczycie źródła należy używać pola czasu z konkretnego rekordu, nie projekcji osi. |
| Oś JSONL, `--timeline-scope all` | `RowType` rozdziela `event` od `correlation`. `minimal` nie ma odsyłaczy członków. `standard` i `full` przewidują `EvidenceRefs` do osobnych wierszy `EventRef` oraz `EventCount`. Potwierdzono `standard` na próbce i `full` w konfiguracji wydania. | Referencje są lokalne dla eksportu. `MatchCount` dotyczy bezpośrednich trafień reguł i może wynosić zero dla członka korelacji. `Matches` to metadane reguł, nie lista źródłowych zdarzeń. |

Źródła w przypiętym wydaniu: [budowa wyników korelacji](https://github.com/wagga40/Zircolite/blob/b5e15df09eb0e1eb9d812b36a11a8ecef97817e3/zircolite/core.py#L1426-L1499),
[zapis grup JSON](https://github.com/wagga40/Zircolite/blob/b5e15df09eb0e1eb9d812b36a11a8ecef97817e3/zircolite/results.py#L71-L104),
[eksport wierszowy](https://github.com/wagga40/Zircolite/blob/b5e15df09eb0e1eb9d812b36a11a8ecef97817e3/zircolite/exports.py#L75-L105),
[format osi](https://github.com/wagga40/Zircolite/blob/b5e15df09eb0e1eb9d812b36a11a8ecef97817e3/zircolite/timeline.py#L597-L652)
i [instrukcja wydania](https://github.com/wagga40/Zircolite/blob/b5e15df09eb0e1eb9d812b36a11a8ecef97817e3/docs/Usage.md#all-events-timeline).

## Wniosek dla importu Analizatora

Wersjonowanym pierwszym kandydatem jest domyślny JSON: jawny typ korelacji pozwala
odróżnić alert od pojedynczego trafienia. Bez listy rekordów trzeba zachować jawne
podsumowanie bez fikcyjnego dopasowania. Jeżeli lista istnieje, dopasowanie każdego
członka może używać wyłącznie jego własnego zestawu `Computer`, `Channel`,
`EventID`, `EventRecordID` oraz pełnego `SystemTime`. Czas wystąpienia korelacji
nie może go zastąpić: w próbce alert ma czas `.235Z`, a należące do niego
zdarzenie `.2345678Z`. Tytuły, liczności, lokalne identyfikatory SQLite i numery
odnośników osi nie są podstawą do wiązania zdarzeń ze sprawą.

Analizator importuje jawnie oznaczony alert z domyślnej tablicy JSON jako jedno
`correlation_summary`: zachowuje identyfikator alertu, jego własny czas, pozycję i SHA-256
eksportu oraz deklarowaną liczność, jeśli istnieje. Liczność nie jest liczbą
zweryfikowanych rekordów. Podsumowanie nie jest zdarzeniem na osi ani powiązaniem
z EVTX. Każdy rzeczywisty obiekt w `evidence[].event` staje się osobnym wpisem
`correlation_member` ze wskazaniem podsumowania i oryginalnej pozycji. Analizator
wiąże go tylko z jednym nieodzyskanym rekordem EVTX zgodnym pod względem hosta,
kanału, identyfikatora zdarzenia, numeru rekordu i pełnego czasu ze strefą. Przy
braku lub niejednoznaczności dopasowania zachowuje członka bez odsyłacza.
Zapisane wcześniej wyniki pozostają bez zmian. Po aktualizacji z DFIR-12 ponowny
import tego samego pliku może dodać brakujących członków, nie dublując podsumowania.
Nie dodano obsługi CSV, osi ani spłaszczonego NDJSON. Pola `sigma` oraz inne teksty
z pliku traktujemy jako dane, nigdy jako kod.

## Odtworzenie próbek

Z katalogu źródłowego przypiętego wydania, po instalacji jego własnych zależności,
skopiuj do niego `dfir11-input.jsonl` i `dfir11-rules.yml` z katalogu próbek. Przykład Bash:

```sh
mkdir -p dfir11-out
common=(-q -e dfir11-input.jsonl --json-input -r dfir11-rules.yml)
python -m zircolite "${common[@]}" -o dfir11-out/detections.json -l dfir11-out/run.log \
  --timeline dfir11-out/all-standard.jsonl --timeline-scope all --timeline-profile standard \
  -t templates/exportNDJSON.tmpl -T dfir11-out/detections.ndjson \
  -t templates/exportSummaryCSV.tmpl -T dfir11-out/summary.csv
python -m zircolite "${common[@]}" --csv -o dfir11-out/detections.csv -l dfir11-out/run-csv.log
python -m zircolite "${common[@]}" -n --timeline dfir11-out/all-minimal.jsonl \
  --timeline-scope all --timeline-profile minimal
for profile in minimal standard full; do
  python -m zircolite "${common[@]}" -n --timeline "dfir11-out/timeline-${profile}.jsonl" \
    --timeline-scope detections --timeline-profile "$profile"
done
```

Próbki wynikowe pochodzą z tych poleceń, z normalizacją końca linii w detekcjach CSV.
`python -m pytest -q tests/test_zircolite_profiles.py` sprawdza rozróżnienia bez instalacji
Zircolite w środowisku Analizatora.
