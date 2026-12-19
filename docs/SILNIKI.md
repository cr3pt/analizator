# Analiza pliku EVTX w lokalnych kontenerach

[Detekcja i korelacja](DETEKCJA.md) · [Dokumentacja](README.md)

Wybierz w **Logowaniach sieciowych** jeden silnik lub **Wszystkie silniki**, kliknij **Uruchom na EVTX** i wskaż wyeksportowany plik. Analiza uruchamia się w tle. Raporty trafiają do katalogu `engine-results` w sprawie, a obsługiwane trafienia do tabeli artefaktów. Najpierw wykonaj skan EVTX w sprawie, żeby importer mógł połączyć trafienia z rekordami źródłowymi. Przygotowanie obrazów wykonujesz raz dla danej wersji narzędzi i reguł.

## Przygotowanie

Wymagany jest lokalny Docker z kontenerami Linux, dostępny przez polecenie `docker` w środowisku Analizatora. Domyślne połączenie to `unix:///var/run/docker.sock` lub `npipe:////./pipe/docker_engine` na Windows. Dla innego lokalnego gniazda Unix ustaw `DOCKER_HOST`. Program nie korzysta ze zdalnych kontekstów Docker. Korzystaj z zaufanych obrazów, binariów i reguł. Sprawdź ich pochodzenie, sumy i warunki licencji.

| Silnik | Domyślny obraz | Zawartość |
|---|---|---|
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | `analizator-hayabusa:local` | W katalogu budowania umieść wykonywalny plik Linux o nazwie `hayabusa`, katalog `config` z profilami oraz komplet `rules` z `rules/config`. Analizator wybiera `dfir-timeline -t jsonl` lub wcześniejsze `json-timeline --JSONL-output` i profil standard. |
| [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw) | `analizator-chainsaw:local` | W osobnym katalogu umieść plik Linux `chainsaw` i katalog `rules` z natywnymi regułami Chainsaw. Profil `hunt` używa `-r /rules`. |
| [Zircolite](https://github.com/wagga40/Zircolite/blob/master/docs/Usage.md) | `wagga40/zircolite:latest` | Lokalny obraz z `python3`, plikiem `zircolite.py` w katalogu roboczym i domyślnym zestawem reguł Windows. |

Poniższe polecenia uruchom w katalogu repozytorium po podstawieniu własnych ścieżek do katalogów z dystrybucjami. Pliki wykonywalne muszą pasować do architektury kontenera. Do budowania użyj oddzielnych katalogów bez danych sprawy. Przygotowanie obrazów może wymagać internetu.

```sh
docker build -f scripts/engines/hayabusa.Dockerfile -t analizator-hayabusa:local /opt/tools/hayabusa
docker build -f scripts/engines/chainsaw.Dockerfile -t analizator-chainsaw:local /opt/tools/chainsaw
docker pull wagga40/zircolite:latest
```

Przed pracą na materiale dowodowym sprawdź każdy obraz na znanym pliku testowym i porównaj trafienia z samodzielnym uruchomieniem narzędzia. Testy projektu używają symulatorów silników. Nie potwierdzają zgodności konkretnego wydania i konfiguracji.

## Uruchamianie z terminala

```sh
analizator run-detections --case sprawa.noindex --engine all --input Security.evtx --json
analizator run-detections --case sprawa.noindex --engine chainsaw --input Security.evtx --timeout 1200
analizator run-detections --case sprawa.noindex --engine hayabusa --engine-image analizator-hayabusa:local --input Security.evtx
```

Parametr `--engine-image` zmienia obraz pojedynczego silnika. Program rozwiązuje nazwę do lokalnego ID obrazu przed startem i zapisuje je w audycie. Przy analizie nie pobiera obrazów ani reguł. Zmiana zestawu reguł wymaga przygotowania nowego obrazu.

## Zakres i kontrola wyników

- Analizator sprawdza nagłówek i kopiuje jeden plik EVTX do tymczasowego pliku w katalogu sprawy. Wszystkie silniki czytają tę samą kopię przez standardowe wejście. Polecenie nie montuje katalogów hosta. Kontener działa bez sieci, z systemem plików tylko do odczytu i zapisywalnym katalogiem tymczasowym. Obraz musi zawierać `/bin/sh`, `cat` i GNU `timeout`.
- Limit wejścia wynosi 512 MiB. Na silnik przypadają 2 CPU, 3 GiB pamięci, 128 procesów i 1 GiB na tymczasowe dane w pamięci. Domyślny limit czasu wynosi 600 s na silnik, zakres 1–86400 s. Raport może mieć do 16 MiB oraz 50 000 obsługiwanych trafień. Duże sprawy i duże bazy robocze mogą przekroczyć te limity.
- `all` uruchamia silniki kolejno. Błąd silnika nie usuwa udanych wyników. Kod wyjścia 1 oznacza błąd, także częściowy. Kod 3 oznacza problem z audytem i brak uruchomienia. Szczegóły znajdują się w `runs` przy użyciu `--json` oraz w dzienniku audytu. Po wymuszonym przerwaniu sprawdź wpisy rozpoczęcia bez odpowiadającego zakończenia.
- Sprawdź `found`, `stored`, `linked`, `skipped_rows` oraz sumy SHA-256 źródła i raportu. Rozpoznana pusta lista JSON lub pusty raport JSONL Hayabusy po poprawnym zakończeniu oznacza zero zgłoszonych wyników. Brak pliku raportu jest błędem. Brak trafień nie potwierdza bezpieczeństwa hosta.
- Zachowaj oryginalne raporty. Identyczny eksport nie tworzy duplikatów. Zmiana kolejności lub treści rekordów zmienia sumę pliku i może skutkować nowymi wpisami. Zakres obsługiwanych formatów opisuje [import](DETEKCJA.md#import-wyników-zewnętrznych).
