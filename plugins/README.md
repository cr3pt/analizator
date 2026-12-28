# Przykładowy detektor Analizatora

[Manifest](example/plugin.toml) · [Kod detektora](example/detector.py)

To **nieaktywny szablon deweloperski**. Program nie przeszukuje katalogu
`plugins/`, nie instaluje jego zawartości i nie pokazuje przykładu w menu,
w `scan --help` ani w „Postępie”. Manifest przedstawia proponowany opis
rozszerzenia; obecna wersja go nie wczytuje.

## Co gdzie wpisać

| Plik lub pole | Do czego służy |
|---|---|
| `plugin.toml`, `id` i `module` | Stabilny identyfikator etapu i identyfikator źródła artefaktów. Nie zmieniaj ich tylko po to, by zmienić etykietę w GUI. |
| `plugin.toml`, `name` i `description` | Nazwa dla człowieka i krótki zakres analizy: wejście, wynik i ograniczenia detektora. |
| `plugin.toml`, `group` i `platforms` | Temat oraz wszystkie pasujące platformy. Wspólny detektor ma jeden identyfikator, nawet jeśli pojawia się w profilach kilku systemów. |
| `plugin.toml`, `entrypoint` | Moduł i funkcja uruchamiana przez workera. Ścieżka w przykładzie jest opisowa; nic jej automatycznie nie importuje. |
| `detector.py`, `scan(fs, entries, errors)` | Szablon zwykłego detektora. `fs` to dostęp tylko do odczytu do wybranego woluminu, `entries` to iterator wpisów, a `errors` służy do raportowania problemów odczytu. Funkcja zwraca artefakty przez `yield`. |

Przykład rozpoznaje wyłącznie mały, przydzielony plik o nazwie
`ANALIZATOR-EXAMPLE.log` z fikcyjnym nagłówkiem. Wynik zawiera ścieżkę,
czas modyfikacji i rozmiar, bez treści pliku. Zwykłe pliki są pomijane.
To nie jest parser logów serwerowych.

## Jak rozwinąć rzeczywisty detektor

1. **Ustal format i próbki testowe.** Dodaj przykłady poprawne, obcięte,
   z nietypowym kodowaniem i zbyt duże. Dla usługi działającej na kilku
   systemach oddziel rozpoznanie lokalizacji od odczytu formatu.
2. **Przenieś kod do pakietu Analizatora**, do `src/analizator/plugins/standard/`.
   Dane z dowodu czytaj wyłącznie przez
   `fs` workera; nie otwieraj plików hosta, nie uruchamiaj próbek ani nie używaj
   sieci. Najpierw wybierz kandydatów bez odczytu zawartości, potem używaj
   ograniczonych odczytów i jawnie raportuj przekroczenie limitów.
3. **Dodaj jeden wpis `DetectorSpec` do
   [rejestru wbudowanych pluginów](../src/analizator/plugins/registry.py).**
   Wskaż nazwę modułu parsera i funkcję wejściową, stabilny identyfikator i
   źródło artefaktów. Dla zwykłego detektora wybierz tę samą strategię co
   porównywalny detektor w rejestrze. Wybierz grupę, jedną lub więcej platform
   i (tylko gdy jest niezbędny) konkretny system plików. Dopuszczenie
   w CLI/GUI i workerze wynika z rejestru; nie dopisuj nazwy w trzech miejscach.
4. **Sprawdź uruchomienie przez skan**, nie tylko bezpośrednio przez funkcję.
   Zweryfikuj, że detektor nie jest wykonywany dwa razy przez samo przypisanie
   do kilku profili. Jeśli później dodasz równoległość lub wznowienie wewnątrz
   etapu, porównaj wyniki z wykonaniem seryjnym.

Rejestr podglądu plików jest oddzielny. Rozszerzenia skanu nie powinny nigdy
być wykrywane w analizowanym obrazie ani w katalogu sprawy. Zobacz też
[kontrakt workera](../docs/INTERFACES.md#rejestr-etapów-skanu).

## Standard i Custom

**Standard** to detektory dostarczane z Analizatorem. Kod tych detektorów znajduje się w `src/analizator/plugins/standard/`. Ich rejestr, ustawienia
i sposób skanowania są niezależne od Custom.

**Custom** to reguły dostarczane z zewnątrz, używane na żądanie na jednym
wybranym pliku. Obsługiwany jest wyłącznie mały manifest JSON w formacie
[przykładowej reguły](custom-example/marker.json): wersja schematu `1`,
identyfikator z prefiksem `custom.` i lista od 1 do 16 dosłownych wzorców
bajtowych zapisanych małymi literami w hex, każdy od 1 do 64 bajtów.
Trafienie oznacza wystąpienie dowolnego z tych wzorców w surowych bajtach
wybranego pliku. Reguła nie rozpakowuje archiwów ani nie interpretuje
poleceń, wyrażeń regularnych, skryptów, URL-i czy ścieżek do dodatkowych
plików. Program nie importuje żadnych skryptów, bibliotek ani paczek Custom.

Regułę wybiera analityk z lokalnego pliku; wpis znaleziony na obrazie
nie może sam dodać ani uruchomić reguły. Na hoście sprawdzany jest tylko
manifest. Treść wybranego dowodu jest odczytywana przez istniejący worker
i przekazywana zaufanym kanałem do odłączonej VM. Warunek sprawdza się w VM;
na zewnątrz wraca tylko **trafienie / brak trafienia**. Nie wracają fragmenty
pliku, pozycje dopasowań, nazwy plików ani surowe logi gościa. Nie ma ścieżki
zastępczej na hoście. Jeżeli runtime nie obsługuje Custom, trzeba go
przebudować; Analizator odmówi wykonania zamiast skanować poza VM.

Przykład CLI, na uprawnionym dowodzie:

```bash
analizator vm-scan-image obraz.E01 --partition 2 --path /katalog/plik.log \
  --custom-plugin plugins/custom-example/marker.json
```

Brak trafienia oznacza tylko brak dopasowania tej reguły, nie ocenę
bezpieczeństwa pliku.
