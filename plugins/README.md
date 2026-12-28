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
2. **Przenieś kod do pakietu Analizatora**, do `src/analizator/artifacts/`
   albo `src/analizator/detect/`. Dane z dowodu czytaj wyłącznie przez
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
