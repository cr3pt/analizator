# Dokumentacja Analizatora

[Katalog detektorów i formatów](KATALOG.md) · [Co można otworzyć w podglądzie?](FORMATY.md#podgląd-zawartości) · [Lista detektorów](FORMATY.md#detektory-skanu)

## Pierwsza sprawa

1. [Zainstaluj program](INSTALL.md) i wybierz reguły oraz bazy.
2. Jeśli masz urządzenie lub katalog, [przygotuj kopię do analizy](ACQUISITION.md). Jeśli masz już obraz, przejdź do następnego kroku.
3. [Otwórz obraz, wybierz detektory i przygotuj raport](OBSLUGA.md). Instrukcja zawiera zrzuty ekranu i przykład dla macOS.

## Schemat skanowania z NSRL

![Kolejność analizy plików i odraczanie plików znanych z NSRL](skan-nsrl.svg)

[Zasady klasyfikacji i ponownego użycia skrótów](SKAN.md#schemat-skanowania-z-nsrl)

## Praca z istniejącą sprawą

| Co chcesz zrobić? | Gdzie zajrzeć |
|---|---|
| Sprawdzić reguły EVTX, rejestr, Shimcache, Amcache i SRUM | [Windows bez eksportu plików](WINDOWS.md) |
| Powiązać logowania Windows i przejrzeć alerty | [Korelacja i plan detekcji](DETEKCJA.md) |
| Otworzyć VDI, VMDK, VHD lub VHDX | [Dyski maszyn wirtualnych](SKAN.md#dyski-maszyn-wirtualnych) |
| Dokończyć przerwany skan lub zacząć od nowa | [Wznawianie i Rescan](SKAN.md#wznawianie-skanu-dysku-i-pamięci) |
| Sprawdzić, co robi `macho` lub inny wiersz w Postępie | [Etapy skanowania dysku](ETAPY-SKANU.md) |
| Zapisać log po błędzie | [Diagnostyka GUI i CLI](SKAN.md#diagnostyka) |
| Powiązać zdarzenia i przejrzeć pliki | [Analiza wyników](WYNIKI.md) |
| Prześledzić historię pliku i procesu lub skopiować IoC | [Oś czasu i zdarzenia](OBSLUGA.md#4-ustal-kolejność-zdarzeń) |
| Wyeksportować widok, przygotować raport i sprawdzić manifest | [Przekazanie wyników](DFIR-48-50-RAPORT.md) |
| Sprawdzić, co zmieniło się na dysku wokół alertu | [Oś czasu MACB w praktyce](MACB.md) |
| Otworzyć zapisane wyniki bez obrazu lub przebudować indeks | [Powrót do analizy](WYNIKI.md#powrót-do-analizy) |

## Rozwój i wydania

- [Plan przejścia na Rust](PLAN-RUST.md) i [wyniki pomiarów](RUST.md)
- [Bieżący plan rozwoju DFIR](ROADMAP-DFIR.md)

- [Stan projektu](STATE.md), [plan z kryteriami odbioru](PLAN.md) i [zadania zamknięte bez pełnego wdrożenia](ZAMKNIETE.md)
- [Specyfikacja](SPEC.md) i [interfejsy modułów](INTERFACES.md)
- [Testy lokalne](../README.md#testy), [walidacja na obrazach](VALIDATION.md) i [pomiary wydajności](BENCHMARK.md)
- [Budowanie pakietów](PACKAGING.md) i [licencje](LICENCJE.md)

## Historia projektu

[Decyzje projektowe](MEMORY.md) · [Dziennik zadań](HISTORY.md) · [Archiwalne wpisy stanu projektu](ARCHIWUM.md)
