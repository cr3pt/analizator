# DFIR-48–50: od podglądu eksportu do sprawdzenia źródła

## Sprawdź przed zapisaniem

W GUI otwórz **Raport** i [przejrzyj próbki](DFIR-48-PODGLAD-RAPORTU.md). Przejrzyj zakres i próbki treści przed zapisaniem,
zwłaszcza notatki, wnioski, wartości dowodowe, lokalne ścieżki i ewentualne
odpowiedzi LLM. Podgląd nie jest narzędziem anonimizacji. Raport całej sprawy
nie stosuje filtrów tabel. Do zestawienia widocznych wierszy użyj
[Eksportuj widok](DFIR-43-EKSPORT-WIDOKU.md).

## Porównaj formaty

```sh
analizator report --case sprawa.noindex --out raport.json --tz UTC
```

Tak jak HTML i PDF, JSON korzysta z tych samych ustawień limitu i wyboru LLM.
`schema: "analizator.case-report"`, `version: 1` oznaczają uporządkowane bloki
raportu, a nie zrzut bazy sprawy. `audit_integrity` opisuje wynik weryfikacji
audytu wejściowego. JSON zapisuje brak czasu jako `null`; w HTML i PDF pole
pozostaje puste. HTML pokazuje tekst jako tekst, a nie znaczniki. PDF używa
widocznych zapisów znaków spoza WinAnsi i może zawijać lub skracać długie
komórki tabel; JSON jest dogodniejszy do dalszego porównywania pól.
Wynik testu dotyczy zgodności znaczenia sprawdzonych pól, nie wyglądu,
całego alfabetu ani identyczności bajtowej formatów.

HTML, PDF i JSON sprawdzono niezależnymi czytnikami na kopiach tej samej
sprawy, z tym samym wejściowym audytem. Porównano zdarzenie z precyzyjnym
czasem, artefakt bez czasu, tekst z dowodu (w tym znacznik HTML, znak
spoza WinAnsi i znak sterujący) oraz stan poprawnego i uszkodzonego audytu.

## Odtwórz wniosek

1. Zweryfikuj paczkę zaufanym [manifestem](DFIR-46-47-HANDOFF.md).
   Zgodność potwierdza bajty pliku względem manifestu, nie autentyczność
   nadawcy ani prawdziwość wniosku.
2. W sekcji wniosków odczytaj treść, ograniczenia i numer artefaktu. Dla
   źródłowego rekordu EVTX obecnego w raporcie powinien być oddzielny
   lokalizator: powiązany numer dowodu, partycja, numer i bajtowa pozycja
   rekordu w dzienniku. Nie zastępuj brakującej informacji domysłem.
3. Jeżeli masz osobną autoryzację i dostęp do dowodu, potwierdź jego sumę
   właściwą dla formatu. Otwórz dziennik z właściwego woluminu tylko do odczytu,
   przejdź pod zapisany offset, a następnie porównaj numer i treść rekordu.
   Dopiero wtedy oceń, czy wniosek wynika z materiału i czy jego ograniczenia
   nadal obowiązują. Manifest raportu nie zawiera automatycznie dowodu.

Próba referencyjna sprawdza zwykłe logowanie typu 2 w rekordzie 755 z
publicznego dziennika Security dołączonego do testów. Analizator dekoduje
oryginał przez testowy system plików, zapisuje wniosek i eksportuje raport
po akceptacji podglądu GUI, a następnie tworzy manifest. Drugi odczyt nie bierze danych z bazy: sprawdza SHA-256
pliku raportu i znaną sumę osobno udostępnionego dziennika, a
`python-evtx 0.8.1` odczytuje rekord pod offsetem z raportu. Potwierdza
EventID 4624, EventRecordID 755 i LogonType 2, lecz nie tożsamość osoby
przy klawiaturze. Oryginał nie zmienia się. Nie jest to próba E01,
montowania woluminu ani natywnego workera.

```sh
python -m pip install pypdf python-evtx==0.8.1 PySide6
python -m pytest -q tests/test_report_semantic_parity.py tests/test_report_handoff_trace.py
```
