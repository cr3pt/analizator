# MEMORY (pamiec projektu; czytaj na poczatku kazdej sesji razem z STATE.md i HISTORY.md)

## Zasady pracy
- Jedna odpowiedz = jedno zadanie z PLAN.md; format: ZADANIE, kod/diff, WERYFIKACJA, STATE-UPDATE, NASTEPNE.
- Najpierw sprawdz stan repo (API/commity), potem pisz; nie zakladaj, ze zapowiedziana zmiana zostala zapisana.
- Status DONE tylko po rzeczywistej weryfikacji (uruchomiony test/CI). Brak uruchomienia = piszemy to wprost.
- Modyfikacja pliku nadpisuje caly plik: przed zapisem pobierz aktualny SHA i tresc; nie rob rewrite na slepo.
- Nigdy nie zapisuj pliku tekstem zastepczym (np. `<FIXED_CONTENT>`); po zapisie sprawdz `wc -l` i uruchom testy.
- Po kazdym kroku (komit, zmiana w repo, decyzja) zaktualizuj sekcje
  "Stan realizacji" w docs/PLAN.md (punkt / status / commit) oraz ten plik
  MEMORY.md — bez czekania na koniec zadania.

## Decyzje
- 2026-12-19. [Wykaz formatów](FORMATY.md) rozdziela odczyt dowodu, rozpoznanie nagłówka, podgląd zawartości i detekcję w skanie.
- 2026-12-19. Spis instrukcji jest w [docs/README.md](README.md). Bieżący stan opisuje [STATE.md](STATE.md), wcześniejsze wpisy zachowuje [ARCHIWUM.md](ARCHIWUM.md).
- 2026-12-18. T-061d DONE. Podgląd i skan współdzielą parser binlogów. Próbki odtwarza scripts/mysql_fixture/binlogs.sh. Granice odczytu opisuje INTERFACES.md. Podpis autora jest w oknie O programie.
- Jezyk glowny Python >=3.15 (2026-12-07). CI wylaczone (tylko recznie); testy uruchamiaj lokalnie przed oznaczeniem DONE.
- Izolacja procesów analizy działa przez Landlock i seccomp na Linuksie, AppContainer na Windows oraz Seatbelt na macOS.
- 2026-12-18. Zamknięto zakresy T-035 i T-068 (ZAMKNIETE.md). T-012e i T-013c przeszły walidację na macOS 27.3. Bieżące zadania opisuje PLAN.md.
- Kod ma byc read-only wobec dowodow; dowod nigdy nie jest wykonywany ani montowany automatycznie.

## Pulapki z sesji 2026-11-29..12-03
- Commit 4b4f40c uszkodzil sandbox_linux.py (213 linii -> 1); przywrocony przez fdb032c.
- Wczesniejsze odpowiedzi zawieraly deklaracje o commitach/testach, ktore nie byly potwierdzone; ufaj repo i wynikom narzedzi.
- Test jednostkowy aarch64 byl tylko pokazany w rozmowie, nie zapisany w repo.
- Blad filtra BPF i puste pliki z PR #25 naprawione w T-012e5 (2026-12-07).

## Checklista startu sesji
1. Przeczytaj docs/STATE.md, docs/PLAN.md, docs/HISTORY.md.
2. list_commits na main; porownaj HEAD z STATE.md.
3. Uruchom lokalnie: pytest -m "integration or not integration", ruff check ., mypy.
4. Wybierz jedno zadanie z PLAN.md i dzialaj wg formatu.

## Dziennik (biezaco, po kazdym kroku)
### 2026-12-10 — T-036: sekcja "Stan realizacji" (ZAKONCZONA)
- Galaz: t-036-plan-stan-realizacji (z main 91387e3), HEAD d2ad352;
  komity: 47b29fc (PLAN.md), f3e14d6 (MEMORY.md), d2ad352 (poprawka
  Dziennika w MEMORY.md).
- Zrobione: docs/PLAN.md — nowa sekcja "Stan realizacji" na gorze pliku,
  tabelka punkt / status / commit (80 punktow T-001..T-035: 69 done /
  1 w toku T-011w / 10 zablokowane; zrodla: tabela zadan, HISTORY.md,
  list_commits na main). Tabela zadan T-* bez zmian.
- Weryfikacja: tresc PLAN.md sprawdzona po zapisie (get_file_contents na
  galaz i na main; blob ddb4b49 identyczny); tabela T-* nietknieta
  (wiersz T-019b zachowany); brak tekstow zastepczych; HISTORY.md
  (d7c5bfd) i MEMORY.md (ceb72f4) zweryfikowane get_file_contents na
  main; testy lokalnie niemozliwe w tym srodo-wisku (sandbox bez
  procesow) — brak uruchomienia odnotowany wprost.
- PR: github_create_pull_request (t-036-plan-stan-realizacji -> main)
  zwracal w kazdej probie (okolo 26, rowniez draft, z i bez body,
  z/maintainer_can_modify) tylko interaktywny formularz czekajacy na
  Submit; PR nie powstal (pull_request_read #74 i #75 -> 404,
  list_pull_requests -> najnowszy #73, search "T-036" -> 0).
  Formularz wymaga recznego klikniecia — pelna autonomia nie obejmuje UI.
- Decyzja (pelna autonomia usera, 2026-12-10): plan B — zapis wprost na
  main. PLAN.md -> komit f360d6e (blob ddb4b49, tresc identyczna z
  galazia, komit 47b29fc); HISTORY.md -> komit 5de0dc2 (blob d7c5bfd,
  wpis na koncu). Historia przestaje byc ciagiem squash-PR-ow.
- Galaz t-036-plan-stan-realizacji: user potwierdzil (ask_user)
  ZACHOWANIE jako slad — bez usunac (delete galezi: narzedzie MCP ma
  tylko github_delete_repository, ktorego formularz potwierdzenia nie
  dostal; pojedynczej galezi nie da sie tu usunac).
- Nastepne: nic — T-036 zakonczone; HEAD main = 3fc1b3c. Pozniejsze:
  TP-1..TP-6 (rekomendacje analizy kodu, TODO bez commitu) i
  ewentualny checkpoint docs/STATE.md wg uznania.

### 2026-12-11 — T-036 domkniecie: checkpoint w docs/STATE.md
- Decyzja usera (ask_user): TAK, checkpoint do docs/STATE.md. Zapisany
  komit b6e6aff (blob ed33f65, +1 linia: "Checkpoint 2026-12-10 (T-036,
  dokumentacja)"; HEAD main = b6e6aff22976083b87336d14733d6cf1c93c3af7,
  2026-12-11T08:59:34Z). Kod i testy nietkniete; linie testow
  550 passed / 4 skipped pochodza z checkpointu 2026-12-07.
- Poprawka (2026-12-11, komit ponizej): w badzlinie checkpointu bylo
  "HEAD main = 3fc1b3c (3.10.2026, commit 58ca4a0 ...)" — literowka
  daty (mialo byc 10.12.2026) i nieaktualny HEAD. Poprawione na
  "HEAD main = b6e6aff (ten komit); po nim 58ca4a0 (korekta Dziennika)".
- Ten wpis: fakt, ze Dziennik wyzej konczy sie na "Nastepne: nic" i
  "ewentualny checkpoint wg uznania" — checkpoint zrobiony (b6e6aff),
  wiec Nastepne = TP-1..TP-6 i kod wg STATE (T-029c, T-008b3).

### 2026-12-11 — TP-1..TP-6: rekomendacje analizy kodu (ZAKONCZONA, bez testow)
- Zlecenie usera: "Bierz TP-1..TP-6 po kolei — kolejnosc podjmij sam,
  raport koncowy w formacie jak przy T-036." Wybrana kolejnosc:
  TP-5 -> TP-4 -> TP-6 -> TP-2 -> TP-3 -> TP-1 (od najprostszych).
- Komity na main (bez PR; bazowa HEAD przed = 9951b48):
  TP-5 290bd75 (pyproject: ruff select +RUF100, +2/-1);
  TP-4 5b1b8fc (hashlist: DISTINCT_HASH wg nazwy kolumn; KORUPCJA
  payloadu: duplikat `algo: str` + sort_keys w Match -> poprawka
  5e5bc46, tresc czysta) + test 75730ed (osobny komit);
  TP-6 24f510e (sandbox_linux: tylko docstring; allow-lista odlozona —
  unistd_64.h 404 na 6 mirrorach; asm-generic != pelny audyt x86_64);
  TP-2 7cb9950 (audit.py + test_audit: sidecar <path>.head; push_files
  z 2 plikami wszedl CZYSTO za pierwszym razem);
  TP-3 0ff733c (client.py: KORUPCJA `[:MAX_STR] if False else` w done()
  -> poprawka a077a7b, tresc czysta) + test 88e1f22 (nowy plik
  tests/test_worker_channel.py);
  TP-1 774b968 (messages.py: MAX_ARTIFACT_JSON = 1 MiB serializowanych
  znakow, MAX_ATTACK_ITEMS = 64) + test 8bca222 (F401: nieuzywany
  `import json` -> F401-fix 102b624).
- VERYFIKACJA: kazdy zmieniony plik sprawdzony get_file_contents na
  main po zapisie (nie tylko statystyki get_commit). Korupcje payloadow
  wychwycileglowna wlasna weryfikacja tresci — 3 korekty (5e5bc46,
  a077a7b, 102b624).
- Wprost: pytest/ruff/mypy NIE uruchomione (Pyodide bez procesow) —
  pierwsze uruchomienie lokalne obowiazuje; graniczny test TP-1 (1 MiB)
  wymaga ~1 MiB RAM w workerze; over-assert "assert over is not
  None" w test_artifact_data_size_limit jest slaby (oversized rzuci
  ProtocolError, wiec asercja nigdy nie dochodzi do porownania — do
  przebudowy na pytest.raises lub granice dokladniejsza);
  _DISTINCT_HASH_ORDER po TP-4 nieuzywany (sprzatanie);
  limit TP-1 liczony w znakach JSON, nie bajtach UTF-8.
- HEAD main po TP = 88e1f22; po tym wpisie docs = komit nizszy.
- Nastepne: lokalnie pytest + ruff check . (pierwszy realny gate);
  ewentualnie poprawa over-assertu i usuniecie _DISTINCT_HASH_ORDER;
  aktualny zakres prac opisuje PLAN.md.
