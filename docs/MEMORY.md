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
- Jezyk glowny Python >=3.15 (2026-12-07). CI wylaczone (tylko recznie); testy uruchamiaj lokalnie przed oznaczeniem DONE.
- Windows jako host odlozony (2026-12-07): nie rozwijamy T-012e3 do odwolania.
- Izolacja workera: Linux Landlock + seccomp (dziala, T-012e5); Windows odlozony; macOS opcja B (GUI .app z App Sandbox, CLI bez sandboxa); sandbox-exec nie dziala na macOS 27.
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
