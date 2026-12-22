# Stan projektu

**19 grudnia 2026 r.** [Wykaz analizatorów i formatów](FORMATY.md) uzupełnia instrukcje skanowania i analizy wyników. [Plan](PLAN.md) obejmuje 187 zadań wykonanych i 2 zamknięte bez pełnego wdrożenia.

## Ostatnia weryfikacja funkcji

**2026-12-22** — T-074 DONE. Testy bezpieczeństwa na main 235ea32, Linux. Worker nie zmienia już limitów innych procesów (prlimit64) i nie ma dostępu do pamięci współdzielonej SysV. Wzorce Sigma z wieloma `*` działają w czasie liniowym. Seatbelt i AppContainer nie były sprawdzane.

**2026-12-18** — T-061d DONE. Skan ISO z binlogami MySQL 8.0 i MariaDB 10.11, logami tekstowymi, auto.cnf i mysql.ibd wykrył 42 artefakty modułu mysql. Z opcją `--no-mysql` wykrył 0. Obie próby zakończyły się bez błędów i z poprawnym audytem. Podgląd w izolacji odczytał UPDATE w obu plikach. Testy powiązanych modułów i GUI na macOS przeszły (83), pominięto test ext4 z powodu braku mke2fs. Ruff i mypy bez uwag. [Plan](PLAN.md) nie ma otwartych pozycji.

**2026-12-18** — T-012e i T-013c zweryfikowano na macOS 27.3. Testy izolacji przeszły, a próba z DMG potwierdziła zgodność kopii i odmowę przy zamontowanej partycji. T-035 oraz T-068 [zamknięto bez pełnego wdrożenia](ZAMKNIETE.md).

## Historia

[Wcześniejsze wpisy stanu projektu](ARCHIWUM.md) · [Dziennik zadań](HISTORY.md) · [Decyzje projektowe](MEMORY.md)
