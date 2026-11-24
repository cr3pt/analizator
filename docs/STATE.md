Ostatnie ukonczone: T-001 (kod, CI nieweryfikowane), T-002 (spike)
Struktura: src/analizator, tests, docs, .github/workflows
Interfejsy: analizator.cli.main(argv: list[str] | None) -> int
Decyzje: Python+Protocol/dataclasses, Rust tylko carving/hash; PySide6 + CLI; libfsapfs podstawa APFS; parsery sandboxowane; MVP wg SPEC §6; apfs-fuse odrzucony jako zaleznosc (GPL, stalled, FUSE)
Problemy: libfsapfs bez snapshotow i T2; CI nieuruchomione; testy po calosci wg decyzji uzytkownika
Nastepny krok: T-003 (kontrakty), nowe zadanie T-010a (spike snapshotow APFS)
