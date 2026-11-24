Ostatnie ukonczone: T-001 (CI nieweryfikowane), T-002, T-003, T-004 (lokalnie 5 passed)
Struktura: src/analizator/{cli.py,contracts/{types,protocols}.py,imageio/raw.py}, tests/{test_smoke,test_contracts,test_raw}.py, docs, .github/workflows
Interfejsy: docs/INTERFACES.md; imageio.RawImage(path, sector_size=512): ImageSource + iter_chunks(chunk) + context manager
Decyzje: SPEC section 3; czasy int ns UTC; zapisy do GitHub wymagaja confirm_action (brama systemowa), push prosto na main
Problemy: libfsapfs bez snapshotow i T2; CI nieuruchomione; urzadzenia blokowe (/dev/rdiskN) nieprzetestowane
Nastepny krok: T-005 (hashowanie strumieniowe)
