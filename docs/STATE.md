Ostatnie ukonczone: T-001 (CI nieweryfikowane), T-002..T-006 (lokalnie testy przechodza)
Struktura: src/analizator/{cli.py,hashing.py,audit.py,contracts/{types,protocols}.py,imageio/raw.py}, tests/{test_smoke,test_contracts,test_raw,test_hashing,test_audit}.py, docs, .github/workflows
Interfejsy: docs/INTERFACES.md; RawImage(path, sector_size=512); hashing.hash_chunks/hash_image -> Digests; audit.AuditLog(path).append(actor, action, target, sha256=None, details=None) -> AuditEvent; .record(AuditEvent); .head; audit.verify(path) -> VerifyResult(ok, entries, head, error, line)
Decyzje: SPEC section 3; czasy int ns UTC; JSONL + lancuch SHA-256 (prev_hash w evencie); push prosto na main, kazdy zapis wymaga confirm_action
Problemy: libfsapfs bez snapshotow i T2; CI nieuruchomione; /dev/rdiskN i Windows nieprzetestowane; obciecie ogona logu niewykrywalne bez zewnetrznej kotwicy head (zapisac head w raporcie)
Nastepny krok: T-007 (baza case SQLite)
