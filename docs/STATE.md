Ostatnie ukonczone: T-001 (CI nieweryfikowane), T-002..T-007 (lokalnie testy przechodza)
Struktura: src/analizator/{cli.py,hashing.py,audit.py,casedb.py,contracts/{types,protocols}.py,imageio/raw.py}, tests/{test_smoke,test_contracts,test_raw,test_hashing,test_audit,test_casedb}.py, docs, .github/workflows
Interfejsy: docs/INTERFACES.md; RawImage; hashing.hash_chunks/hash_image -> Digests; audit.AuditLog/verify; casedb.CaseDB(path): set_meta/get_meta, add_evidence(ImageInfo, Digests|None), list_evidence, add_note/notes_for, tag/untag/tags_for, add_bookmark/list_bookmarks, add_artifact(Artifact)/artifacts(kind=None), schema_version, close; MIGRATIONS (PRAGMA user_version)
Decyzje: SPEC section 3; czasy int ns UTC; JSONL + lancuch SHA-256; SQLite z foreign_keys, zapytania tylko parametryzowane; push prosto na main (confirm_action)
Problemy: libfsapfs bez snapshotow i T2; CI nieuruchomione; /dev/rdiskN i Windows nieprzetestowane; head audytu trzeba zapisywac poza logiem; brak PostgreSQL (opcjonalny, pozniej)
Nastepny krok: T-008 (E01 libewf, DMG) lub T-009 (partycje) - T-009 nie wymaga bibliotek zewnetrznych
