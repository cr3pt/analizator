Ostatnie ukonczone: T-001 (CI nieweryfikowane), T-002, T-003, T-004, T-005 (lokalnie 4 passed)
Struktura: src/analizator/{cli.py,hashing.py,contracts/{types,protocols}.py,imageio/raw.py}, tests/{test_smoke,test_contracts,test_raw,test_hashing}.py, docs, .github/workflows
Interfejsy: docs/INTERFACES.md; imageio.RawImage(path, sector_size=512); hashing.hash_chunks(Iterable[bytes]) -> Digests(size, md5, sha1, sha256); hashing.hash_image(ImageSource, chunk) -> Digests
Decyzje: SPEC section 3; czasy int ns UTC; push prosto na main, kazdy zapis wymaga confirm_action (brama systemowa)
Problemy: libfsapfs bez snapshotow i T2; CI nieuruchomione; /dev/rdiskN i Windows nieprzetestowane; hash jednowatkowy (Rust/wielowatkowosc pozniej)
Nastepny krok: T-006 (dziennik audytowy z lancuchem hashy)
