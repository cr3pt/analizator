Ostatnie ukonczone: T-001 (CI nieweryfikowane), T-002..T-007, T-009 (lokalnie testy przechodza)
Struktura: src/analizator/{cli.py,hashing.py,audit.py,casedb.py,contracts/,imageio/raw.py,partitions/{__init__,mbr,gpt,apm}.py}, tests/{test_smoke,test_contracts,test_raw,test_hashing,test_audit,test_casedb,test_partitions}.py, docs, .github/workflows
Interfejsy: docs/INTERFACES.md; RawImage; hash_chunks/hash_image; AuditLog/verify; CaseDB; partitions.scan(ImageSource) -> PartitionTable(scheme: gpt|apm|mbr|None, partitions: tuple[Partition], warnings: tuple[str])
Decyzje: SPEC section 3; czasy int ns UTC; GPT: CRC naglowka obowiazkowe, fallback na backup, probuje sektorow info/512/4096; MBR: kontener rozszerzony pomijany, raportowane tylko logiczne (index>=5); APM: Apple_Free pomijane; push prosto na main (confirm_action)
Problemy: libfsapfs bez snapshotow i T2; CI nieuruchomione; /dev/rdiskN i Windows nieprzetestowane; partycje testowane tylko na syntetycznych obrazach (brak realnych obrazow Mac/Windows); hybrydowe MBR/GPT nieobslugiwane; head audytu poza logiem
Nastepny krok: T-011 (pytsk3: NTFS/ext4/FAT/HFS+) lub T-008 (E01, wymaga libewf)
