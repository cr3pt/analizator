from contextlib import closing

from analizator.detect.hashlist import _LOOKUP_DIGESTS, Digests, HashDB, normalize


def test_three_hashes_use_one_indexed_statement_in_the_original_order(tmp_path):
    with closing(HashDB(str(tmp_path / "test.db"))) as db:
        d = Digests(10, "a" * 32, "b" * 40, "c" * 64)
        db.import_lines("a", "bad", [d.sha256 + " flagged", d.md5])
        db.import_lines("z", "good", [d.sha1, d.sha256])
        expected = [m for h in (d.sha256, d.sha1, d.md5) for m in db.lookup(h)]
        statements = []
        db._db.set_trace_callback(statements.append)
        assert db.lookup_digests(d) == expected
        assert len(statements) == 1
        query = db._db.execute("EXPLAIN QUERY PLAN " + _LOOKUP_DIGESTS,
                               tuple(normalize(h) for h in (d.sha256, d.sha1, d.md5)))
        assert any("SEARCH e" in row[3] and "(hash=?)" in row[3] for row in query)


def test_lookup_digests_preserves_duplicates_and_ignores_invalid_inputs(tmp_path):
    with closing(HashDB(str(tmp_path / "test.db"))) as db:
        h = "a" * 32
        db.import_lines("a", "info", [h + " label"])
        d = Digests(10, h, "invalid", " " + h.upper() + " ")
        assert db.lookup_digests(d) == [*db.lookup(h), *db.lookup(h)]
