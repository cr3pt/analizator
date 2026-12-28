from types import SimpleNamespace
from unittest import TestCase

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.yara_scan import MAX_MATCHES, _match


class TestLocations(TestCase):
    def test_bounded_locations(self):
        def locations(count):
            for i in range(count):
                self.assertLessEqual(i, MAX_MATCHES)
                yield SimpleNamespace(offset=i, length=1)

        for count in (0, MAX_MATCHES, MAX_MATCHES + 100):
            pattern = SimpleNamespace(identifier="$a", matches=locations(count))
            rule = SimpleNamespace(identifier="demo", namespace="default", metadata=[], patterns=[pattern], tags=[])
            art = _match(FileEntry("demo", 1, "file", 1024), rule)
            self.assertEqual(art.data["matches_truncated"], count > MAX_MATCHES)
            self.assertEqual(art.data["matches"], [
                {"pattern": "$a", "offset": i, "length": 1} for i in range(min(count, MAX_MATCHES))
            ])
