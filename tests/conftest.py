# FILE: tests/conftest.py
"""Every test gets its own empty data directory: content installed by `rules update` on the
developer's machine must not change test results (T-042)."""
import pytest


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path_factory, monkeypatch):
    from analizator.rules.installed import attack_catalogue

    monkeypatch.setenv("ANALIZATOR_DATA_DIR", str(tmp_path_factory.mktemp("data")))
    attack_catalogue.cache_clear()
    yield
    attack_catalogue.cache_clear()


@pytest.fixture
def noindex_dir(tmp_path):
    """CLI output folder that satisfies the macOS evidence policy."""
    dest = tmp_path / "output.noindex"
    dest.mkdir(mode=0o700)
    return dest
