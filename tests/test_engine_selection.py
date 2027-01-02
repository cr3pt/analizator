from types import SimpleNamespace

from analizator import native_core as core


def test_engine_selection(monkeypatch):
    monkeypatch.setattr(core.sysconfig, "get_config_var", lambda _: 0)
    monkeypatch.setattr(core, "sys", SimpleNamespace(
        implementation=SimpleNamespace(name="cpython"), version_info=(3, 15, 0)))
    tag = "CPython-3.15-false"
    module = SimpleNamespace(API_VERSION=1, RESULTS_ABI=tag, macb_rows=list,
                             hash_prefix=list, Signatures=list, typed_substitutions=list)
    assert core._select(None) == "Python"
    assert core._select(module) == "hybrid"
    monkeypatch.setattr(core, "_core", module)
    monkeypatch.setattr(core, "_ENGINE", core._select(module))
    assert core.kernel("macb_rows") is list and core.kernel("hash_prefix") is None
    assert "Python + Rust" in core.engine_status()
    module.ENGINE_ABI = tag
    assert core._select(module) == "Rust"
    module.ENGINE_ABI = "CPython-3.14-false"
    assert not core.engine_compatible(module)
    module.RESULTS_ABI = module.ENGINE_ABI
    assert core._select(module) == "Python"
    module.ENGINE_ABI = module.RESULTS_ABI = tag
    monkeypatch.setattr(core.sysconfig, "get_config_var", lambda _: 1)
    assert core._select(module) == "Python"
