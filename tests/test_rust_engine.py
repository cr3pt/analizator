"""Differential checks for the native scan engine and the Python reference."""
import random
import sqlite3
import struct
from types import SimpleNamespace

import pytest

from analizator import parallel_digests as pd
from analizator.artifacts import ntfs_index
from analizator.detect import evtx_rules, sigma_rule
from analizator.ipc.messages import ReadRequest
from analizator.native_core import kernel
from analizator.scan_priority import FILE_ENGINES, PHASES
from analizator.worker.tasks.fs_scan import scan_steps

pytestmark = pytest.mark.skipif(kernel("ScanPlan") is None, reason="requires native engine 0.13")


def test_schedule():
    plan = kernel("ScanPlan")(FILE_ENGINES, PHASES)
    names = ["signatures", "mft", "evtx", "yara"]
    headers, rest, phases, order, first = plan.schedule(names, True, [], scan_steps)
    assert headers == names[:1] and rest == names[1:]
    assert phases == [("unrecognized", rest), ("recognized", names[2:])]
    assert order == list(dict.fromkeys(headers + [s for p, ds in phases for s in scan_steps(ds, p)]))
    assert first == set(order[:-2])
    for n in range(len(order) + 1):
        assert plan.schedule(names, True, order[:n], scan_steps)[3] == order
    assert plan.remaining(rest, "unrecognized", order[:-2]) == []
    assert plan.remaining(names[2:], "recognized", order[:-2]) == names[2:]
    assert plan.schedule(names, False, [], scan_steps)[2] == [(None, names)]
    for invalid in [order[::-1], order[-1:], ["unknown"], headers * 2]:
        with pytest.raises(ValueError):
            plan.schedule(names, True, invalid, scan_steps)


def test_batches_keep_the_last_included_cursor():
    q = kernel("ScanQueue")((3, 1024, 1600), 1024)
    assert q.push("a", 9000, 1, True, [1]) == []
    assert q.push("b", 512, 1, False, [2]) == []
    assert q.push("c", 1, 1, False, [3]) == [(["a", "b"], [2])]
    assert q.push("d", 1, 100, False, [4]) == [(["c"], [3])]
    assert q.finish() == (["d"], [4])
    assert q.finish() is None


def test_reuse_and_eviction(monkeypatch):
    native = pd.ReadCache(150000)
    monkeypatch.setattr(pd, "_ranges", None)
    reference = pd.ReadCache(150000)
    rng = random.Random(105)
    images = [rng.randbytes(300000) for _ in range(2)]
    traces = [[], []]

    def read(request, i):
        traces[i].append(request)
        return images[request.file][request.offset:request.offset + request.length]

    for n in range(500):
        req = ReadRequest(n, rng.randrange(300000), rng.randrange(1, 110000), rng.randrange(2))
        assert native.read(lambda r: read(r, 0), req) == reference.read(lambda r: read(r, 1), req)
        assert native.used == reference.used <= native.budget
    assert traces[0] == traces[1]
    assert native.reused == reference.reused > 0
    native.freeze_budget()
    assert native.budget == native.used
    for i in range(8):
        native.read(lambda r: read(r, 0), ReadRequest(i, 0, 65536, i % 2))
        assert native.used <= native.budget
    native.close()
    assert native.native is None and native.used == 0
    block = rng.randbytes(128)
    cache = kernel("SharedRanges")(2048, 1024, 384)
    cache.store(0, 0, block)
    assert cache.lookup(0, 0, 128)[0][1] is block
    with pytest.raises(ValueError):
        cache.lookup(0, 2**64 - 2, 8)


def test_index_slack_and_frames(monkeypatch):
    rng = random.Random(33)
    fast = kernel("index_ranges")
    for n in range(100):
        buf = bytearray(rng.randbytes(4096))
        struct.pack_into("<III", buf, 0, 16, 32, len(buf))
        struct.pack_into("<HHIHHH", buf, 16, 0, 0, 0, 16, 0, 2)
        struct.pack_into("<HHIHHH", buf, 32 + 8*n, 20, 4, 0, 24, 4, 0)
        data = bytes(buf)
        monkeypatch.setattr(ntfs_index, "_index_ranges", fast)
        got = list(ntfs_index._node(data, 0, len(data), 5, True))
        monkeypatch.setattr(ntfs_index, "_index_ranges", None)
        assert got == list(ntfs_index._node(data, 0, len(data), 5, True))
    chunk = bytearray(65536)
    struct.pack_into("<I", chunk, 48, 65536)
    struct.pack_into("<4sIQQI", chunk, 512, b"**\0\0", 28, 1, 2, 28)
    frames = kernel("event_frames")
    assert frames(bytes(chunk))[1] == [(512, 28, 1, 2)]
    chunk[536] = 29
    assert frames(bytes(chunk))[1] == []
    assert frames(b"short") is None


def test_routes_and_predicates(monkeypatch):
    group = [SimpleNamespace(rule=SimpleNamespace(logsource=ls)) for ls in
             [{}, {"category": "a"}, {"service": "b"}, {"service": "x", "category": "a"}] * 16]
    routes = evtx_rules._routes(group)
    assert routes is not None
    assert list(evtx_rules._eligible(group, routes, {"b"}, {"a"})) == [v for i, v in enumerate(group) if i % 4 != 3]
    for mod in ("", "|cased", "|contains", "|startswith", "|endswith", "|all|contains"):
        args = ("x" + mod, ["i", "test"])
        native = sigma_rule._field(*args)
        with monkeypatch.context() as m:
            m.setattr(sigma_rule, "_literals", None)
            reference = sigma_rule._field(*args)
        for v in ("TEST", "İ", "test\n", None, True, 12, [], ["I", "Test"], [None, "i"], "\udcff"):
            assert native({"x": v}) == reference({"x": v})


def test_atomic_lane_failure():
    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE artifacts(id INTEGER PRIMARY KEY,module,kind,source_path,timestamp_ns,data,attack,review_key);
        CREATE TABLE pending AS SELECT *,0 lane,NULL finding_key FROM artifacts;
        CREATE TABLE scan_finding_keys(scope,key,PRIMARY KEY(scope,key));
        INSERT INTO pending(kind,lane,finding_key) VALUES('a',1,1),('b',1,1),('c',2,1),('d',1,NULL);
    """)

    def fail(conn, scope, last):
        assert (conn, scope, last) == (db, "disk", 0)
        raise RuntimeError("projection")

    publish = kernel("publish_lane")
    with pytest.raises(RuntimeError, match="projection"), db:
        publish(db, 1, "disk", fail)
    assert db.execute("SELECT count(*) FROM artifacts").fetchone() == (0,)
    assert db.execute("SELECT count(*) FROM pending").fetchone() == (4,)
    with db:
        publish(db, 1, "disk", lambda *_: None)
        publish(db, 2, "disk", lambda *_: None)
    assert db.execute("SELECT kind FROM artifacts ORDER BY id").fetchall() == [("a",), ("d",)]
    assert db.execute("SELECT count(*) FROM pending").fetchone() == (0,)
    db.close()


def test_template_optional_and_nested():
    from analizator.artifacts.evtx_binxml import Node

    plan = kernel("TemplatePlan")
    tokens = [(0, 1, "Event", None, None), (1, 6, "Name", None, (0, 1, True)),
              (1, 1, "Data", None, None), (2, 14, None, None, (1, 1, True))]
    template = plan(tokens)
    assert template.render([None, ""], Node) == [Node("Event")]
    assert template.render(["x", 0], Node) == [Node("Event", {"Name": "x"}, [Node("Data", {}, [0])])]
    assert template.render(["x", [Node("nested")]], Node) is None
    with pytest.raises(ValueError):
        plan(tokens[1:])


def test_template_fragment_expansion():
    from analizator.artifacts.evtx_binxml import Node, Sub, instantiate

    plan = kernel("TemplatePlan")
    if not hasattr(plan, "render_fragments"):
        pytest.skip("requires native fragment expansion")
    tokens = [(0, 1, "Event", None, None), (1, 1, "Body", None, None),
              (2, 14, None, None, (0, 33, True))]
    template = plan(tokens)
    root = Node("Event", children=[Node("Body", children=[Sub(0, 33, True)])])
    nested = Node("Data", children=[Sub(0, 1, True)])
    child = ("template", nested, ["x"])
    absent = ("template", nested, [None])
    for fragment in [[child], [absent], [Node("First"), child, absent, child]]:
        expected = instantiate(root, [fragment])
        assert template.render_fragments([fragment], Node, instantiate) == expected
        assert template.render([fragment], Node) is None
    root.plan = template
    assert instantiate(("template", root, [[absent]])) == [Node("Event", children=[Node("Body")])]
    for array in [[], ["a", "b"], [child, 1]]:
        assert template.render_fragments([array], Node, instantiate) is None
        assert instantiate(("template", root, [array])) == instantiate(root, [array])
    with pytest.raises(ValueError):
        template.render_fragments([[("template",)]], Node, instantiate)
