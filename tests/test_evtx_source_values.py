from random import Random
from unittest.mock import patch

from analizator.artifacts import evtx_binxml
from analizator.artifacts.evtx_binxml import Node
from analizator.artifacts.evtx_file import source_values


def test_source_order_and_formatting() -> None:
    root = Node("Event", {"z": True, "Name": "first"}, [
        Node("Data", {"Name": "β"}, ["last"]),
        Node("Data", {"Name": "a", "Extra": 7}, [False, "", None]),
        "mid\x00dle", [1, None, [True, "ć"]],
        Node("a", children=["same"]),
        Node("Data", {"Name": "a"}, ["again"]),
    ])
    assert source_values(root) == "first\ntrue\nmid\x00dle\n1, , true, ć\n7\nfalse\n\nsame\nagain\nlast"


def test_invalid_unicode_in_sort_keys() -> None:
    root = Node("Event", children=[Node("Data", {"Name": "\ud800"}, ["x"]), Node("a", children=["y"])])
    assert source_values(root) == "y\nx"
    assert source_values(Node("Event", {"\ud800": "\udcff"})) == "\udcff"


def test_source_values_match_python() -> None:
    rng = Random(537)

    def tree(depth: int) -> Node:
        node = Node(rng.choice(["Data", "Tag", "Data", "😀"]))
        for _ in range(rng.randrange(5)):
            node.attrs[rng.choice(["Name", "α", "Key"])] = rng.choice([None, 2, "β", True, ""])
        for _ in range(rng.randrange(6)):
            if depth and rng.randrange(2):
                node.children.append(tree(depth - 1))
            else:
                node.children.append(rng.choice([False, "x", None, [1, 2], 0, ""]))
        return node

    for _ in range(100):
        root = tree(5)
        with patch.object(evtx_binxml, "_NATIVE", None):
            expected = source_values(root)
        assert source_values(root) == expected
