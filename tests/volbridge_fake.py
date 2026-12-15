# FILE: tests/volbridge_fake.py
"""Fake Volatility 3 ("atrapa", T-059e): the slice of the framework API the bridge uses, written into a
temp directory as a separately installed package. Its plugins read the dump through the URL that the
bridge registers (so the analizator:// scheme is exercised in the real sandbox) and return fixed rows."""
from pathlib import Path

FILES = {
    "volatility3/__init__.py": "",
    "volatility3/plugins/__init__.py": "",
    "volatility3/symbols/__init__.py": "__path__ = []\n",
    "volatility3/framework/constants/__init__.py": """
import enum, os
VERSION_MAJOR, VERSION_MINOR, VERSION_PATCH = 9, 8, 7
CACHE_PATH = os.path.join(os.environ.get("XDG_CACHE_HOME") or "/nonexistent", "volatility3")
os.makedirs(CACHE_PATH, exist_ok=True)
SYMBOL_BASEPATHS = [os.path.join(CACHE_PATH, "symbols")]
class Parallelism(enum.IntEnum):
    Off = 0
    Threading = 1
PARALLELISM = Parallelism.Off
OFFLINE = False
REMOTE_ISF_URL = "http://example.invalid/isf"
""",
    "volatility3/framework/constants/_version.py": "VERSION_MAJOR = 9\nVERSION_MINOR = 8\nVERSION_PATCH = 7\n",
    "volatility3/framework/__init__.py": """
import urllib.request
def require_interface_version(*v):
    assert v[0] == 2
def class_subclasses(cls):
    for c in cls.__subclasses__():
        yield c
        yield from class_subclasses(c)
def import_files(pkg, ignore_errors=False):
    return ["volatility3.plugins.broken"]
def list_plugins():
    from volatility3 import fakeplugins as f
    return {"fake.pslist.PsList": f.PsList, "fake.pstree.PsTree": f.PsList, "fake.malfind.Malfind": f.Malfind,
            "fake.dumper.Dumper": f.Dumper, "fake.need.Need": f.Need, "fake.boom.Boom": f.Boom}
""",
    "volatility3/framework/exceptions.py": """
class UnsatisfiedException(Exception):
    def __init__(self, unsatisfied):
        super().__init__(unsatisfied)
        self.unsatisfied = unsatisfied
""",
    "volatility3/framework/contexts.py": "class Context:\n    def __init__(self):\n        self.config = {}\n",
    "volatility3/framework/automagic/__init__.py": """
def available(ctx):
    return ["magic"]
def choose_automagic(magics, plugin):
    return magics
""",
    "volatility3/framework/automagic/stacker.py": "def choose_os_stackers(plugin):\n    return []\n",
    "volatility3/framework/interfaces/__init__.py": "",
    "volatility3/framework/interfaces/plugins.py": """
import io
class FileHandlerInterface(io.RawIOBase):
    def __init__(self, filename):
        self.preferred_filename = filename
""",
    "volatility3/framework/layers/__init__.py": "",
    "volatility3/framework/layers/resources.py": """
import urllib.request
from volatility3 import framework
class VolatilityHandler(urllib.request.BaseHandler):
    @classmethod
    def non_cached_schemes(cls):
        return []
def open_url(url):
    handlers = list(framework.class_subclasses(urllib.request.BaseHandler))
    return urllib.request.build_opener(*handlers).open(url)
""",
    "volatility3/framework/plugins.py": """
def construct_plugin(ctx, magics, cls, path, progress, file_handler):
    return cls(ctx, file_handler)
""",
    "volatility3/fakeplugins.py": """
import datetime
from volatility3.framework import exceptions
from volatility3.framework.layers import resources

class Hex(int):
    pass
class BaseAbsentValue:
    pass
class UnreadableValue(BaseAbsentValue):
    pass
class Column:
    def __init__(self, name):
        self.name = name
class Node:
    def __init__(self, depth, values):
        self.path_depth, self.values = depth, values
class Grid:
    def __init__(self, columns, rows):
        self.columns, self._rows = [Column(c) for c in columns], rows
    def populate(self, func, acc):
        for depth, values in self._rows:
            acc = func(Node(depth, values), acc)

class Base:
    def __init__(self, ctx, file_handler):
        self.ctx, self.file_handler = ctx, file_handler
    def dump(self):
        fp = resources.open_url(self.ctx.config["automagic.LayerStacker.single_location"])
        fp.seek(4)
        return fp.read(8)

class PsList(Base):
    def run(self):
        mark = self.dump().decode("ascii")
        t = datetime.datetime(2026, 12, 15, 10, 0, 0, tzinfo=datetime.timezone.utc)
        return Grid(["PID", "COMM", "Offset", "CreateTime", "Exit"],
                    [(1, [1, mark, Hex(0x1000), t, UnreadableValue()]), (2, [42, "child", Hex(0x2000), t, None])])

class Malfind(Base):
    def run(self):
        return Grid(["PID", "Process", "Hexdump"], [(1, [42, "evil", b"MZ\\x90"])])

class Dumper(Base):
    def run(self):
        f = self.file_handler("x.dmp")
        f.write(b"A" * 100)
        f.close()
        return Grid(["Result"], [(1, ["dumped"])])

class Need(Base):
    def __init__(self, ctx, fh):
        raise exceptions.UnsatisfiedException({"plugins.Need.kernel.symbol_table_name": None})

class Boom(Base):
    def run(self):
        raise ValueError("plugin exploded")
""",
}


def install(root: Path) -> Path:
    """Write the fake into root (a pretend site-packages); returns root."""
    for rel, text in FILES.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text.lstrip("\n"), "utf-8")
    return root
