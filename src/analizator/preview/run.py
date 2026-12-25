# FILE: src/analizator/preview/run.py
"""Worker side of a preview (T-044a): pick a plugin, render, stream blocks to the parent in parts.

Every block is serialized to JSON and sent as artifacts preview/block_part {block, seq, last, b64}
of at most PART bytes, so no IPC frame grows past its limit. The first block names the plugin.
"""
import base64
import json
from collections.abc import Callable
from typing import Any

from analizator.artifacts.ntfs_badclus import is_badclus, summarize_bad_clusters
from analizator.contracts.types import Artifact
from analizator.preview.blocks import MAX_BLOCKS, MAX_OUTPUT, Block, properties, text
from analizator.preview.plugin import HEAD, REGISTRY, Options, PreviewError, Source, choose, load

MODULE = "preview"
MAX_QUERY = 8000  # characters of an analyst's database query (T-051a)
PART = 512 << 10  # base64 of a part stays under the IPC limit for artifact data (1 MiB)


class FsSource:
    def __init__(self, fs: Any, path: str, size: int) -> None:
        self._fs, self.name, self.size = fs, path.rsplit("/", 1)[-1], size
        self._path = path

    def sibling(self, suffix: str) -> FsSource | None:
        """Companion file next to this one (database -wal/-journal); None if absent."""
        return self._at(self._path + suffix)

    def neighbor(self, name: str) -> FsSource | None:
        """Another file of the same directory (.frm next to .ibd/.MYD); None if absent."""
        if not name or "/" in name or name in (".", ".."):
            return None
        return self._at(self._path.rsplit("/", 1)[0] + "/" + name if "/" in self._path else name)

    def neighbors(self, prefix: str, suffix: str, limit: int = 100_000) -> list[FsSource]:
        """Files of the same directory named prefix*suffix (MySQL 8 MyISAM: <table>_<id>.sdi)."""
        folder = self._path.rsplit("/", 1)[0] if "/" in self._path else "/"
        out: list[FsSource] = []
        try:
            for n, e in enumerate(self._fs.walk(folder)):
                if n >= limit:
                    break
                parent, _, base = e.path.rpartition("/")
                if (parent or "/") == folder and e.kind == "file" and base.startswith(prefix) and base.endswith(suffix):
                    out.append(FsSource(self._fs, e.path, e.size))
        except (OSError, ValueError, AttributeError, LookupError):
            return out
        return out

    def _at(self, path: str) -> FsSource | None:
        try:
            e = self._fs.stat(path)
        except (OSError, ValueError, KeyError, LookupError):
            return None
        return FsSource(self._fs, path, e.size) if e.kind == "file" else None

    def read(self, offset: int, length: int) -> bytes:
        length = max(0, min(length, self.size - offset))
        out = bytearray()
        while len(out) < length:
            piece = bytes(self._fs.read(self._path, offset + len(out), min(1 << 20, length - len(out))))
            if not piece:
                break
            out += piece
        return bytes(out)


def candidates(head: bytes, name: str) -> list[str]:
    out = []
    for key in REGISTRY:
        try:
            if load(key).probe(head, name) > 0:
                out.append(key)
        except ImportError:
            continue
    return out


def render(src: Source, plugin: str, opts: Options) -> list[Block]:
    """All blocks of one preview; errors become an `error` block, never an exception."""
    head = src.read(0, min(HEAD, src.size))
    chosen = choose(head, src.name) if plugin == "auto" else load(plugin)
    out: list[Block] = [{"type": "plugin", "name": getattr(chosen, "NAME", ""),
                         "choices": candidates(head, src.name)}]
    if chosen is None:
        out.append({"type": "error", "message": "no safe preview for this file type (see Hex)"})
        return out
    try:
        for block in chosen.render(src, opts):
            out.append(block)
            if len(out) >= MAX_BLOCKS:
                break
    except PreviewError as exc:
        out.append({"type": "error", "message": str(exc)[:1000]})
    except ImportError as exc:  # a decoder missing from this installation
        out.append({"type": "error", "message": f"{getattr(chosen, 'NAME', '')} preview needs the Python module "
                    f"{exc.name or exc}, which is not installed; reinstall analizator (install.sh / install.ps1, "
                    "or: uv pip install -e .)"[:1000]})
    except Exception as exc:  # noqa: BLE001 - a hostile file must not crash the preview silently
        out.append({"type": "error", "message": f"preview failed: {type(exc).__name__}: {exc}"[:1000]})
    return out


def emit(blocks: list[Block], path: str, send: Callable[[Artifact], None]) -> None:
    total = 0
    for i, block in enumerate(blocks):
        raw = json.dumps(block, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        total += len(raw)
        if total > MAX_OUTPUT:
            raw = json.dumps({"type": "error", "message": "preview output limit reached"}).encode()
        parts = [raw[j:j + PART] for j in range(0, len(raw), PART)] or [b""]
        for seq, piece in enumerate(parts):
            send(Artifact(MODULE, "block_part", path, None, {
                "block": i, "seq": seq, "last": seq == len(parts) - 1,
                "b64": base64.b64encode(piece).decode("ascii")}))
        if total > MAX_OUTPUT:
            return


def run_preview(fs: Any, path: str, plugin: str, page: int, max_bytes: int,
                send: Callable[[Artifact], None], offset: int = 0, query: str = "") -> None:
    if plugin == "auto" and is_badclus(path, getattr(fs, "fs_type", "")):
        blocks: list[Block] = [{"type": "plugin", "name": "", "choices": []}]
        fields: list[tuple[str, Any]]
        try:
            result = summarize_bad_clusters(fs)
        except (OSError, ValueError, LookupError) as exc:
            fields = [("Status", "Bad-cluster map unavailable"), ("Reason", str(exc))]
        else:
            fields = [("Logical stream size (bytes)", result.logical_bytes),
                      ("Cluster size (bytes)", result.cluster_bytes),
                      ("Clusters marked bad in NTFS", result.marked_clusters),
                      ("Bytes covered by marked clusters", result.marked_bytes)]
        blocks.append(properties("NTFS bad-cluster registry", fields))
        blocks.append(text("Scope", "This is the NTFS registry, not a media health test or an E01 acquisition "
                           "error count. A sparse logical size is not the amount of damaged data."))
        emit(blocks, path, send)
        return
    e = fs.stat(path)
    if e.kind != "file":
        raise PreviewError(f"{path}: not a regular file")
    src = FsSource(fs, path, e.size)
    emit(render(src, plugin, Options(page=page, max_bytes=max_bytes, offset=offset, query=query)), path, send)


def check_params(plugin: Any, page: Any, offset: Any = 0, query: Any = "") -> bool:
    return ((plugin == "auto" or plugin in REGISTRY) and type(page) is int and 0 <= page < 1 << 20
            and type(offset) is int and 0 <= offset < 1 << 48
            and type(query) is str and len(query) <= MAX_QUERY and "\x00" not in query)
