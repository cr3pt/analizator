"""Directory adapters yield an entry, its filesystem handle and an optional traversal key."""
from collections.abc import Callable, Iterator
from typing import Any

from analizator.contracts.types import FileEntry
from analizator.native_core import kernel

_walk = kernel("DirectoryWalk")
Key = tuple[int, int]
Children = Callable[[Any, str], Iterator[tuple[FileEntry, Any, Key | None]]]


def traverse(root: Any, path: str, children: Children, errors: list[str], maximum: int,
             initial: tuple[Key, ...] = ()) -> Iterator[FileEntry]:
    if _walk:
        yield from _walk(root, path, children, errors, maximum, initial)
        return
    stack = [(root, path, 0)]
    seen = set(initial)
    while stack:
        directory, parent, depth = stack.pop()
        pending = []
        for entry, handle, key in children(directory, parent):
            yield entry
            if key is not None and key not in seen:
                seen.add(key)
                if depth < maximum:
                    pending.append((handle, entry.path, depth + 1))
                else:
                    errors.append(f"max depth reached at {entry.path}")
        stack.extend(reversed(pending))
