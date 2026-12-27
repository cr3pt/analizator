"""Calculate one allocated file stream's SHA-256 without exporting bytes."""
import hashlib
from typing import Any

from analizator.detect.hashlist import file_chunks
from analizator.ipc.messages import MAX_STR

KIND = "file_sha256"


def validate(path: str, identity: Any) -> None:
    if (not path.startswith("/") or path == "/" or len(path) > MAX_STR or "\0" in path
            or any(part in ("", ".", "..") for part in path.split("/")[1:])):
        raise ValueError("invalid file hash path")
    if (type(identity) is not list or len(identity) != 2 or
            any(type(n) is not int or not 0 <= n < 2**64 for n in identity)):
        raise ValueError("invalid file hash identity")


def calculate(fs: Any, path: str, identity: list[int]) -> str:
    validate(path, identity)
    entry = fs.stat(path)
    if entry.path != path or entry.kind != "file" or not entry.allocated or [entry.inode, entry.size] != identity:
        raise ValueError("the selected file has changed or is not allocated")
    before = len(getattr(fs, "errors", ()))
    digest, read = hashlib.sha256(), 0
    if entry.size:
        for chunk in file_chunks(fs, entry):
            if not chunk or len(chunk) > entry.size - read:
                raise OSError("file read does not match recorded size")
            digest.update(chunk)
            read += len(chunk)
    if read != entry.size or fs.stat(path) != entry or len(getattr(fs, "errors", ())) != before:
        raise OSError("the file changed or could not be read completely")
    return digest.hexdigest()
