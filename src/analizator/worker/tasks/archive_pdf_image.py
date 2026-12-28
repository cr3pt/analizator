"""Analyse an archive's immutable in-memory copy inside the filesystem worker."""
import hashlib
import io
from typing import Any

from analizator.contracts.types import Artifact
from analizator.detect.hashlist import file_chunks
from analizator.imageio.archive import HEAD_BYTES, archive_format
from analizator.unpack import pdf_inspect as spec

MAX_IMAGE_ARCHIVE = 128 << 20


def validate(options: Any, path: str, clamav: Any) -> None:
    if (type(options) is not dict or set(options) != {"list_only", "selected", "expected", "engine"}
            or options["engine"] not in (None, "yara", "clamav", "hash") or path == "/" or len(path) > 4096
            or "\0" in path or any(part in (".", "..") for part in path.split("/"))):
        raise ValueError("invalid archive-in-image inspection options")
    spec.validate_selection(options["list_only"], options["selected"])
    expected = options["expected"]
    if expected is not None and (type(expected) is not str or not spec.SHA256.fullmatch(expected)):
        raise ValueError("invalid expected archive SHA-256")
    if (options["selected"] or options["engine"] is not None) and not expected:
        raise ValueError("selected members or scanners require the SHA-256 from the archive inventory")
    if options["engine"] == "hash" and len(options["selected"]) != 1:
        raise ValueError("archive hashing requires precisely one entry")
    if options["list_only"] and options["engine"] is not None:
        raise ValueError("archive inventory cannot run scanners")
    if (options["engine"] == "clamav") != (clamav is not None):
        raise ValueError("invalid archive ClamAV configuration")
    if clamav is not None:
        from analizator.plugins.standard.clamav_scan import validate as validate_clamav

        validate_clamav(clamav)


def run(fs: Any, path: str, options: dict[str, Any], clamav: dict[str, Any] | None, send: Any) -> None:
    entry = fs.stat(path)
    if entry.kind != "file" or not entry.allocated or not 0 < entry.size <= MAX_IMAGE_ARCHIVE:
        raise ValueError("select an allocated archive file up to 128 MiB")
    data = bytearray()
    sha = hashlib.sha256()
    fmt = None
    for chunk in file_chunks(fs, entry):
        if len(chunk) > entry.size - len(data):
            raise ValueError("archive read exceeded its recorded size")
        sha.update(chunk)
        data.extend(chunk)
        if fmt is None and len(data) >= min(HEAD_BYTES, entry.size):
            fmt = archive_format(data[:HEAD_BYTES])
            if fmt not in spec.FORMATS:
                raise ValueError("archive PDF inspection supports ZIP and uncompressed TAR (format detected by header)")
    if len(data) != entry.size or fs.stat(path) != entry:
        raise ValueError("archive changed or could not be read completely")
    digest = sha.hexdigest()
    if options["expected"] is not None and options["expected"] != digest:
        raise ValueError("archive SHA-256 changed; list its entries again before selecting them")
    assert fmt in spec.FORMATS
    send(Artifact(spec.MODULE, "source", "", None, {"archive_sha256": digest, "format": fmt, "size": entry.size}))
    with io.BytesIO(data) as stream:
        del data
        if options["engine"] == "hash":
            spec.inspect(stream, fmt, False, options["selected"], send, hash_only=True)
        elif mode := options["engine"]:
            from analizator.worker.tasks.archive_pdf_engine import archive_pdf_engine

            with archive_pdf_engine(mode, clamav) as scanner:
                spec.inspect(stream, fmt, False, options["selected"], send, scanner=scanner)
        else:
            spec.inspect(stream, fmt, options["list_only"], options["selected"], send)
