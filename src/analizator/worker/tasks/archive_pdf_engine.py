"""Existing detection engines for in-memory PDF members, inside the FS worker."""
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from itertools import islice
from typing import Any

from analizator.worker.bootstrap import TMP_ENV

PdfScanner = Callable[[bytes, str], tuple[list[str], list[str]]]
MAX_INDICATORS = 32
MAX_LABEL = 256


def _label(value: str) -> str:
    return "".join(char if char.isprintable() else "?" for char in value[:MAX_LABEL])


@contextmanager
def archive_pdf_engine(mode: str, clamav: dict[str, Any] | None = None,
                       *, generic_sample: bool = False) -> Iterator[PdfScanner]:
    """Reuse one engine per pass. The member never becomes a filesystem path.

    Empty results with no warnings mean the engine reported no matches, not
    that the document is safe or every embedded object was examined.
    """
    if mode == "yara":
        if clamav is not None:
            raise ValueError("ClamAV configuration is not valid for YARA")
        yield _yara_scanner()
    elif mode == "clamav":
        with _clamav_scanner(clamav, "sample" if generic_sample else "archive-member.pdf") as scan:
            yield scan
    else:
        raise ValueError("unknown archive PDF engine")


def _yara_scanner() -> PdfScanner:
    from analizator.plugins.standard.yara_scan import MAX_SIZE, RULES_FILE, load_yara_x

    workspace = os.environ.get(TMP_ENV)
    if not workspace:
        raise RuntimeError("archive PDF YARA requires the isolated worker workspace")
    try:
        yara = load_yara_x()
        # This fixed-name file is a supervisor-provided compiled rule pack,
        # not data obtained from the archive or examined volume.
        with open(os.path.join(workspace, RULES_FILE), "rb") as stream:
            scanner = yara.Scanner(yara.Rules.deserialize_from(stream))
    except Exception as exc:
        # Never pass parser diagnostics or host paths into case results.
        raise RuntimeError("archive PDF YARA initialization failed") from exc

    def scan(data: bytes, _name: str) -> tuple[list[str], list[str]]:
        if not data or len(data) > MAX_SIZE:
            return [], ["YARA did not scan the PDF: input outside size limits"]
        try:
            # Do not enable a YARA timeout thread inside the worker sandbox.
            matches = list(islice(scanner.scan(data).matching_rules, MAX_INDICATORS + 1))
            indicators = [_label(f"{match.namespace}:{match.identifier}") for match in matches[:MAX_INDICATORS]]
        except yara.ScanError:
            return [], ["YARA could not scan the PDF"]
        warnings = ["YARA PDF indicators truncated"] if len(matches) > MAX_INDICATORS else []
        return indicators, warnings

    return scan


@contextmanager
def _clamav_scanner(clamav: dict[str, Any] | None, display_name: str) -> Iterator[PdfScanner]:
    from analizator.detect.clamav_lib import Engine
    from analizator.plugins.standard.clamav_scan import ENGINE_LIMITS, validate

    workspace = os.environ.get(TMP_ENV)
    if not workspace:
        raise RuntimeError("archive PDF ClamAV requires the isolated worker RAM workspace")
    if clamav is None:
        raise RuntimeError("archive PDF ClamAV requires an installed engine and signatures")
    cfg = validate(clamav)
    maximum = cfg["max_size"]
    limits = {**ENGINE_LIMITS, "max_filesize": maximum}
    try:
        engine = Engine(cfg["lib"], cfg["db"], workspace, limits, cfg.get("certs"))
    except (OSError, RuntimeError, ValueError) as exc:
        raise RuntimeError("archive PDF ClamAV initialization failed") from exc

    def scan(data: bytes, _name: str) -> tuple[list[str], list[str]]:
        if not data or len(data) > maximum:
            return [], ["ClamAV did not scan the PDF: input outside size limits"]
        try:
            # A fixed in-memory display name preserves the PDF suffix but
            # never hands an evidence member name to native code as a path.
            hit = engine.scan(data, display_name)
        except (OSError, ValueError):
            return [], ["ClamAV could not scan the PDF"]
        if hit and hit.startswith("Heuristics.Limits.Exceeded"):
            return [], ["ClamAV stopped scanning the PDF at an engine limit"]
        return ([_label(hit)] if hit else []), []

    try:
        yield scan
    finally:
        engine.close()
