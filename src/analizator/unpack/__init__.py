# FILE: src/analizator/unpack/__init__.py
"""Unpacking archived evidence (T-048): decoded in the sandboxed worker, written by the parent.

The worker gets only the archive's bytes over IPC and streams each member back; the parent checks
every name and chunk (unpack.writer) and writes next to the archive, never overwriting.
"""
from analizator.unpack.names import UnsafeName, safe_parts, single_name
from analizator.unpack.run import UnpackError, UnpackResult, unpack_archive

__all__ = ["UnpackError", "UnpackResult", "UnsafeName", "safe_parts", "single_name", "unpack_archive"]
