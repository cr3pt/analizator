# FILE: src/analizator/plugins/standard/ntfs_indexes.py
"""Detector `ntfsindex` (T-052g): NTFS view indexes $ObjId:$O, $Reparse:$R, $Quota:$O/$Q, $Secure:$SII/$SDH.

Index attributes have no $DATA stream, so they are read whole through FileSystem.read_attr
(pytsk3 attribute by type and name). Entries carved from INDX slack are reported with slack=True:
object IDs and reparse points of files that no longer have them (often deleted files).
"""
from collections.abc import Callable, Iterable, Iterator
from typing import TYPE_CHECKING, Any

from analizator.artifacts import ntfs_index, ntfs_views
from analizator.artifacts.ntfs_record import NtfsError
from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.ntfs_mft import mft_paths

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem
    from analizator.plugins.standard.ntfs_mft import Paths

MODULE = "windows.ntfsindex"
MAX_INDEX = 256 << 20
MAX_FINDINGS = 200_000
ORPHAN = "/$OrphanFiles"


def read_index(fs: Any, path: str, name: str, errors: list[str]) -> list[ntfs_index.Entry] | None:
    """Entries of index `name` of `path`, None when the file or its $INDEX_ROOT is absent."""
    read = getattr(fs, "read_attr", None)
    if read is None:
        return None
    try:
        root = read(path, 0x90, name, MAX_INDEX)
        if root is None:
            return None
        alloc = read(path, 0xA0, name, MAX_INDEX)
        bitmap = read(path, 0xB0, name, 1 << 20)
        return ntfs_index.entries(root, alloc, bitmap, errors, f"{path}:{name}")
    except (OSError, LookupError) as exc:
        if not isinstance(exc, FileNotFoundError):
            errors.append(f"{path}:{name}: {exc}")
        return None
    except (NtfsError, ValueError) as exc:
        errors.append(f"{path}:{name}: {exc}")
        return None


def _locate(paths: Paths | None, d: dict[str, Any]) -> str:
    """Path of the entry's MFT record; d["record_reused"] = the record now holds another file."""
    rec, seq = d["mft_record"], d["mft_sequence"]
    if paths is None or not 0 <= rec < len(paths.names) or paths.names[rec] is None:
        return f"{ORPHAN}/record-{rec}"
    d["record_reused"] = bool(seq) and paths.seqs[rec] != seq
    return f"{ORPHAN}/record-{rec}" if d["record_reused"] else paths.path(rec)


def _decoded(ents: list[ntfs_index.Entry], fn: Callable[[bytes, bytes], Any], where: str,
             errors: list[str]) -> Iterator[tuple[ntfs_index.Entry, Any]]:
    for e in ents[:MAX_FINDINGS]:
        try:
            yield e, fn(e.key, e.data)
        except (NtfsError, ValueError) as exc:
            if not e.slack:
                errors.append(f"{where}: {exc}")


def _objids(fs: Any, paths: Paths | None, errors: list[str]) -> Iterator[Artifact]:
    ents = read_index(fs, "/$Extend/$ObjId", "$O", errors) or []
    for e, d in _decoded(ents, ntfs_views.objid, "$ObjId:$O", errors):
        t = (d.get("object_id_v1") or d.get("birth_object_id_v1") or {}).get("time_ns")
        yield Artifact(MODULE, "ntfs_objid", _locate(paths, d), t,
                       {"severity": "info", "slack": e.slack, **d})


def _target(fs: Any, path: str, errors: list[str]) -> dict[str, Any]:
    try:
        raw = fs.read_attr(path, 0xC0, "", 64 * 1024)
        return ntfs_views.reparse_target(raw) if raw else {}
    except (OSError, LookupError):
        return {}
    except (NtfsError, ValueError) as exc:
        errors.append(f"{path}: $REPARSE_POINT: {exc}")
        return {}


def _reparse(fs: Any, paths: Paths | None, errors: list[str]) -> Iterator[Artifact]:
    ents = read_index(fs, "/$Extend/$Reparse", "$R", errors) or []
    for e, d in _decoded(ents, lambda k, _v: ntfs_views.reparse(k), "$Reparse:$R", errors):
        path = _locate(paths, d)
        if not e.slack and not d.get("record_reused") and not path.startswith(ORPHAN):
            d.update(_target(fs, path, errors))
        yield Artifact(MODULE, "ntfs_reparse", path, None, {"severity": "info", "slack": e.slack, **d})


def _quota(fs: Any, errors: list[str]) -> Iterator[Artifact]:
    owners: dict[int, str] = {}
    for e, (oid, sid) in _decoded(read_index(fs, "/$Extend/$Quota", "$O", errors) or [],
                                  ntfs_views.quota_owner, "$Quota:$O", errors):
        if not e.slack:
            owners[oid] = sid
    for e, d in _decoded(read_index(fs, "/$Extend/$Quota", "$Q", errors) or [], ntfs_views.quota,
                         "$Quota:$Q", errors):
        if "sid" not in d and d["owner_id"] in owners:
            d.update(sid=owners[d["owner_id"]], sid_name=ntfs_views.sid_name(owners[d["owner_id"]]))
        yield Artifact(MODULE, "ntfs_quota", "/$Extend/$Quota", d["changed_ns"],
                       {"severity": "info", "slack": e.slack, **d})


def _sds_ids(fs: Any, errors: list[str]) -> set[int] | None:
    from analizator.artifacts.ntfs_secure import iter_sds

    try:
        st = fs.stat("/$Secure:$SDS")
        return {d.security_id for d in iter_sds(lambda o, n: fs.read("/$Secure:$SDS", o, n), st.size, errors)}
    except (OSError, LookupError, ValueError):
        return None


def _secure(fs: Any, errors: list[str]) -> Iterator[Artifact]:
    sii = read_index(fs, "/$Secure", "$SII", errors)
    sdh = read_index(fs, "/$Secure", "$SDH", errors)
    if sii is None and sdh is None:
        return
    s_ids = {d["security_id"] for e, d in _decoded(sii or [], ntfs_views.sii, "$SII", errors) if not e.slack}
    h_rows = [d for e, d in _decoded(sdh or [], ntfs_views.sdh, "$SDH", errors) if not e.slack]
    h_ids = {d["security_id"] for d in h_rows}
    sds = _sds_ids(fs, errors)
    data: dict[str, Any] = {"severity": "info", "sii_entries": len(s_ids), "sdh_entries": len(h_ids),
                            "sdh_key_mismatch": sum(not d["data_matches_key"] for d in h_rows),
                            "only_in_sii": sorted(s_ids - h_ids)[:100], "only_in_sdh": sorted(h_ids - s_ids)[:100]}
    if sds is not None:
        data.update(sds_descriptors=len(sds), indexed_not_in_sds=sorted((s_ids | h_ids) - sds)[:100],
                    sds_not_indexed=sorted(sds - s_ids)[:100])
    if data["only_in_sii"] or data["only_in_sdh"] or data["sdh_key_mismatch"] or data.get("indexed_not_in_sds"):
        data["severity"] = "low"  # Windows keeps the three in step; a gap = damage or tampering
    yield Artifact(MODULE, "ntfs_secure_index", "/$Secure", None, data)


def scan_ntfsindex(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    try:
        fs.stat("/$Extend")
    except (OSError, LookupError, ValueError):
        return  # not NTFS
    paths = mft_paths(fs, errors)
    yield from _secure(fs, errors)
    yield from _objids(fs, paths, errors)
    yield from _reparse(fs, paths, errors)
    yield from _quota(fs, errors)
