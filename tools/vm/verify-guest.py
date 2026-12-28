"""Verify guest artifacts and test the native launcher before activation."""
import hashlib
import os
import re
import sys
from pathlib import Path

FILES = {"vmlinuz", "initrd.img", "root.raw", "source-commit", "guest-arch",
         "debian-packages", "python-packages"}
# This description is only shown after a bounded report over the private VM pipe.
def smoke_failure(report: dict) -> str | None:
    engines = report["engines"]
    if (report["format"] == "pdf"
            and all(result["status"] == "complete" and result["checked"] == 1 for result in engines.values())
            and any("URI:" in hit for hit in engines["static"]["findings"])):
        return None
    status = ", ".join(f"{key}={value['status']}" for key, value in engines.items())
    details = report.get("startup_diagnostics", {})
    lines = [f"offline VM smoke test did not confirm all engines: {status}"]
    lines.extend(f"  {engine}: {data}" for engine, data in details.items())
    return "\n".join(lines)


def smoke_archive(root: Path) -> None:
    from io import BytesIO
    from zipfile import ZipFile

    from analizator.vm import host

    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        archive.writestr("plain.txt", b"unclassified text")
        archive.writestr("fixture.pdf .cmd", b"powershell.exe -Help\r\n")
        archive.writestr("fixture.ps1", b"Invoke-WebRequest -Uri 'https://example.test/fixture'")
    report = host.analyse(buf.getvalue(), root)
    states = [row["engines"]["static"] for row in report.get("members", [])]
    hits = report["engines"]["static"]["findings"]
    if (states != ["read_only", "complete", "complete"]
            or not any("document-like name" in hit for hit in hits)
            or not any("#2 CMD/BAT: line 1: PowerShell" in hit for hit in hits)
            or not any("#3 PS1: line 1: PowerShell network request/download" in hit
                       and "https://example.test/fixture" in hit for hit in hits)):
        raise ValueError("offline VM smoke test did not confirm archive static coverage")


def smoke_text(root: Path) -> None:
    from io import BytesIO
    from zipfile import ZipFile

    from analizator.vm import host

    body = b"Analizator offline VM text preview fixture\n"
    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        archive.writestr("first.txt", b"unselected entry")
        archive.writestr("fixture.txt", body)
    request = {"id": "2", "sha256": hashlib.sha256(body).hexdigest(), "size": len(body), "offset": 0}
    result = host.analyse(buf.getvalue(), root, diagnostics=True, preview=request)
    if result["status"] != "text" or result["text"] != body.decode("ascii") or result["next"] is not None:
        raise ValueError("offline VM smoke test did not confirm archive text preview")


def smoke_custom(root: Path) -> None:
    from analizator.plugins.custom import encode, loads
    from analizator.vm import host, protocol

    manifest = encode(loads(b'{"schema":1,"id":"custom.vm-smoke","needles_hex":["746167"]}'))
    if len(manifest) > protocol.CUSTOM_MANIFEST_CAP:
        raise ValueError("invalid Custom VM smoke test manifest")
    # Use dedicated synthetic fixtures; the public action cannot run before this marker exists.
    if (host._analyse(b"test tag probe", root, custom_wire=manifest) is not True
            or host._analyse(b"test no indicator", root, custom_wire=manifest) is not False):
        raise ValueError("offline VM smoke test did not confirm Custom rules")
    with (root / host._CUSTOM_MARKER).open("xb") as stream:
        stream.write(host._CUSTOM_STAMP)
    if os.name == "posix":
        (root / host._CUSTOM_MARKER).chmod(0o400)
    host.require_custom(root)


def verify_files(root: Path, expected_commit: str):
    manifest = root / "SHA256SUMS"
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 2048:
        raise ValueError("missing or invalid VM manifest")
    seen = set()
    for line in manifest.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9.-]+)", line)
        if match is None:
            raise ValueError("invalid VM manifest row")
        digest, name = match.groups()
        if name not in FILES or name in seen:
            raise ValueError("unexpected file in VM manifest")
        path = root / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"VM artifact missing: {name}")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"VM artifact digest mismatch: {name}")
        seen.add(name)
    if seen != FILES or (root / "source-commit").read_text(encoding="ascii").strip() != expected_commit:
        raise ValueError("VM manifest or build source is incomplete")


def main():
    if len(sys.argv) != 4 or sys.argv[1] not in ("verify", "smoke"):
        return 2
    mode, raw, commit = sys.argv[1:]
    root = Path(raw).resolve(strict=True)
    verify_files(root, commit)
    if mode == "smoke":
        from analizator.vm import backend, host
        from analizator.vm.protocol import SMOKE_PDF

        if (root / "guest-arch").read_text(encoding="ascii").strip() != backend.current()[1]:
            raise ValueError("guest build architecture does not match the host")
        report = host.analyse(SMOKE_PDF, host.validate_root(root), diagnostics=True)
        if error := smoke_failure(report):
            raise ValueError(error)
        smoke_archive(root)
        smoke_text(root)
        print("Offline VM: static PDF, YARA, ClamAV, archive static coverage and text preview passed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError) as exc:
        raise SystemExit(str(exc)) from None
