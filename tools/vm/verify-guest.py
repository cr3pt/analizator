"""Verify guest artifacts and test the native launcher before activation."""
import hashlib
import re
import sys
from pathlib import Path

FILES = {"vmlinuz", "initrd.img", "root.raw", "source-commit", "guest-arch",
         "debian-packages", "python-packages"}
# Plain, known document: the test verifies the real parser and both engines
# start under guest isolation, without executing a sample or touching evidence.
PDF = (b"%PDF-1.4\n1 0 obj\n<< /Type /Annot /A << /S /URI /URI "
       b"(https://example.test/) >> >>\nendobj\n%%EOF\n")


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

        if (root / "guest-arch").read_text(encoding="ascii").strip() != backend.current()[1]:
            raise ValueError("guest build architecture does not match the host")
        report = host.analyse(PDF, host.validate_root(root))
        engines = report["engines"]
        if (report["format"] != "pdf"
                or any(result["status"] != "complete" or result["checked"] != 1
                       for result in engines.values())
                or not any("URI:" in hit for hit in engines["static"]["findings"])):
            states = ", ".join(f"{key}={value['status']}" for key, value in engines.items())
            raise ValueError(f"offline VM smoke test did not confirm all engines: {states}")
        print("Offline VM: static PDF, YARA and ClamAV passed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError) as exc:
        raise SystemExit(str(exc)) from None
