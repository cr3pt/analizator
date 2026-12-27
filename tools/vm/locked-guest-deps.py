"""Generate pip --require-hashes requirements from the checked-in lock."""
import re
import sys
import tomllib
from pathlib import Path

REQUIRED = {"olefile", "psutil", "pyzipper", "pycryptodomex", "yara-x"}


def requirements(lock, arch="arm64"):
    machine = {"arm64": "aarch64", "amd64": "x86_64"}[arch]
    selected = {}
    for item in lock["package"]:
        name = item["name"]
        if name not in REQUIRED:
            continue
        if name in selected or not re.fullmatch(r"[a-z0-9.]+", item["version"]):
            raise ValueError(f"ambiguous package lock for {name}")
        hashes = []
        for wheel in item.get("wheels", []):
            filename = wheel["url"].rsplit("/", 1)[-1]
            if not (filename.endswith("-none-any.whl") or (
                "manylinux" in filename and machine in filename
                and ("-abi3-" in filename or "-cp315-cp315-" in filename)
            )):
                continue
            digest = wheel["hash"]
            if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
                raise ValueError(f"invalid wheel hash for {name}")
            hashes.append(digest)
        if not hashes:
            raise ValueError(f"no compatible locked wheel for {name}")
        selected[name] = f"{name}=={item['version']} " + " ".join(
            f"--hash={digest}" for digest in sorted(set(hashes)))
    if selected.keys() != REQUIRED:
        raise ValueError("VM package lock is incomplete")
    return "\n".join(selected[k] for k in sorted(selected)) + "\n"


if __name__ == "__main__":
    with Path(sys.argv[1]).open("rb") as lockfile:
        sys.stdout.write(requirements(tomllib.load(lockfile), sys.argv[2] if len(sys.argv) > 2 else "arm64"))
