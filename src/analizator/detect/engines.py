"""Run preinstalled Linux engine images on one EVTX snapshot, without host mounts."""
import hashlib
import os
import re
import shutil
import subprocess
import threading
import uuid
from contextlib import suppress
from pathlib import Path
from typing import BinaryIO

from analizator.detect.external import MAX_BYTES

IMAGES = {"hayabusa": "analizator-hayabusa:local", "chainsaw": "analizator-chainsaw:local",
          "zircolite": "wagga40/zircolite:latest"}
MAX_INPUT = 512 * 1024 * 1024
# Fixed commands inside the container. Neither host paths nor rule text enter the script.
COMMANDS = {
    "hayabusa": """
if hayabusa dfir-timeline --help >/dev/null 2>&1; then
    set -- dfir-timeline -t jsonl
else
    set -- json-timeline --JSONL-output
fi
hayabusa "$@" --no-wizard -p standard -f /tmp/input.evtx -o /tmp/results.json
""",
    "chainsaw": "chainsaw hunt /tmp/input.evtx -r /rules --json -o /tmp/results.json",
    "zircolite": "python3 zircolite.py --events /tmp/input.evtx -o /tmp/results.json -l /tmp/zircolite.log",
}


def snapshot(source: Path, dest: BinaryIO) -> str:
    if source.suffix.lower() != ".evtx" or not source.is_file():
        raise ValueError("expected a regular .evtx file")
    digest = hashlib.sha256()
    size = 0
    with source.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            if size == 0 and not chunk.startswith(b"ElfFile\x00"):
                raise ValueError("not a Windows EVTX file")
            size += len(chunk)
            if size > MAX_INPUT:
                raise ValueError("EVTX exceeds 512 MiB")
            digest.update(chunk)
            dest.write(chunk)
    if size < 4096:
        raise ValueError("incomplete EVTX header")
    dest.flush()
    return digest.hexdigest()


def docker_command() -> list[str]:
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("Docker CLI not found. Install Docker or import an existing report.")
    endpoint = os.environ.get("DOCKER_HOST")
    if not endpoint:
        endpoint = "npipe:////./pipe/docker_engine" if os.name == "nt" else "unix:///var/run/docker.sock"
    if not (endpoint.startswith("unix:///") or endpoint == "npipe:////./pipe/docker_engine"):
        raise ValueError("only a local Docker socket is supported")
    return [docker, "--host", endpoint]


def _env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.upper().startswith("DOCKER_")}


def image_id(docker: list[str], image: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:/@-]{0,254}", image):
        raise ValueError("invalid local image name")
    try:
        proc = subprocess.run([*docker, "image", "inspect", "--format", "{{.Id}}", image],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env=_env(), timeout=15)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Docker image inspection timed out") from exc
    ident = proc.stdout.decode("ascii", "replace").strip()
    if proc.returncode or not re.fullmatch(r"sha256:[0-9a-f]{64}", ident):
        raise RuntimeError(f"cannot inspect {image} on the local Docker daemon (no automatic pull)")
    return ident


def arguments(engine: str, ident: str, name: str, timeout: int) -> list[str]:
    if not 1 <= timeout <= 86400:
        raise ValueError("timeout must be 1..86400 seconds")
    script = ('set -eu\ncat > /tmp/input.evtx\n(\n' + COMMANDS[engine] +
              '\n) >&2\ntest -f /tmp/results.json\ncat /tmp/results.json')
    return ["run", "--rm", "--name", name, "--pull=never", "--interactive", "--network=none",
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--log-driver=none",
            "--pids-limit=128", "--memory=3g", "--cpus=2", "--user=65534:65534",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=1g,mode=1777",
            "--env=HOME=/tmp", "--env=ZIRCOLITE_NO_CACHE=1", "--env=PYTHONDONTWRITEBYTECODE=1",
            "--entrypoint=timeout", ident, "-k", "5", str(timeout), "/bin/sh", "-c", script]


def execute(docker: list[str], engine: str, ident: str, source: BinaryIO, timeout: int) -> bytes:
    name = "analizator-" + uuid.uuid4().hex
    args = arguments(engine, ident, name, timeout)
    source.seek(0)
    with subprocess.Popen([*docker, *args], stdin=source, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=_env()) as proc:
        assert proc.stdout is not None
        expired = threading.Event()

        def stop() -> None:
            expired.set()
            proc.kill()

        timer = threading.Timer(timeout + 20, stop)
        timer.start()
        try:
            raw = proc.stdout.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("engine output exceeds 16 MiB")
            code = proc.wait()
            if expired.is_set() or code == 124:
                raise RuntimeError(f"{engine} timed out")
            if code:
                raise RuntimeError(f"{engine} failed (exit {code}). Check the local image and bundled rules.")
            return raw
        finally:
            timer.cancel()
            if proc.poll() is None or expired.is_set():
                proc.kill()
                with suppress(OSError, subprocess.TimeoutExpired):
                    subprocess.run([*docker, "rm", "-f", name], env=_env(), timeout=10,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
