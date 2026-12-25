"""DFIR-60: run the installed CLI twice with a pinned public ext4 sample and native isolation."""

import gzip
import hashlib
import json
import os
import platform
import stat
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path

BASELINE = "64cfa1edabda0a686cc664ee11d6905a0f048ff4"
ROOT = Path(__file__).resolve().parents[1]
IMAGE_SHA = "d88dd5f6774526a94ad74e061c6a4245fef302e03c917277fb4043e30ed8b434"
FILE_SHA = "4a49638d0e1055fd9e4c17fef7fdf4d6ccf892b6d9c2f64164203c4bfb0ec92d"
FILE_PATH = "/a_directory/a_file"


def check(ok, description):
    if not ok:
        raise ValueError(description)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class EvidenceRow(HTMLParser):
    """Match real table cells, not text in the audit section or a script."""

    def __init__(self):
        super().__init__()
        self.row = []
        self.cell = None
        self.rows = []
        self.audit_ok = False

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.row = []
        elif tag == "td":
            self.cell = ""

    def handle_data(self, data):
        if self.cell is not None:
            self.cell += data
        elif data.startswith("Audit chain OK:"):
            self.audit_ok = True

    def handle_endtag(self, tag):
        if tag == "td" and self.cell is not None:
            self.row.append(self.cell)
            self.cell = None
        elif tag == "tr":
            self.rows.append(tuple(self.row))


def run(argv, cwd):
    return subprocess.check_output(argv, cwd=cwd, text=True, encoding="utf-8")


def scenario(source, directory, media, sandbox):
    directory.mkdir()
    run(["uv", "build", "--quiet", "--wheel", "--python", sys.executable, "--out-dir", "dist", str(source)], directory)
    wheel, = (directory / "dist").glob("analizator-*.whl")
    run(["uv", "venv", "--quiet", "--python", sys.executable, "venv"], directory)
    vpy = directory / "venv/bin/python"
    run(["uv", "pip", "install", "--quiet", "--python", str(vpy), f"{wheel}[fs]", "pytsk3==20261210"], directory)
    binary = directory / "venv/bin/analizator"
    case = directory / "case.noindex"
    raw, image = directory / "reference.raw", directory / "copy.dd"
    raw.write_bytes(media)
    raw.chmod(0o400)

    def cli(*args):
        return run([str(binary), *map(str, args)], directory)

    print(directory.name, cli("--version").strip(), flush=True)
    acquisition = json.loads(cli("acquire", raw, "--case", case, "--out", image, "--json"))
    check(acquisition["verified"] is True and acquisition["digests"]["sha256"] == IMAGE_SHA
          and sha(raw) == sha(image) == IMAGE_SHA, "Acquisition copy or checksum mismatch")
    print(directory.name, "RAW acquisition verified; starting native worker", flush=True)
    entries = [json.loads(row) for row in cli("ls", image, "--path", "/a_directory", "--json").splitlines()]
    entry, = [row for row in entries if row["path"] == FILE_PATH]
    check(entry["size"] == 53 and entry["inode"] == 13 and entry["allocated"], "Wrong source file")
    scan = json.loads(cli("scan", image, "--case", case, "--json", "--fail-on-partial"))
    check((scan["fs_type"], scan["status"], scan["errors"]) == ("ext4", "complete", 0), "Incomplete scan")

    export = json.loads(cli("export", image, "--case", case, "--path", FILE_PATH,
                            "--max-size", 1048576, "--max-total", 1048576, "--json"))
    output = case / export["out"]
    manifest = output / "manifest.json"
    manifest_record, = json.loads(manifest.read_text(encoding="utf-8"))["files"]
    record, = export["files"]
    target = output / record["file"]
    check(export["errors"] == 0 and record["error"] is None
          and (record["path"], record["size"], record["sha256"]) == (FILE_PATH, 53, FILE_SHA)
          and manifest_record == record and sha(target) == FILE_SHA
          and stat.S_IMODE(target.stat().st_mode) == 0o400, "Export differs from reference or manifest")

    report = case / "report.html"
    cli("report", "--case", case, "--out", report)
    parser = EvidenceRow()
    parser.feed(report.read_text(encoding="utf-8"))
    check(parser.audit_ok and any(str(image) in row and IMAGE_SHA in row for row in parser.rows),
          "HTML report lost the verified evidence row or the audit status")

    audit = case / "audit.jsonl"
    check(json.loads(cli("audit-verify", audit, "--json"))["ok"], "Invalid audit chain")
    events = [json.loads(line)["event"] for line in audit.read_text(encoding="utf-8").splitlines()]
    by_action = {event["action"]: event for event in events}
    check(all(by_action[action]["details"]["sandbox"] == sandbox for action in ("scan_start", "export_start"))
          and by_action["scan_start"]["details"]["parser_process"] == "worker", "Native isolation not recorded")
    for action, expected in (("acquire_done", IMAGE_SHA), ("export_done", sha(manifest)),
                             ("report_export", sha(report))):
        check(by_action[action]["sha256"] == expected, f"Bad audit digest for {action}")
    check(sha(raw) == sha(image) == IMAGE_SHA, "Evidence changed during analysis")
    return {"size": entry["size"], "inode": entry["inode"], "export_sha256": FILE_SHA,
            "image_sha256": IMAGE_SHA, "artifacts_by_detector": scan["artifacts"]}


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python scripts/compare_dfir_baseline.py PATH_TO_BASELINE_CHECKOUT")
    base = Path(sys.argv[1]).resolve(strict=True)
    check(run(["git", "rev-parse", "HEAD"], base).strip() == BASELINE, "Unexpected baseline commit")
    check(not run(["git", "status", "--porcelain", "--untracked-files=all"], base).strip(), "Baseline is not clean")
    sandbox = {"Darwin": "seatbelt", "Linux": "landlock+seccomp"}[platform.system()]
    for name in ("PYTHONPATH", "PYTHONHOME"):
        os.environ.pop(name, None)
    with gzip.open(ROOT / "tests/data/ext4.raw.gz", "rb") as fixture:
        media = fixture.read(4194305)
    check(len(media) == 4194304 and hashlib.sha256(media).hexdigest() == IMAGE_SHA, "Wrong test fixture")
    with tempfile.TemporaryDirectory(prefix="analizator-dfir-60-", suffix=".noindex") as temp:
        expected = scenario(base, Path(temp).resolve() / "baseline.noindex", media, sandbox)
        current = scenario(ROOT, Path(temp).resolve() / "current.noindex", media, sandbox)
    print("Baseline:", json.dumps(expected, sort_keys=True))
    print("Current: ", json.dumps(current, sort_keys=True))
    check(expected == current, "Semantic output changed; inspect both results before approving")
    print(f"Matching evidence, scan and export; both HTML reports and audit chains verified ({sandbox}).")


if __name__ == "__main__":
    main()
