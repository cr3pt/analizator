# FILE: src/analizator/gui/jobs.py
"""Qt-free command builder for the GUI (T-040a).

Every action that writes to a case (hash, scan, timeline, report, notes, tags) runs as the same CLI
command in a child process, so the audit log, the sandbox and the error handling are identical to
the terminal. The GUI only builds argument lists; it never re-implements a command.
"""
import argparse
import sys
from dataclasses import dataclass, field
from pathlib import Path

NOINDEX = ".noindex"
SECRET_VAR = "ANALIZATOR_GUI_SECRET"  # only in the child's environment, never in argv or on disk


@dataclass(frozen=True, slots=True)
class Job:
    title: str
    args: tuple[str, ...]  # CLI arguments after "analizator"
    writes: str | None = None  # file the job creates, if any
    env: dict[str, str] = field(default_factory=dict, repr=False, compare=False)  # secrets: never logged
    scan_target: Target | None = field(default=None, repr=False, compare=False)

    def argv(self) -> list[str]:
        return [sys.executable, "-I", "-m", "analizator", *self.args]


@dataclass(frozen=True, slots=True)
class Unlock:
    """Password (encrypted DMG, APFS or BitLocker volume), FileVault/BitLocker recovery key or BitLocker
    startup key file (.BEK; secret = its path), with the legal basis for it. key_id: BitLocker protector
    Identifier to try only that protector. kind "veracrypt": VeraCrypt/TrueCrypt password and optional PIM."""
    kind: str  # "password" | "recovery" | "bek" | "veracrypt"
    secret: str = field(repr=False)
    legal_basis: str
    key_id: str | None = None
    pim: int | None = field(default=None, repr=False)
    from_keyfile: bool = field(default=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.kind not in ("password", "recovery", "bek", "veracrypt"):
            raise ValueError(f"unknown unlock kind {self.kind!r}")
        if not self.secret:
            raise ValueError("empty password" if self.kind != "bek" else "choose the .BEK file")
        if not self.legal_basis.strip():
            raise ValueError("unlocking needs a legal basis (warrant, consent, ...)")
        if self.pim is not None and (self.kind != "veracrypt" or not 0 < self.pim <= 2_000_000):
            raise ValueError("PIM must be 1..2000000 (VeraCrypt only)")
        if self.key_id is not None:
            import uuid

            try:
                object.__setattr__(self, "key_id", str(uuid.UUID(self.key_id.strip().strip("{}"))))
            except ValueError as exc:
                raise ValueError(f"Identifier is not a GUID: {self.key_id!r}") from exc

    def args(self) -> list[str]:
        if self.kind == "bek":
            out = ["--bek-file", self.secret]
        elif self.kind == "veracrypt":
            out = ["--veracrypt", "--password-env", SECRET_VAR, *(["--pim", str(self.pim)] if self.pim else [])]
        else:
            out = ["--password-env" if self.kind == "password" else "--recovery-key-env", SECRET_VAR]
        out += ["--key-id", self.key_id] if self.key_id else []
        return [*out, "--legal-basis", self.legal_basis.strip()]

    def env(self) -> dict[str, str]:
        return {} if self.kind == "bek" else {SECRET_VAR: self.secret}

    def pair(self) -> tuple[str, str]:
        """(kind, secret) as the worker takes it: a .BEK file is read here and passed as hex."""
        if self.kind == "bek":
            from analizator.unlock import bek_hex

            return "bek", bek_hex(self.secret)
        if self.kind == "veracrypt":
            return "veracrypt", f"{self.pim or ''}:{self.secret}"
        return self.kind, self.secret


@dataclass(frozen=True, slots=True)
class Target:
    """Evidence image and the place inside it (partition index from the partition list, APFS volume)."""
    image: str
    partition: int | None = None
    volume: int = 0
    unlock: Unlock | None = None
    snapshot: str | None = None
    shadow: int | None = None  # Volume Shadow Copy (T-066)

    def args(self) -> list[str]:
        out = [self.image]
        if self.partition is not None:
            out += ["--partition", str(self.partition)]
        if self.volume:
            out += ["--volume", str(self.volume)]
        if self.snapshot is not None:
            out += ["--snapshot", self.snapshot]
        if self.shadow is not None:
            out += ["--shadow", str(self.shadow)]
        return out + (self.unlock.args() if self.unlock else [])

    def env(self) -> dict[str, str]:
        return self.unlock.env() if self.unlock else {}


def case_dir(path: str) -> str:
    """Case directory with the .noindex suffix that keeps Spotlight out (SPEC 4.3), on every OS."""
    p = Path(path).expanduser()
    if not p.name:
        raise ValueError("case directory needs a name")
    return str(p if p.name.endswith(NOINDEX) else p.with_name(p.name + NOINDEX))


def _case(case: str, examiner: str | None) -> list[str]:
    return ["--case", case] + (["--examiner", examiner] if examiner else [])


def _tz(tz: str | None) -> list[str]:
    return ["--tz", tz] if tz else []


def match_ad1_job(case: str, eid: int, hashdb: str, examiner: str | None = None) -> Job:
    return Job(f"Compare AD1 #{eid}", ("match-ad1", *_case(case, examiner),
                                     "--evidence", str(eid), "--hashdb", hashdb))


def ad1_job(case: str, image: str, examiner: str | None = None) -> Job:
    return Job(f"Add AD1 {Path(image).name}", ("add-ad1", *_case(case, examiner), "--", image))


def hash_job(case: str, image: str, examiner: str | None = None, unlock: Unlock | None = None) -> Job:
    """Adds the image to the case: hashes it and records it as evidence. Only a DMG password applies."""
    if unlock and unlock.kind != "password":
        unlock = None
    t = Target(image, unlock=unlock)
    return Job(f"Add evidence {Path(image).name}", ("hash", *_case(case, examiner), "--progress", *t.args()), env=t.env())


def unpack_job(archive: str, password: str | None = None, *, result_token: str | None = None,
               out_dir: str | None = None) -> Job:
    """Unpack into an optional explicit directory; the password goes only through the env."""
    args = ("unpack", archive, *(("--password-env", SECRET_VAR) if password else ()))
    if out_dir is not None:
        args += ("--out", out_dir)
    if result_token is not None:
        args += ("--gui-result", result_token)
    return Job(f"Unpack {Path(archive).name}", args, env={SECRET_VAR: password} if password else {})


def acquire_job(case: str, source: str, out: str, fmt: str = "raw", examiner: str | None = None,
                meta: dict[str, str] | None = None) -> Job:
    """RAW/E01 image of a device; acquire records it as evidence of the case (E01 headers from meta)."""
    args = ["acquire", *_case(case, examiner), source, "--out", out, "--format", fmt]
    for name, value in (meta or {}).items():
        if name not in ("case-number", "evidence-number", "description", "notes"):
            raise ValueError(f"unknown E01 header {name!r}")
        args += [f"--{name}", value] if value else []
    return Job(f"Acquire {Path(source).name}", tuple(args), writes=out)


def search_job(case: str, target: Target, text: str, examiner: str | None = None) -> Job:
    args = ["search", *_case(case, examiner), *target.args(), "-i", "--text=" + text]
    return Job("Search", tuple(args), env=target.env())


def findings_job(case: str, dump: str, out: str, examiner: str, match: int | None = None) -> Job:
    suffix = ["--match", str(match)] if match is not None else []
    return Job("Export memory", ("memory", "export", *_case(case, examiner), "--out", out,
                                 *suffix, "--", dump), writes=out)


def artifact_job(case: str, ident: int, out: str, examiner: str | None = None) -> Job:
    return Job("Export JSON", ("export-artifact", *_case(case, examiner), str(ident), "--out", out), writes=out)



def live_review_job(case: str, examiner: str) -> Job:
    return Job("Save scan review", ("apply-live-review", *_case(case, examiner)))


def marked_export_job(case: str, examiner: str, out: str) -> Job:
    return Job("Export marked artifacts", ("export-marked", *_case(case, examiner), "--out", out), writes=out)

def scan_job(case: str, target: Target, disabled: list[str], examiner: str | None = None,
             hashdb: str | None = None, yara: str | None = None, tz: str | None = None,
             clamav: str | None = None, *, rescan: bool = False, clamav_preflight: str | None = None,
             clamav_skipped: bool = False, preliminary: bool = False, hashdb_last: bool = False) -> Job:
    known = set(detector_help())
    bad = [d for d in disabled if d not in known]
    if bad:
        raise ValueError(f"unknown detectors: {', '.join(bad)}")
    if len(disabled) == len(known) and not hashdb and not yara and not clamav:
        raise ValueError("no detectors enabled")
    args = ["scan", *_case(case, examiner), *target.args(), *_tz(tz), "--progress"]
    args += [f"--no-{d}" for d in disabled]
    args += ["--hashdb", hashdb] if hashdb else []
    if hashdb_last:
        if not hashdb or preliminary:
            raise ValueError("This hash-database order requires a full scan with a hash database.")
        args.append("--hashdb-last")
    if preliminary:
        if not hashdb:
            raise ValueError("Preliminary scan requires a hash database.")
        args.append("--preliminary")
    args += ["--yara", yara] if yara else []
    args += ["--clamav", clamav] if clamav else []
    if clamav and clamav_preflight:
        args += ["--gui-clamav-preflight", clamav_preflight]
    if clamav_skipped:
        args.append("--gui-clamav-skipped")
    if rescan:
        args.append("--rescan")
    title = "Rescan" if rescan else "Scan"
    return Job(f"{title} {Path(target.image).name}", tuple(args), env=target.env(), scan_target=target)


def deep_search_job(case: str, target: Target, examiner: str | None = None, tz: str | None = None) -> Job:
    args = ("scan", *_case(case, examiner), *target.args(), *_tz(tz), "--progress", "--deep-search")
    return Job(f"DEEP SEARCH · {Path(target.image).name}", args, env=target.env(), scan_target=target)


def memory_scan_job(case: str, dump: str, examiner: str | None = None, yara: str | None = None,
                    *, rescan: bool = False) -> Job:
    """Memory dump into the case (T-059): format, search, YARA and symbol-less artifacts, in the worker."""
    args = ["memory", "scan", *_case(case, examiner), dump, "--progress"] + (["--yara", yara] if yara else [])
    if rescan:
        args.append("--rescan")
    title = "Memory rescan" if rescan else "Memory scan"
    return Job(f"{title} {Path(dump).name}", tuple(args))


def memory_correlate_job(case: str, dump: str, target: Target, examiner: str | None = None) -> Job:
    """Memory dump + disk image of the same system (T-059f)."""
    args = ("memory", "correlate", *_case(case, examiner), dump, *target.args())
    return Job(f"Correlate {Path(dump).name} with {Path(target.image).name}", args, env=target.env())


def export_job(case: str, target: Target, path: str, recursive: bool, keep_names: bool,
               examiner: str | None = None, *, include_ads: bool = False, include_xattrs: bool = False) -> Job:
    """Allocated files out of the evidence into <case>/exported/ (T-064)."""
    args = ["export", *_case(case, examiner), *target.args(), "--path", path]
    args += ["-r"] if recursive else []
    args += ["--keep-names"] if keep_names else []
    args += ["--include-ads"] if include_ads else []
    args += ["--include-xattrs"] if include_xattrs else []
    return Job(f"Export {path}", tuple(args), env=target.env())


def hashlist_job(case: str, target: Target, out: str, path: str = "/", examiner: str | None = None) -> Job:
    """CSV of MD5/SHA-1/SHA-256 of allocated files (T-064b)."""
    args = ("hashlist", *_case(case, examiner), *target.args(), "--path", path, "--out", out)
    return Job(f"Hash list {path}", args, writes=out, env=target.env())


def convert_job(case: str, target: Target, out: str, whole: bool, examiner: str | None = None) -> Job:
    """New RAW/E01 (by extension) of the whole image or of the target partition, decrypted when the
    target carries an unlock (T-065)."""
    t = Target(target.image, unlock=target.unlock if target.unlock and target.unlock.kind == "password" else None) \
        if whole else Target(target.image, target.partition, unlock=target.unlock)
    args = ("convert", *_case(case, examiner), *t.args(), "--out", out)
    return Job(f"Convert {Path(target.image).name}", args, writes=out, env=t.env())


def timeline_job(case: str, target: Target, out: str, examiner: str | None = None) -> Job:
    """JSON timeline; times stay as nanoseconds in ts_ns, so the GUI can show any time zone."""
    args = ("timeline", *_case(case, examiner), *target.args(), "--format", "json", "--out", out)
    return Job(f"Timeline {Path(target.image).name}", args, writes=out, env=target.env())


def report_job(case: str, out: str, examiner: str | None = None, tz: str | None = None,
               include_llm: bool = False, *, max_rows: int = 10_000) -> Job:
    fmt = {".pdf": "pdf", ".json": "json"}.get(Path(out).suffix.lower(), "html")
    args = ("report", *_case(case, examiner), "--out", out, "--format", fmt, "--max-rows", str(max_rows), *_tz(tz),
            *(["--include-llm"] if include_llm else []))
    return Job(f"Report {Path(out).name}", args, writes=out)


def rules_update_job(sources: list[str]) -> Job:
    """`rules update` for the named sources (T-042); the only GUI action that uses the network."""
    from analizator.rules.catalog import select

    if not sources:
        raise ValueError("no sources selected")
    names = [s.name for s in select(sources)]  # ValueError on an unknown name
    return Job("Update rules and databases", ("rules", "update", *names))


def rules_verify_job() -> Job:
    return Job("Verify rules and databases", ("rules", "verify"))


def verify_job(case: str) -> Job:
    return Job("Verify audit log", ("audit-verify", str(Path(case) / "audit.jsonl")))


def note_job(case: str, target: tuple[str, str], text: str, examiner: str | None = None) -> Job:
    return Job("Add note", ("note", *_case(case, examiner), *_target(target), text))


def tag_job(case: str, target: tuple[str, str], name: str, examiner: str | None = None,
            remove: bool = False) -> Job:
    args = ("tag", *_case(case, examiner), *_target(target), name, *(["--remove"] if remove else []))
    return Job("Remove tag" if remove else "Add tag", args)


def bookmark_job(case: str, evidence_id: int, path: str, comment: str = "", examiner: str | None = None) -> Job:
    args = ("bookmark", *_case(case, examiner), "--evidence", str(evidence_id), path,
            *(["--comment", comment] if comment else []))
    return Job("Add bookmark", args)


def _target(target: tuple[str, str]) -> list[str]:
    """("artifact", "12") | ("evidence", "1") | ("file", "1:/path") -> note/tag options."""
    kind, value = target
    if kind == "artifact":
        return ["--artifact", value]
    if kind == "evidence":
        return ["--evidence", value]
    if kind == "file":
        ev, _, path = value.partition(":")
        return ["--evidence", ev, "--file", path]
    raise ValueError(f"unknown target type {kind!r}")


def detector_help() -> dict[str, str]:
    """Detector name -> help text, read from the scan parser's --no-<name> options (one source of truth)."""
    from analizator.cli import build_parser
    from analizator.commands_fs import SCAN_DETECTORS

    scan = _subparser(build_parser(), "scan")
    helps = {a.dest.removeprefix("no_"): a.help or "" for a in scan._actions if a.dest.startswith("no_")}
    return {name: helps.get(name, "") for _, name in SCAN_DETECTORS}


def _subparser(parser: argparse.ArgumentParser, name: str) -> argparse.ArgumentParser:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices[name]
    raise KeyError(name)


def llm_job(case: str, task: str, examiner: str | None = None, question: str | None = None,
            artifact: int | None = None, lang: str = "en") -> Job:
    """`llm <task> --json` (T-045e): the only network is the CLI's loopback-only call."""
    from analizator.llm.types import TASKS

    if task not in TASKS:
        raise ValueError(f"unknown assistant task {task!r}")
    args = ["llm", task, *_case(case, examiner), "--json", "--lang", lang]
    if task == "ask":
        if not question or not question.strip():
            raise ValueError("type a question first")
        args.append(question.strip())
    if task == "explain":
        if artifact is None:
            raise ValueError("select an artifact first")
        args += ["--artifact", str(artifact)]
    return Job(f"LLM {task}", tuple(args))


def llm_selection_job(case: str, task: str, request_path: str, examiner: str, lang: str) -> Job:
    if task not in ("explain-selected", "explain-files"):
        raise ValueError("invalid LLM selection task")
    return Job(f"LLM {task}", ("llm", task, *_case(case, examiner), "--json", "--lang", lang,
                                "--selection-file", request_path, "--omit-notes"))


def llm_config_job(url: str, model: str, timeout_s: float | None = None,
                   context_chars: int | None = None, reasoning: str | None = None,
                   api_key: str | None = None, clear_key: bool = False) -> Job:
    """`llm config`; a new API key goes only through the child's environment, never argv."""
    args = ["llm", "config", "--url", url.strip(), "--model", model.strip()]
    if timeout_s is not None:
        args += ["--timeout", f"{timeout_s:g}"]
    if context_chars is not None:
        args += ["--context-chars", str(context_chars)]
    if reasoning is not None:
        args += ["--reasoning-effort", reasoning or "default"]
    env: dict[str, str] = {}
    if clear_key:
        args.append("--clear-api-key")
    elif api_key:
        args += ["--api-key-env", SECRET_VAR]
        env[SECRET_VAR] = api_key
    return Job("LLM settings", tuple(args), env=env)


def llm_status_job(url: str, model: str = "", api_key: str | None = None) -> Job:
    """`llm status --json` for the values typed in the settings window (not yet saved)."""
    from analizator.llm.config import ENV_KEY

    args = ["llm", "status", "--json", "--llm-url", url.strip()]
    if model.strip():
        args += ["--llm-model", model.strip()]
    return Job("LLM connection test", tuple(args), env={ENV_KEY: api_key} if api_key else {})


def logon_job(case: str, examiner: str | None, seconds: int, threshold: int) -> Job:
    return Job("Windows logons", ("correlate", *_case(case, examiner), "--window", str(seconds),
                                  "--threshold", str(threshold)))


def detections_job(case: str, examiner: str | None, engine: str, source: str) -> Job:
    return Job("Import detections", ("import-detections", *_case(case, examiner),
                                     "--engine", engine, "--input", source, "--json"))


def evtx_rules_job(case: str, examiner: str | None, rules: str) -> Job:
    return Job("EVTX rules", ("evtx-rules", *_case(case, examiner), "--rules", rules, "--show-skipped"))
