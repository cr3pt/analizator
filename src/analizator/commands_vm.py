"""Read one allocated file from an exact volume; send bytes only to the VM."""
import argparse
import hashlib
import json
import secrets
from contextlib import suppress
from pathlib import Path

from analizator.vm import archive_scope, history, host, protocol, text_preview


def command(args) -> int:
    from analizator.commands_fs import opened
    from analizator.fsbackend import MAX_READ_OP, WorkerFs
    from analizator.isolated import IsolatedImage
    from analizator.scan_resume import fingerprint

    path = args.path
    if (getattr(args, "unsafe_no_sandbox", False) or not path.startswith("/") or path == "/"
            or "\0" in path or len(path) > 4096 or any(p in (".", "..") for p in path.split("/"))):
        raise ValueError("VM analysis requires an exact file path and sandboxed evidence reading")
    documents = getattr(args, "archive_documents", False)
    if documents and not archive_scope.named_archive(path):
        raise ValueError("select a TAR, GZ, ZIP, 7z, RAR or ARJ archive")
    expected = args.expect_sha256
    if expected is not None and not protocol.DIGEST.fullmatch(expected):
        raise ValueError("invalid expected sample SHA-256")
    preview = None
    if getattr(args, "member_id", None) is not None or any(
        getattr(args, key, None) is not None for key in ("member_sha256", "member_size", "text_offset")
    ):
        preview = {"id": args.member_id, "sha256": args.member_sha256, "size": args.member_size,
                   "offset": 0 if args.text_offset is None else args.text_offset}
        if (not text_preview.valid(preview) or expected is None or documents
                or getattr(args, "case", None) or getattr(args, "attempt_id", None)):
            raise ValueError("text preview requires the archive and member digests, without history writing")
    custom = None
    if (manifest := getattr(args, "custom_plugin", None)) is not None:
        from analizator.plugins.custom import load_file

        if (documents or preview is not None or getattr(args, "case", None) is not None
                or getattr(args, "attempt_id", None) is not None):
            raise ValueError("Custom VM rules cannot be combined with document analysis, preview or case history")
        try:
            custom = load_file(Path(manifest))
        except OSError:
            raise ValueError("Could not read the selected Custom JSON manifest") from None
    root = host.runtime()
    if custom is not None:
        host.require_custom(root)
    with opened(args) as (image, fs, partition):
        if not isinstance(fs, WorkerFs):
            raise ValueError("VM analysis requires a sandboxed filesystem worker")
        members = image.handler().members if isinstance(image, IsolatedImage) else [args.image]
        before = [fingerprint(member) for member in members]
        initial, _ = fs.stat(path)
        if initial.kind != "file" or not initial.allocated or not 0 < initial.size <= protocol.MAX_SAMPLE:
            raise ValueError("select an allocated, nonempty file up to 128 MiB")
        parts = []
        for off in range(0, initial.size, MAX_READ_OP):
            size = min(MAX_READ_OP, initial.size - off)
            content = fs.read(path, off, size)
            if len(content) != size:
                raise ValueError("incomplete sample; not sent to VM")
            if documents and not off and not archive_scope.identify(content[:512]):
                raise ValueError("archive signature does not match a supported format; not sent to VM")
            parts.append(content)
        if initial != fs.stat(path)[0] or before != [fingerprint(member) for member in members]:
            raise ValueError("evidence changed; sample not sent to VM")
        payload = b"".join(parts)
        del parts
    if expected and hashlib.sha256(payload).hexdigest() != expected:
        raise ValueError("sample differs from the expected SHA-256; not sent to VM")
    if custom is not None:
        matched = host.analyse(payload, root, custom=custom)
        if type(matched) is not bool:
            raise ValueError("invalid Custom VM result")
        print(json.dumps({"matched": matched}, separators=(",", ":")))
        return 0
    if preview is not None:
        print(json.dumps(host.analyse(payload, root, preview=preview), ensure_ascii=True, separators=(",", ":")))
        return 0
    folder = Path(args.case) if getattr(args, "case", None) else None
    attempt = getattr(args, "attempt_id", None) or secrets.token_hex(16)
    if folder is not None:
        history.start(folder, attempt, image=Path(args.image).name, path=path,
                      digest=hashlib.sha256(payload).hexdigest(), partition=partition.index,
                      volume=args.volume, snapshot=args.snapshot, shadow=args.shadow,
                      source_key=hashlib.sha256(args.image.encode("utf-8", "surrogatepass")).hexdigest())
    try:
        result = host.analyse(payload, root, documents=True) if documents else host.analyse(payload, root)
    except (OSError, RuntimeError, ValueError, KeyboardInterrupt) as exc:
        if folder is not None:
            with suppress(OSError, ValueError):
                history.finish(folder, attempt, "cancelled" if isinstance(exc, KeyboardInterrupt) else "failed")
        raise
    if folder is not None:
        state = "complete" if all(r["status"] == "complete" for r in result["engines"].values()) else "partial"
        history.finish(folder, attempt, state, result)
    print(json.dumps({**result, "partition": partition.index}, ensure_ascii=True, separators=(",", ":")))
    return 0


def add_parser(sub):
    from analizator.unlock import add_arguments

    parser = sub.add_parser("vm-scan-image", help="inspect a selected image file in a disposable offline VM")
    parser.add_argument("image")
    parser.add_argument("--path", required=True)
    parser.add_argument("--partition", type=int)
    parser.add_argument("--volume", type=int, default=0)
    parser.add_argument("--snapshot")
    parser.add_argument("--shadow", type=int)
    parser.add_argument("--expect-sha256")
    parser.add_argument("--custom-plugin", metavar="JSON", help="run a declarative Custom rule only in the offline VM")
    parser.add_argument("--archive-documents", action="store_true", help="inspect documents only inside an archive")
    parser.add_argument("--member-id", help="VM archive inventory entry to preview as plain text")
    parser.add_argument("--member-sha256")
    parser.add_argument("--member-size", type=int)
    parser.add_argument("--text-offset", type=int)
    parser.add_argument("--case", help="save result privately in this existing case")
    parser.add_argument("--attempt-id", help=argparse.SUPPRESS)
    add_arguments(parser)
    parser.set_defaults(func=command, tz=None)
