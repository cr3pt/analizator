"""One private report per selected file; ClamAV candidates come from saved findings."""
import hashlib
import json

from PySide6.QtWidgets import QAbstractItemView, QDialog, QListWidget, QPushButton, QVBoxLayout

from analizator.gui import runner
from analizator.gui.archive_pdf import _run_job, _show_report
from analizator.gui.dialogs import message
from analizator.gui.jobs import Job, Target
from analizator.vm import host, protocol


def queue_rows(artifacts, target: Target):
    path_key = hashlib.sha256(target.image.encode("utf-8", "surrogatepass")).hexdigest()
    seen = set()
    for row in artifacts:
        item = row.get("_vm_candidate")
        if not isinstance(item, dict):
            continue
        origin, path, digest = (item.get(k) for k in ("origin", "path", "sha256"))
        if (not isinstance(origin, dict) or not isinstance(path, str) or not isinstance(digest, str)
                or not protocol.DIGEST.fullmatch(digest) or not path.startswith("/")
                or origin.get("path_key") != path_key or origin.get("partition") != (target.partition or 0)
                or origin.get("volume") != target.volume or origin.get("snapshot") != target.snapshot
                or origin.get("shadow") != target.shadow or (path, digest) in seen):
            continue
        seen.add((path, digest))
        yield path, digest


def _scan(parent, target, path, expected=None):
    args = ("vm-scan-image", *target.args(), "--path", path)
    if expected:
        args += ("--expect-sha256", expected)
    code, output = _run_job(parent, Job("Analiza pliku w VM", args, env=target.env()))
    if code == runner.CANCELLED:
        return None, "Anulowano"
    if code:
        return None, "Nie wykonano: sprawdź stan VM oraz zgodność i limit pliku (128 MiB)."
    try:
        row = json.loads(output)
        lines = [f"Plik: {path}", f"Format: {row['format']}", f"SHA-256: {row['sha256']}"]
        for name in protocol.ENGINES:
            engine = row["engines"][name]
            state = {"complete": "wykonano", "partial": "częściowo", "failed": "błąd",
                     "unavailable": "niedostępny"}[engine["status"]]
            lines.extend(("", f"{name}: {state} · sprawdzono: {engine['checked']}"))
            lines.extend(engine["findings"])
        lines.extend(("", "Brak trafień nie oznacza, że plik jest bezpieczny. Nie uruchomiono próbki."))
        return "\n".join(lines), "Raport gotowy"
    except (ValueError, KeyError, TypeError):
        return None, "Nieprawidłowy raport VM."


def _ready(parent):
    try:
        host.runtime()
        return True
    except (OSError, ValueError) as exc:
        message(parent, str(exc))
        return False


def inspect(parent, target: Target, path: str) -> None:
    if _ready(parent):
        report, state = _scan(parent, target, path)
        if report:
            _show_report(parent, report, vm=True)
        elif state != "Anulowano":
            message(parent, state)


def queue(parent, target: Target, artifacts) -> None:
    candidates = list(queue_rows(artifacts, target))
    if not candidates:
        message(parent, "Brak zapisanych trafień ClamAV z sumą SHA-256 dla tego woluminu. "
                        "Starsze trafienia wymagają nowego skanu.")
        return
    if not _ready(parent):
        return
    dialog = QDialog(parent)
    dialog.setWindowTitle("Kolejka VM · ClamAV")
    dialog.resize(780, 480)
    box = QVBoxLayout(dialog)
    items = QListWidget()
    items.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
    box.addWidget(items)
    for path, _ in candidates:
        items.addItem(path)
    items.selectAll()
    run = QPushButton("Analizuj zaznaczone w VM")
    box.addWidget(run)
    report = QPushButton("Pokaż raport aktywnego pliku")
    box.addWidget(report)
    reports = {}

    def show():
        if text := reports.get(items.currentRow()):
            _show_report(dialog, text, vm=True)

    def batch():
        run.setEnabled(False)
        try:
            for index in sorted({items.row(item) for item in items.selectedItems()}):
                if index in reports:
                    continue
                path, sha = candidates[index]
                text, state = _scan(dialog, target, path, sha)
                if state == "Anulowano":
                    break
                items.item(index).setText(f"{state} · {path}")
                if text is not None:
                    reports[index] = text
        finally:
            run.setEnabled(True)

    run.clicked.connect(batch)
    report.clicked.connect(show)
    items.itemDoubleClicked.connect(lambda _: show())
    try:
        dialog.exec()
    finally:
        dialog.deleteLater()
