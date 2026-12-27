"""One private report per selected file; ClamAV candidates come from saved findings."""
import hashlib
import json
import secrets
import sys
from contextlib import suppress
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QLabel,
    QListWidget,
    QPushButton,
    QVBoxLayout,
)

from analizator.gui import runner
from analizator.gui.archive_pdf import _run_job, _show_report
from analizator.gui.dialogs import message
from analizator.gui.i18n import tr
from analizator.gui.jobs import Job, Target
from analizator.gui.tables import FilterTable
from analizator.timeutil import to_iso
from analizator.vm import backend, history, host, protocol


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


def _scan(parent, case, target, path, expected=None, *, documents=False):
    attempt = secrets.token_hex(16)
    args = ("vm-scan-image", *target.args(), "--path", path, "--case", str(case), "--attempt-id", attempt)
    if documents:
        args += ("--archive-documents",)
    if expected:
        args += ("--expect-sha256", expected)
    code, output = _run_job(parent, Job("Analiza pliku w VM", args, env=target.env()))
    if code == runner.CANCELLED:
        with suppress(ValueError, OSError):
            history.finish(case, attempt, "cancelled")
        return None, "Anulowano"
    if code:
        if documents:
            return None, ("Nie wykonano analizy: wymagane jest prawidłowe archiwum do 128 MiB "
                          "i aktualny obraz VM. Po aktualizacji uruchom ponownie instalator VM.")
        return None, "Nie wykonano: sprawdź stan VM oraz zgodność i limit pliku (128 MiB)."
    try:
        row = json.loads(output)
        return _report(path, row), "Raport gotowy"
    except (ValueError, KeyError, TypeError):
        return None, "Nieprawidłowy raport VM."


def _report(path, row):
    lines = [f"Plik: {path}", f"Format: {row['format']}", f"SHA-256: {row['sha256']}"]
    for name in protocol.ENGINES:
        engine = row["engines"][name]
        state = {"complete": "wykonano", "partial": "częściowo", "failed": "błąd",
                 "unavailable": "niedostępny"}[engine["status"]]
        lines.extend(("", f"{name}: {state} · sprawdzono: {engine['checked']}"))
        lines.extend(engine["findings"])
    lines.extend(("", "Brak trafień nie oznacza, że plik jest bezpieczny. Nie uruchomiono próbki."))
    return "\n".join(lines)


COLUMNS = [("time", "Czas rozpoczęcia"), ("state", "Stan"), ("source", "Obraz"),
           ("partition_no", "Partycja"), ("file_path", "Plik"), ("sha256", "SHA-256")]
LABELS = {"complete": "Zakończono", "partial": "Wynik częściowy", "failed": "Błąd",
          "cancelled": "Przerwano", "pending": "Brak potwierdzonego wyniku"}


class HistoryTab(FilterTable):
    def __init__(self):
        super().__init__(COLUMNS)
        self.case: Path | None = None
        self.opener = self._open
        details = QPushButton("Pokaż raport")
        details.clicked.connect(lambda: self._open(row, "") if (row := self.selected()) else None)
        self.toolbar.addWidget(details)
        reload = QPushButton("Odśwież")
        reload.clicked.connect(lambda: self.refresh(self.case, self.tz))
        self.toolbar.addWidget(reload)
        self.status_label = QLabel()
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.toolbar.addWidget(self.status_label)
        self.tz = None
        self._refresh_status()

    def _refresh_status(self):
        title, detail = _runtime_status()
        self.status_label.setText(title)
        self.status_label.setToolTip(detail)
        self.status_label.setAccessibleDescription(detail)

    def refresh(self, case: Path | None, tz):
        self.case, self.tz = case, tz
        self._refresh_status()
        try:
            rows = history.rows(case) if case is not None else []
        except (ValueError, OSError) as exc:
            self.set_rows([])
            message(self, str(exc))
            return
        self.set_rows([{**row, "ts_ns": row["started_ns"], "time": to_iso(row["started_ns"], tz),
                        "state": LABELS.get(row["status"], "Nieznany stan")} for row in rows])

    def _open(self, row, _key):
        if self.case is None:
            return
        try:
            result = history.result(self.case, row["id"])
            scope = f"Obraz: {row['source']} · partycja {row['partition_no']} · wolumin {row['volume']}"
            if row["snapshot"]:
                scope += f" · migawka {row['snapshot']}"
            if row["shadow"] is not None:
                scope += f" · VSS {row['shadow']}"
            text = f"{scope}\n{_report(row['file_path'], result)}" if result else (
                f"{scope}\nPlik: {row['file_path']}\nStan: {row['state']}\nBrak raportu z VM.")
            _show_report(self, text, vm=True)
        except (ValueError, OSError, TypeError, KeyError) as exc:
            message(self, str(exc))


def _runtime_status() -> tuple[str, str]:
    setup = (r".\install.ps1 -NoRules" if sys.platform == "win32" else "./tools/vm/setup-native.sh")
    try:
        kind, arch = backend.current()
        host.runtime()
        if kind != "apple":
            backend.qemu_binary(kind, arch)
    except FileNotFoundError:
        return tr("VM: not configured"), tr("Prepare the isolated VM first: {command}").format(command=setup)
    except (OSError, ValueError) as exc:
        if str(exc).startswith("VM runtime is not installed"):
            return tr("VM: not configured"), tr("Prepare the isolated VM first: {command}").format(command=setup)
        return tr("VM: unavailable"), f"{exc}\n" + tr("VM setup: {command}").format(command=setup)
    hypervisor = {"apple": "Apple Virtualization", "kvm": "KVM", "whpx": "WHPX"}[kind]
    return tr("VM: ready ({backend})").format(backend=hypervisor), ""


def _ready(parent):
    title, detail = _runtime_status()
    if detail:
        message(parent, f"{title}\n\n{detail}")
    return not detail


def inspect(parent, case: Path, target: Target, path: str, *, documents: bool = False) -> None:
    if _ready(parent):
        report, state = _scan(parent, case, target, path, documents=documents)
        if report:
            _show_report(parent, report, vm=True)
        elif state != "Anulowano":
            message(parent, state)


def queue(parent, case: Path, target: Target, artifacts) -> None:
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
                text, state = _scan(dialog, case, target, path, sha)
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
