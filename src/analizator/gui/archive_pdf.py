"""Read-only, plain-text frontend for the sandboxed archive-pdf command."""
import json
import re
from pathlib import Path
from typing import Any

from PySide6.QtCore import QProcess, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QDialogButtonBox,
    QHeaderView,
    QPlainTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.cli_output import printable
from analizator.gui import runner
from analizator.gui.case_panel import label
from analizator.gui.dialogs import message, pick_open
from analizator.gui.i18n import tr
from analizator.gui.jobs import Job

_MAX_RESULT = 8 * 1024 * 1024
_MAX_ENTRIES = 1000
_MAX_SELECTION = 32
_TITLE = "Inspect PDFs in an archive..."
_STATUS = {
    "ready": "Available for inspection",
    "encrypted": "Encrypted (not supported here)",
    "not_selected": "Not selected",
    "unsupported": "Unsupported entry",
    "skipped": "Skipped",
    "too_large": "Over the size limit",
    "not_pdf": "Not verified as PDF",
    "analysed": "Inspected",
    "read_error": "Could not read the entry",
    "limit": "Inspection limit reached",
}


class _PrivateJob(runner.JobDialog):
    """Reuse the progress/cancel UI, but never send archive output to diagnostics or its log."""

    def __init__(self, parent: QWidget, job: Job) -> None:
        super().__init__(parent, job)
        self.log.hide()
        self.proc.setProcessChannelMode(QProcess.ProcessChannelMode.SeparateChannels)
        self.proc.readyReadStandardError.connect(self.proc.readAllStandardError)
        self._overflow = False

    def _read(self) -> None:
        chunk = self.proc.readAllStandardOutput()
        if self._overflow or len(self._buf) + chunk.size() > _MAX_RESULT:
            self._overflow = True
            self._buf = b""
            return
        self._buf += bytes(chunk.data())

    def _line(self, text: str) -> None:
        if not self._overflow and len(text) <= _MAX_RESULT:
            self.output.append(text)

    def _finished(self, code: int, status: QProcess.ExitStatus) -> None:
        self._read()
        super()._finished(code, status)

    def _done(self, code: int) -> None:
        super()._done(code)
        if code != runner.CANCELLED:
            self.accept()  # failures are reported in the archive UI without raw subprocess output


def _run_job(parent: QWidget, job: Job) -> tuple[int, str]:
    dialog = _PrivateJob(parent, job)
    try:
        # Use the same CLI process policy and cancellation path as ordinary GUI jobs.
        code = dialog.run()
        return code, "".join(dialog.output)
    finally:
        dialog.deleteLater()


def _payload(text: str) -> dict[str, Any]:
    value = json.loads(text)
    if type(value) is not dict:
        raise ValueError("archive report")
    digest = value.get("archive_sha256")
    if not isinstance(digest, str) or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
        raise ValueError("archive hash")
    if value.get("format") not in ("zip", "tar"):
        raise ValueError("archive format")
    members = value.get("members")
    if type(members) is not list or len(members) > _MAX_ENTRIES:
        raise ValueError("archive inventory")
    indices: set[int] = set()
    for row in members:
        if type(row) is not dict:
            raise ValueError("archive member")
        index, size = row.get("index"), row.get("size")
        if type(index) is not int or index < 1 or index in indices:
            raise ValueError("archive member identity")
        if not isinstance(row.get("name"), str) or not isinstance(row.get("status"), str):
            raise ValueError("archive member metadata")
        if (size is None and row["status"] == "ready"
                or size is not None and (type(size) is not int or size < 0)):
            raise ValueError("archive member size")
        indices.add(index)
    return value


def _text(value: object, limit: int = 1024) -> str:
    if isinstance(value, str):
        return printable(value[:limit]) + ("…" if len(value) > limit else "")
    return str(value) if type(value) is int else "—"


def _name(row: dict[str, Any]) -> str:
    return _text(row.get("name")) + ("…" if row.get("name_truncated") is True else "")


def _status(value: str) -> str:
    return tr(_STATUS.get(value, "Unknown status"))


def _lines(value: object) -> list[str]:
    return [_text(line) for line in value[:256] if isinstance(line, str)] if type(value) is list else []


def _plain(text: str) -> QPlainTextEdit:
    field = QPlainTextEdit()
    field.setReadOnly(True)
    field.setPlainText(text)
    return field


class ArchiveMembers(QDialog):
    def __init__(self, parent: QWidget, archive: Path, payload: dict[str, Any]) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Archive members"))
        self.resize(820, 540)
        self.rows = payload["members"]
        self.table = QTableWidget(len(self.rows), 4, self)
        self.table.setHorizontalHeaderLabels([tr(k) for k in ("Select", "Name", "Size (bytes)", "Status")])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for i, row in enumerate(self.rows):
            pick = QTableWidgetItem()
            if row["status"] == "ready":
                pick.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
                pick.setCheckState(Qt.CheckState.Unchecked)
            else:
                pick.setFlags(Qt.ItemFlag.NoItemFlags)
            self.table.setItem(i, 0, pick)
            for column, value in enumerate((_name(row), _text(row.get("size")), _status(row["status"])), 1):
                self.table.setItem(i, column, QTableWidgetItem(value))

        self.selection = label()
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.inspect = self.buttons.addButton(tr("Inspect selected PDFs"), QDialogButtonBox.ButtonRole.AcceptRole)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        box = QVBoxLayout(self)
        box.addWidget(label(_text(str(archive))))
        box.addWidget(label(tr("Select ZIP/TAR entries to inspect without opening or extracting them.")))
        box.addWidget(self.table, 1)
        if warnings := _lines(payload.get("warnings")):
            area = _plain("\n".join(warnings))
            area.setMaximumHeight(110)
            box.addWidget(area)
        if not any(row["status"] == "ready" for row in self.rows):
            box.addWidget(label(tr("No archive entries are available for inspection.")))
        box.addWidget(self.selection)
        box.addWidget(self.buttons)
        self.table.itemChanged.connect(self._selection_changed)
        self._selection_changed()

    def selected(self) -> list[int]:
        return [row["index"] for i, row in enumerate(self.rows)
                if row["status"] == "ready" and self.table.item(i, 0).checkState() == Qt.CheckState.Checked]

    def _selection_changed(self) -> None:
        count = len(self.selected())
        self.selection.setText(tr("Selected: {count} / {limit}").format(count=count, limit=_MAX_SELECTION))
        self.inspect.setEnabled(0 < count <= _MAX_SELECTION)


def _report(payload: dict[str, Any], requested: list[int]) -> str:
    results = payload.get("results")
    if type(results) is not list or len(results) > len(requested):
        raise ValueError("archive results")
    requested_indices = set(requested)
    seen: set[int] = set()
    lines = [f"{tr('Archive SHA-256')}: {payload['archive_sha256']}"]
    warnings = _lines(payload.get("warnings"))
    if warnings:
        lines.extend(("", f"{tr('Warnings')}:", *warnings))
    for member in payload["members"]:
        if member["index"] in requested_indices:
            lines.append(f"{_name(member)}: {_status(member['status'])}")
    for result in results:
        if type(result) is not dict:
            raise ValueError("archive result")
        index = result.get("index")
        if type(index) is not int or index not in requested_indices or index in seen:
            raise ValueError("archive result identity")
        seen.add(index)
        lines.extend(("", f"#{index} · {_name(result)}",
                      f"{tr('Size (bytes)')}: {_text(result.get('size'))}",
                      f"SHA-256: {_text(result.get('sha256'))}",
                      f"{tr('PDF version')}: {_text(result.get('version'))}",
                      f"{tr('Objects')}: {_text(result.get('objects'))}"))
        indicators = _lines(result.get("indicators"))
        if indicators:
            lines.extend((f"{tr('Indicators')}:", *indicators))
        warnings = _lines(result.get("warnings"))
        if warnings:
            lines.extend((f"{tr('Warnings')}:", *warnings))
    return "\n".join(lines)


def _show_report(parent: QWidget, report: str) -> None:
    dialog = QDialog(parent)
    dialog.setWindowTitle(tr("Archive PDF inspection results"))
    dialog.resize(780, 560)
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
    buttons.rejected.connect(dialog.reject)
    box = QVBoxLayout(dialog)
    box.addWidget(label(tr("Static indicators are clues, not a safety verdict. PDFs were not opened.")))
    box.addWidget(_plain(report), 1)
    box.addWidget(buttons)
    try:
        dialog.exec()
    finally:
        dialog.deleteLater()


def inspect(parent: QWidget) -> None:
    path = pick_open(parent, tr("Select a ZIP or TAR archive"), "ZIP/TAR (*.zip *.ZIP *.tar *.TAR);;All files (*)")
    if not path:
        return
    archive = Path(path).absolute()
    args = ("archive-pdf", str(archive))
    error = tr("Archive inspection failed. Check ZIP/TAR format, read access and worker sandbox.")
    malformed = tr("The archive inspection tool returned an invalid result.")
    code, raw = _run_job(parent, Job(tr("Listing archive entries…"), (*args, "--list")))
    if code != 0:
        if code != runner.CANCELLED:
            message(parent, error)
        return
    try:
        inventory = _payload(raw)
    except (ValueError, RecursionError):
        message(parent, malformed)
        return
    members = ArchiveMembers(parent, archive, inventory)
    try:
        selected = members.selected() if members.exec() else []
    finally:
        members.deleteLater()
    if not 0 < len(selected) <= _MAX_SELECTION:
        return
    expected = inventory["archive_sha256"]
    selection_args = tuple(arg for index in selected for arg in ("--member", str(index)))
    code, raw = _run_job(parent, Job(tr("Inspecting selected PDF entries…"),
                                   (*args, *selection_args, "--expect-sha256", expected)))
    if code != 0:
        if code != runner.CANCELLED:
            message(parent, tr("Inspection failed or the archive changed. Open the archive list again."))
        return
    try:
        result = _payload(raw)
        if result["archive_sha256"] != expected:
            raise ValueError("archive changed")
        report = _report(result, selected)
    except (ValueError, RecursionError):
        message(parent, malformed)
        return
    _show_report(parent, report)
