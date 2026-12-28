"""One private report per selected file; ClamAV candidates come from saved findings."""
import hashlib
import json
import secrets
import sys
from contextlib import suppress
from dataclasses import replace
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHeaderView,
    QLabel,
    QListWidget,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
)

from analizator.gui import runner
from analizator.gui.archive_pdf import _run_job, _show_report
from analizator.gui.case_panel import label
from analizator.gui.dialogs import message
from analizator.gui.i18n import tr
from analizator.gui.jobs import Job, Target
from analizator.gui.tables import FilterTable
from analizator.timeutil import to_iso
from analizator.vm import backend, history, host, protocol, text_preview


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
        return None, ("Nie wykonano: sprawdź zgodność pliku (limit 128 MiB) i stan VM. "
                      "Po aktualizacji Analizatora uruchom ponownie instalator VM.")
    try:
        row = json.loads(output)
        _report(path, row)  # Reject malformed CLI output before showing or queueing it.
        return row, "Raport gotowy"
    except (ValueError, KeyError, TypeError):
        return None, "Nieprawidłowy raport VM."


def _report(path, row):
    lines = [f"Plik: {path}", f"Format: {row['format']}", f"SHA-256: {row['sha256']}"]
    for name in protocol.ENGINES:
        engine = row["engines"][name]
        state = {"complete": "wykonano", "partial": "częściowo", "failed": "błąd",
                 "unavailable": "niedostępny"}[engine["status"]]
        count = "sprawdzono"
        if name == "static":
            count = ("przeanalizowano" if row.get("inventory_version") == protocol.INVENTORY_VERSION
                     else "policzono wg starszej wersji")
        lines.extend(("", f"{name}: {state} · {count}: {engine['checked']}"))
        lines.extend(engine["findings"])
    if row["format"] not in ("pdf", "pe", "elf", "other") and "members" not in row:
        lines.extend(("", "Ten raport nie zawiera listy wpisów (starsza wersja VM)."))
    elif row.get("members") == []:
        lines.extend(("", "Brak wpisów do pokazania. Sprawdź stan i limity silników w podsumowaniu."))
    elif row.get("members"):
        lines.extend(("", "Liczniki obejmują archiwum jako osobny obiekt i poszczególne wpisy. "
                      "Szczegóły są na liście zawartości."))
    lines.extend(("", "Brak trafień nie oznacza, że plik jest bezpieczny. Nie uruchomiono próbki."))
    return "\n".join(lines)


_MEMBER_LABELS = {
    "complete": "sprawdzono",
    "partial": "częściowo",
    "empty": "pusty plik",
    "read_only": "odczytano · brak analizy treści",
    "header_only": "tylko nagłówek",
    "skipped_access": "niedostępny / nieobsługiwany",
    "skipped_encrypted": "zaszyfrowany",
    "skipped_limit": "limit",
    "read_error": "błąd odczytu",
    "not_listed": "brak w przebiegu silnika",
    "failed": "błąd silnika",
    "unavailable": "silnik niedostępny",
}


def _preview_job(parent, target, path, digest, member):
    if not _ready(parent):
        return
    dialog = QDialog(parent)
    dialog.setWindowTitle("Podgląd tekstowy w VM")
    dialog.resize(920, 600)
    layout = QVBoxLayout(dialog)
    layout.addWidget(label(f"#{member['id']}  {member['name']}"))
    status = label("Treść jest odczytywana w VM. Nie jest zapisywana w historii.")
    layout.addWidget(status)
    view = QPlainTextEdit(dialog)
    view.setReadOnly(True)
    layout.addWidget(view)
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
    buttons.rejected.connect(dialog.reject)
    more = buttons.addButton("Następny fragment", QDialogButtonBox.ButtonRole.ActionRole)
    more.setEnabled(False)
    layout.addWidget(buttons)
    cursor = None

    def load(offset):
        nonlocal cursor
        request = {"id": member["id"], "sha256": member["sha256"], "size": member["size"], "offset": offset}
        more.setEnabled(False)
        args = ("vm-scan-image", *target.args(), "--path", path, "--expect-sha256", digest,
                "--member-id", request["id"], "--member-sha256", request["sha256"],
                "--member-size", str(request["size"]), "--text-offset", str(offset))
        code, output = _run_job(dialog, Job("Odczyt tekstu w VM", args, env=target.env()))
        if code == runner.CANCELLED:
            more.setEnabled(cursor is not None)
            return False
        if code:
            status.setText("Nie odczytano wpisu. Sprawdź obraz i jego skrót oraz przebuduj VM, jeśli jest starsza.")
            return True
        try:
            row = text_preview.decode(output.encode("utf-8"), request)
        except (ValueError, KeyError, TypeError):
            status.setText("Odrzucono nieprawidłową odpowiedź VM.")
            return True
        cursor = row["next"]
        kind = row["status"]
        if kind == "text":
            body = "\n".join(f"{line:>6}  {value}" for line, value in
                              enumerate(row["text"].removesuffix("\n").split("\n"), row["line"]))
            title = f"Tekst · {row['encoding']}"
        elif kind == "strings":
            body = row["text"]
            title = "Ciągi ASCII z przesunięciami w pliku · niepełny wyciąg, nie widok dokumentu"
        else:
            body = ""
            title = {"empty": "Pusty wpis.", "no_text": "W odczytanym fragmencie nie znaleziono tekstu.",
                     "encrypted": "Wpis jest zaszyfrowany.", "unavailable": "Wpis niedostępny lub przekroczono limit odczytu.",
                     "mismatch": "Wpis nie zgadza się z zapisanym rozmiarem lub SHA-256."}[kind]
        if row["limited"]:
            title += " · podgląd ograniczony do początku pliku"
        status.setText(title)
        view.setPlainText(body)
        more.setEnabled(cursor is not None)
        return True

    more.clicked.connect(lambda: load(cursor) if cursor is not None else None)
    try:
        # Show a normal modal dialog before starting the private job, including on macOS.
        from PySide6.QtCore import QTimer

        def start():
            if not load(0):
                dialog.reject()

        QTimer.singleShot(0, dialog, start)
        dialog.exec()
    finally:
        dialog.deleteLater()


def _preview_entry(parent, target, path, digest, member):
    if target is None:
        message(parent, "Otwórz obraz i wybierz tę samą partycję, wolumin i migawkę co w raporcie VM.")
    elif member["sha256"] is None:
        states = ", ".join(dict.fromkeys(_MEMBER_LABELS[item] for item in member["engines"].values()))
        message(parent, f"Nie odczytano tego wpisu w całości podczas analizy: {states}.")
    elif isinstance(digest, str) and protocol.DIGEST.fullmatch(digest):
        _preview_job(parent, target, path, digest, member)
    else:
        message(parent, "Raport nie zawiera prawidłowej sumy SHA-256 archiwum.")


def _matches_scope(target, row):
    return (target is not None and Path(target.image).name == row["source"]
            and (target.partition or 0) == row["partition_no"] and target.volume == row["volume"]
            and target.snapshot == row["snapshot"] and target.shadow == row["shadow"])


def _show_vm_report(parent, path, report, scope="", *, open_text=None):
    text = _report(path, report)
    if scope:
        text = f"{scope}\n{text}"
    if not (members := report.get("members")):
        _show_report(parent, text, vm=True)
        return
    protocol.validate_members(members, report["engines"])
    dialog = QDialog(parent)
    dialog.setWindowTitle("Analiza w VM")
    dialog.resize(1080, 620)
    layout = QVBoxLayout(dialog)
    tabs = QTabWidget(dialog)
    body = QPlainTextEdit(text, tabs)
    body.setReadOnly(True)
    tabs.addTab(body, "Podsumowanie")
    table = QTableWidget(len(members), 7, tabs)
    table.setHorizontalHeaderLabels(["Nr", "Wpis", "Rozmiar (B)", "SHA-256", "Statyczna", "YARA", "ClamAV"])
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
    table.verticalHeader().hide()
    copy_lines = []
    for index, row in enumerate(members):
        states = [_MEMBER_LABELS[row["engines"][name]] for name in protocol.ENGINES]
        if row["engines"]["static"] == "complete":
            states[0] = ("przeanalizowano" if report.get("inventory_version") == protocol.INVENTORY_VERSION
                         else "odczytano · starszy raport")
        cells = [row["id"], row["name"], str(row["size"]) if row["size"] is not None else "—",
                 row["sha256"] or "—", *states]
        for col, value in enumerate(cells):
            table.setItem(index, col, QTableWidgetItem(value))
        copy_lines.append("\t".join(cells))

    def menu_at(pos):
        item = table.itemAt(pos)
        if item is None:
            return
        member = members[item.row()]
        digest = member["sha256"]
        if not digest and open_text is None:
            return
        menu = QMenu(table)
        if digest:
            menu.addAction("Kopiuj SHA-256", lambda: QApplication.clipboard().setText(digest))
        action = menu.addAction("Pokaż jako tekst") if open_text is not None else None
        try:
            chosen = menu.exec(table.viewport().mapToGlobal(pos))
            if action is not None and chosen is action:
                open_text(dialog, member)
        finally:
            menu.deleteLater()

    table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
    table.customContextMenuRequested.connect(menu_at)
    tabs.addTab(table, "Zawartość archiwum")
    tabs.setCurrentWidget(table)
    if scope:
        layout.addWidget(label(scope))
    layout.addWidget(label("Wpisy odczytane w VM. SHA-256 dotyczy zawartości wpisu, nie pliku archiwum. "
                           "Brak skrótu oznacza, że wpisu nie odczytano w całości."))
    if report.get("members_truncated"):
        layout.addWidget(label("Lista wpisów została ograniczona do 64 pozycji."))
    layout.addWidget(tabs)
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
    buttons.rejected.connect(dialog.reject)
    copy = buttons.addButton("Kopiuj raport", QDialogButtonBox.ButtonRole.ActionRole)
    copy.clicked.connect(lambda: QApplication.clipboard().setText(
        text + "\n\nNr\tWpis\tRozmiar (B)\tSHA-256\tStatyczna\tYARA\tClamAV\n" + "\n".join(copy_lines)))
    layout.addWidget(buttons)
    try:
        dialog.exec()
    finally:
        dialog.deleteLater()


COLUMNS = [("time", "Czas rozpoczęcia"), ("state", "Stan"), ("source", "Obraz"),
           ("partition_no", "Partycja"), ("file_path", "Plik"), ("sha256", "SHA-256")]
LABELS = {"complete": "Zakończono", "partial": "Wynik częściowy", "failed": "Błąd",
          "cancelled": "Przerwano", "pending": "Brak potwierdzonego wyniku"}


class HistoryTab(FilterTable):
    def __init__(self):
        super().__init__(COLUMNS)
        self.case: Path | None = None
        self.current_target = None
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
            if result:
                def preview(parent, member):
                    target = self.current_target() if self.current_target else None
                    if result.get("sha256") != row["sha256"]:
                        message(parent, "Skrót archiwum nie zgadza się z historią VM.")
                        return
                    _preview_entry(parent, target if _matches_scope(target, row) else None,
                                   row["file_path"], result["sha256"], member)

                _show_vm_report(self, row["file_path"], result, scope, open_text=preview)
            else:
                _show_report(self, f"{scope}\nPlik: {row['file_path']}\nStan: {row['state']}\nBrak raportu z VM.",
                             vm=True)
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


def _report_target(target, report):
    part = report.get("partition")
    if type(part) is int and part >= 0 and (target.partition is None or target.partition == part):
        return replace(target, partition=part)
    return None


def inspect(parent, case: Path, target: Target, path: str, *, documents: bool = False) -> None:
    if _ready(parent):
        report, state = _scan(parent, case, target, path, documents=documents)
        if report:
            exact = _report_target(target, report)
            _show_vm_report(parent, path, report, open_text=lambda owner, member:
                            _preview_entry(owner, exact, path, report["sha256"], member))
        elif state != "Anulowano":
            message(parent, state)


def inspect_custom(parent, target: Target, path: str, *, current) -> None:
    if target.partition is None or not current() or not _ready(parent):
        return
    rule, _ = QFileDialog.getOpenFileName(parent, tr("Choose a local Custom rule"),
                                          str(Path.home()), tr("Custom rules (*.json)"))
    if not rule or not current():
        return
    if Path(rule).suffix.lower() != ".json":
        message(parent, tr("Choose a JSON file with a Custom rule."))
        return
    args = ("vm-scan-image", *target.args(), "--path", path, "--custom-plugin", rule)
    code, output = _run_job(parent, Job(tr("Custom rule in VM"), args, env=target.env()))
    if code == runner.CANCELLED or not current():
        return
    if code:
        message(parent, tr("The Custom rule could not run. Check the rule and rebuild the isolated VM "
                           "with the installer after updating Analizator. No analysis ran on the host."))
        return
    try:
        # Keep field pairs so duplicate keys cannot be interpreted as a verified result.
        fields = json.loads(output, object_pairs_hook=list) if len(output) <= 64 else None
        if (type(fields) is not list or len(fields) != 1 or type(fields[0]) is not tuple
                or fields[0][0] != "matched" or type(fields[0][1]) is not bool):
            raise ValueError("Custom VM result")
    except (ValueError, RecursionError):
        message(parent, tr("Rejected an invalid Custom VM response."))
        return
    message(parent, tr("The Custom rule matched the selected file." if fields[0][1]
                       else "The Custom rule did not match the selected file."), warning=False)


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
        index = items.currentRow()
        if result := reports.get(index):
            path = candidates[index][0]
            exact = _report_target(target, result)
            _show_vm_report(dialog, path, result, open_text=lambda owner, member:
                            _preview_entry(owner, exact, path, result["sha256"], member))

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
