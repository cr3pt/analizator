# FILE: src/analizator/gui/unlock_fields.py
"""Unlock form shared by the unlock dialog and the wizard (T-058f): secret kind, secret or .BEK file,
BitLocker protector Identifier (filled from the "volume is locked" message) and the legal basis."""
import re

from PySide6.QtWidgets import QComboBox, QFormLayout, QHBoxLayout, QLineEdit, QPushButton, QWidget

from analizator.gui.i18n import tr
from analizator.gui.jobs import Unlock

GUID = r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}"
PROTECTOR_RE = re.compile(r"(password|recovery password|startup key|clear key|TPM and PIN|TPM|smart card)"
                          r" Identifier \{(" + GUID + r")\}")
KIND_OF = {"password": "password", "recovery password": "recovery", "startup key": "bek"}
ANY = ""


def protectors(text: str) -> list[tuple[str, str]]:
    """(type, Identifier) pairs listed in a worker message, in order, without duplicates."""
    return list(dict.fromkeys((t, g.lower()) for t, g in PROTECTOR_RE.findall(text)))


class UnlockFields:
    def __init__(self, parent: QWidget, form: QFormLayout) -> None:
        self._parent = parent
        self._types: dict[str, str] = {}  # Identifier -> protector type
        self.kind = QComboBox()
        self.kind.addItem(tr("Password"), "password")
        self.kind.addItem(tr("Recovery key (FileVault or BitLocker)"), "recovery")
        self.kind.addItem(tr("BitLocker startup key file (.BEK)"), "bek")
        self.kind.addItem(tr("VeraCrypt / TrueCrypt password"), "veracrypt")
        self.secret = QLineEdit()
        self.browse = QPushButton(tr("Choose..."))
        self.browse.clicked.connect(self._pick)
        row = QHBoxLayout()
        row.addWidget(self.secret)
        row.addWidget(self.browse)
        self.pim = QLineEdit()
        self.pim.setPlaceholderText(tr("PIM (optional)"))
        self.pim.setMaximumWidth(120)
        self.pim.setEchoMode(QLineEdit.EchoMode.Password)
        row.addWidget(self.pim)
        self.key_id = QComboBox()
        self.key_id.setEditable(True)
        self.key_id.addItem(tr("Any protector"), ANY)
        self.key_id.setToolTip(tr("BitLocker: the Identifier shown next to the recovery key "
                                  "(Microsoft account, manage-bde, printout)"))
        self.basis = QLineEdit()
        self.basis.setPlaceholderText(tr("warrant / consent / order number"))
        form.addRow(tr("Secret"), self.kind)
        form.addRow(tr("Password / key"), row)
        form.addRow(tr("Key Identifier (BitLocker)"), self.key_id)
        form.addRow(tr("Legal basis"), self.basis)
        self.kind.currentIndexChanged.connect(self._kind_changed)
        self.key_id.currentIndexChanged.connect(self._id_changed)
        self._kind_changed()

    def widgets(self) -> tuple[QWidget, ...]:
        return self.kind, self.secret, self.browse, self.pim, self.key_id, self.basis

    def set_protectors(self, text: str) -> None:
        """Offers the Identifiers listed in a "BitLocker volume is locked" message."""
        found = protectors(text)
        previous = self.key_id.currentData()
        self._types.clear()
        self.key_id.clear()
        self.key_id.addItem(tr("Any protector"), ANY)
        for t, g in found:
            self._types[g] = t
            if self.key_id.findData(g) < 0:
                self.key_id.addItem(f"{{{g}}}  {tr(t)}", g)
        rec = [g for t, g in found if t == "recovery password"]
        if previous and previous in self._types:
            self.key_id.setCurrentIndex(self.key_id.findData(previous))
        elif rec:
            self.kind.setCurrentIndex(self.kind.findData("recovery"))
            if len(rec) == 1:
                self.key_id.setCurrentIndex(self.key_id.findData(rec[0]))

    def _kind_changed(self, _i: int = 0) -> None:
        selected = self._types.get(self.key_id.currentData() or ANY)
        if selected and KIND_OF.get(selected) != self.kind.currentData():
            self.key_id.setCurrentIndex(0)
        bek = self.kind.currentData() == "bek"
        self.secret.setEchoMode(QLineEdit.EchoMode.Normal if bek else QLineEdit.EchoMode.Password)
        self.secret.setPlaceholderText(tr("path of the .BEK file") if bek else "")
        self.browse.setVisible(bek)
        self.pim.setVisible(self.kind.currentData() == "veracrypt")

    def _id_changed(self, _i: int = 0) -> None:
        kind = KIND_OF.get(self._types.get(self.key_id.currentData() or ANY, ""))
        if kind:
            self.kind.setCurrentIndex(self.kind.findData(kind))

    def _pick(self) -> None:
        from analizator.gui.dialogs import pick_open

        path = pick_open(self._parent, tr("BitLocker startup key file"), "BitLocker key (*.BEK *.bek);;All files (*)")
        if path:
            self.secret.setText(path)

    def chosen_id(self) -> str | None:
        data = self.key_id.currentData()
        text = self.key_id.currentText().strip()
        if data and text == self.key_id.itemText(self.key_id.currentIndex()):
            return str(data)
        if re.fullmatch(r"[a-fA-F0-9]{8}", text):
            matches = [g for g, kind in self._types.items() if g.startswith(text.lower())
                       and KIND_OF.get(kind) == self.kind.currentData()]
            if len(matches) != 1:
                raise ValueError(tr("Read partition IDs or enter the full unique BitLocker GUID."))
            return matches[0]
        m = re.search(GUID, text)
        if text and text != tr("Any protector") and not m:
            raise ValueError(tr("Read partition IDs or enter the full unique BitLocker GUID."))
        return m.group(0) if m else None

    def unlock(self) -> Unlock:
        """Raises ValueError for an empty secret, a missing legal basis or a malformed Identifier."""
        pim = self.pim.text().strip() if self.kind.currentData() == "veracrypt" else ""
        if pim and not pim.isdigit():
            raise ValueError("PIM must be a number")
        return Unlock(self.kind.currentData(), self.secret.text(), self.basis.text(), self.chosen_id(),
                      int(pim) if pim else None)
