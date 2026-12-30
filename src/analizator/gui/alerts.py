"""One case finding per line, using already-loaded artifact rows."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel

from analizator.gui.i18n import tr
from analizator.gui.incident import LEVELS, Row, finding_order, level
from analizator.gui.tables import FilterTable

KINDS = {
    "ransomware_decryption_id": "Decryption ID found",
    "possible_ransom_note": "Possible ransom note",
    "possible_ransomware_impact": "Possible ransomware impact",
    "clamav_match": "ClamAV match",
    "yara_match": "YARA match",
    "ioc_hash_match": "Known-bad hash match",
    "logon_alert": "Suspicious logon",
    "scheduled_task": "Scheduled task definition",
    "extension_mismatch": "File type does not match extension",
}
COLUMNS = [("alert_level", "Severity"), ("finding", "Finding"), ("module", "Source"),
           ("path", "Path"), ("time", "Time"), ("detail", "Detail")]


class Alerts(FilterTable):
    def __init__(self) -> None:
        super().__init__(COLUMNS, split_header=True)
        # Keep the built-in Details button, but don't show raw JSON in the list.
        self.view.setColumnHidden(len(COLUMNS) - 1, True)
        self.view.horizontalHeader().setStretchLastSection(False)
        self.view.setColumnWidth(0, 100)
        self.view.setColumnWidth(1, 330)
        self.view.setColumnWidth(2, 150)
        self.view.setColumnWidth(3, 280)
        self.view.setColumnWidth(4, 225)
        self.description = QLabel()
        self.description.setTextFormat(Qt.TextFormat.PlainText)
        self.description.setWordWrap(True)
        self.box.insertWidget(0, self.description)
        self.refresh([])

    def refresh(self, artifacts: list[Row]) -> None:
        rows = []
        ransomware = 0
        for art in artifacts:
            severity = level(art)
            if severity not in LEVELS[:3]:
                continue
            if art.get("module") == "detect.ransomware":
                ransomware += 1
            kind = art["kind"]
            title = tr(KINDS[kind]) if kind in KINDS else kind.replace("_", " ")
            summary = art.get("summary")
            rows.append({**art, "finding": f"{title} · {summary}" if summary else title,
                         "alert_level": tr(severity.title()), "_alert_rank": LEVELS.index(severity)})
        rows.sort(key=finding_order)
        self.set_rows(rows)
        self.description.setText(tr("Saved findings marked critical, high or medium. Open details to verify the source.")
                                 if rows else tr("No recorded alerts. This does not mean the evidence is safe."))
        if ransomware:
            self.description.setText(tr("Ransomware indicators: {}. Search for detect.ransomware to review them.").format(
                ransomware) + " " + self.description.text())
