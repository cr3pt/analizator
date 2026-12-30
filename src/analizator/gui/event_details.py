"""Plain text event previews shared by the timeline and process tree."""
from html import escape

from PySide6.QtWidgets import QApplication, QComboBox, QHBoxLayout, QPushButton

from analizator.gui.i18n import tr


def preview(fields, fallback, task=None):
    values = {}
    def add(key, raw):
        if type(raw) not in (str, int, bool):
            return ""
        value = str(raw).strip()
        if not value or value == "-" or not value.isprintable():
            return ""
        values.setdefault(value, key)
        return value

    title = fallback
    if "QueryName" in fields:
        title = tr("DNS query") + " · " + (add("QueryName", fields["QueryName"]) or "?")
        results = fields.get("QueryResults")
        if isinstance(results, str):
            for result in results.split(";"):
                add("QueryResults", result)
    elif "DestinationIp" in fields or "DestinationPort" in fields:
        direction = str(fields.get("Initiated", "")).lower()
        kind = {"true": "Outbound connection", "false": "Inbound connection"}.get(direction, "Network connection")
        ip = add("DestinationIp", fields.get("DestinationIp"))
        port = add("DestinationPort", fields.get("DestinationPort"))
        host = add("DestinationHostname", fields.get("DestinationHostname"))
        address = f"[{ip}]" if ":" in ip else ip or host or "?"
        endpoint = f"{address}:{port or '?'}"
        if (ip or host) and port:
            add("Endpoint", endpoint)
        title = tr(kind) + " · " + endpoint
    elif task is not None or "TaskName" in fields:
        name = add("TaskName", fields.get("TaskName") or (task or {}).get("uri"))
        title = fallback + " · " + (name or "?")
        actions = (task or {}).get("actions")
        if isinstance(actions, list):
            for action in actions:
                if isinstance(action, dict):
                    for key in ("command", "arguments", "class_id"):
                        add(key, action.get(key))
    for key in ("Protocol", "SourceIp", "SourcePort", "Image", "TargetFilename", "CommandLine",
                "NewProcessName", "ParentImage", "User", "SubjectUserName", "ProcessGuid", "ParentProcessGuid",
                "url", "referrer", "target_path", "sha256", "QueryStatus"):
        add(key, fields.get(key))
    hashes = fields.get("Hashes")
    if isinstance(hashes, str):
        for pair in hashes.split(","):
            key, _, value = pair.partition("=")
            add(key, value)
    return title, values


def artifact_preview(data, kind, path, fallback):
    fields = data.get("fields")
    code = data.get("event_id")
    channel = str(data.get("channel")).lower()
    if ((channel == "security" and code == 4698) or
            (channel == "microsoft-windows-taskscheduler/operational" and code == 106)):
        fallback = tr("Scheduled task created")
    task = data if kind == "scheduled_task" else None
    if task is not None:
        fallback = tr("Scheduled task definition")
        if not task.get("uri"):
            task = {**task, "uri": path}
    return preview(fields if isinstance(fields, dict) else data, fallback, task)


def tooltip(item, lines):
    tip = "<qt>" + escape(lines).replace("\n", "<br>") + "</qt>"
    for column in range(item.columnCount()):
        item.setToolTip(column, tip)


class Indicators(QHBoxLayout):
    def __init__(self):
        super().__init__()
        self.options = QComboBox()
        self.options.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.addWidget(self.options, 1)
        self.copy = QPushButton(tr("Copy IoC"))
        self.copy.setAutoDefault(False)
        self.copy.clicked.connect(self.copy_value)
        self.addWidget(self.copy)
        self.show_values({})

    def show_values(self, values):
        self.options.clear()
        for value, key in values.items():
            self.options.addItem(f"{key} · {value}", value)
        self.copy.setEnabled(bool(values))

    def copy_value(self):
        if value := self.options.currentData():
            QApplication.clipboard().setText(value)
