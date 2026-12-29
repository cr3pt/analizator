# FILE: src/analizator/gui/actions.py
"""Menu bar and toolbar of the main window (T-040g).

Every command sits in a menu; the toolbar keeps only the everyday ones, grouped, with icons from
the Qt style (no files, nothing downloaded). Theme and language choices are kept in QSettings.
"""
from collections.abc import Callable
from typing import TYPE_CHECKING

from PySide6.QtCore import QSettings, QSize, Qt
from PySide6.QtGui import QAction, QActionGroup, QKeySequence
from PySide6.QtWidgets import QApplication, QMenu, QStyle, QToolBar, QToolButton

from analizator.gui import archive_pdf, known_view, scan_awake, theme
from analizator.gui.dialogs import message
from analizator.gui.i18n import LANGUAGES, language, tr

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow

SP = QStyle.StandardPixmap
SEP = None
# Leave specialized tools in their menus; the toolbar maps the ordinary case workflow.
TOOLBAR = ("case_panel", SEP, "wizard", "open", "add", SEP, "scan", "timeline", SEP, "report")
THEME_NAMES = {"system": "System", "light": "Light", "dark": "Dark"}


def settings() -> QSettings:
    return QSettings("analizator", "analizator")


def _specs(win: MainWindow) -> dict[str, list]:
    """menu title -> [(name, text, icon, shortcut, slot) or SEP]"""
    from analizator.gui.scan_preset_editor import show as show_scan_presets

    ct = win.ct
    return {
        "&Case": [("wizard", "Open evidence...", SP.SP_DialogOpenButton, QKeySequence.StandardKey.Open,
                   win.open_wizard), SEP,
                  ("new", "New case...", SP.SP_FileDialogNewFolder, QKeySequence.StandardKey.New, win.new_case_dialog),
                  ("open", "Open case...", SP.SP_DirOpenIcon, "Ctrl+Shift+O", win.open_case_dialog),
                  ("add", "Add image...", SP.SP_DriveHDIcon, "Ctrl+I", win.add_image_dialog),
                  ("forget_recovery", "Forget saved BitLocker key...", SP.SP_DialogDiscardButton, None,
                   win.forget_recovery_key), SEP,
                  ("browse", "Browse image (no case)...", SP.SP_ComputerIcon, None, win.browse_image),
                  ("examiner", "Examiner...", SP.SP_DirHomeIcon, None, win.set_examiner), SEP,
                  ("quit", "Quit", SP.SP_BrowserStop, QKeySequence.StandardKey.Quit, win.close)],
        "&Analysis": [("scan", "Scan...", SP.SP_FileDialogContentsView, "Ctrl+R", win.scan),
                      ("known_files", "Stage 3: Scan known files (NSRL)…", SP.SP_FileDialogContentsView,
                       None, win.run_known_files),
                      ("deep_search", "Stage 4: DEEP SEARCH…", SP.SP_FileDialogContentsView, None, win.deep_search),
                      ("scan_presets", "Scan presets…", SP.SP_FileDialogDetailedView, None, lambda: show_scan_presets(win)),
                      ("interesting", "Interesting files", SP.SP_FileDialogDetailedView, None, win.documents.show_files),
                      ("index", "Case index", SP.SP_DirOpenIcon, None, win.show_index),
                      ("malicious", "Malicious files", SP.SP_MessageBoxWarning, None,
                       lambda: win.tabs.setCurrentWidget(win.documents.bad)),
                      ("rescan", "Rescan", SP.SP_BrowserReload, None, win.rescan),
                      ("timeline", "Timeline", SP.SP_FileDialogListView, "Ctrl+T", ct.build_timeline), SEP,
                      ("export", "Export files...", SP.SP_DialogSaveButton, "Ctrl+Shift+E", win.export_files),
                      ("hashlist", "Hash list...", SP.SP_FileDialogDetailedView, None, win.hash_list),
                      ("match_ad1", "Compare saved AD1 hashes...", SP.SP_FileDialogDetailedView,
                       None, win.match_ad1),
                      ("convert", "Convert image...", SP.SP_DriveCDIcon, None, win.convert_image), SEP,
                      ("archive_pdf", "Inspect PDFs in an archive...", SP.SP_FileDialogDetailedView,
                       None, lambda: archive_pdf.inspect(win)),
                      ("memory", "Memory dump...", SP.SP_DriveFDIcon, "Ctrl+M", win.memory.add_dump),
                      ("rescan_memory", "Rescan memory dump...", SP.SP_BrowserReload, None, win.memory.rescan),
                      ("correlate", "Correlate memory with disk", SP.SP_ArrowRight, None, win.memory.correlate), SEP,
                      ("rules", "Rules and databases...", SP.SP_BrowserReload, None, win.rules_dialog),
                      ("assistant", "LLM assistant...", SP.SP_MessageBoxQuestion, "Ctrl+L",
                       lambda: win.assistant_dialog()),
                      ("llm_settings", "LLM settings...", SP.SP_FileDialogDetailedView, None,
                       win.llm_settings)],
        "A&nnotate": [("tag", "Tag...", SP.SP_FileDialogInfoView, None, lambda: ct.annotate("tag")),
                      ("note", "Note...", SP.SP_FileIcon, None, lambda: ct.annotate("note")),
                      ("bookmark", "Bookmark...", SP.SP_FileLinkIcon, "Ctrl+B", lambda: ct.annotate("bookmark"))],
        "&Report": [("report", "Report...", SP.SP_DialogSaveButton, "Ctrl+E", ct.export_report),
                    ("verify", "Verify audit log", SP.SP_DialogApplyButton, None, ct.verify_audit)],
    }


def _action(win: MainWindow, text: str, icon: SP, shortcut: str | QKeySequence.StandardKey | None,
            slot: Callable[[], object]) -> QAction:
    action = QAction(win.style().standardIcon(icon), tr(text), win)
    if shortcut is not None:
        action.setShortcut(QKeySequence(shortcut))
    tip = tr(text).rstrip(".")
    action.setToolTip(f"{tip} ({action.shortcut().toString(QKeySequence.SequenceFormat.NativeText)})"
                      if shortcut is not None else tip)
    action.triggered.connect(lambda _checked=False, f=slot: f())
    return action


def build(win: MainWindow) -> dict[str, QAction]:
    actions: dict[str, QAction] = {"case_panel": win.case_panel_action}
    bar = win.menuBar()
    for title, items in _specs(win).items():
        menu = bar.addMenu(tr(title))
        for item in items:
            if item is SEP:
                menu.addSeparator()
                continue
            name, text, icon, shortcut, slot = item
            actions[name] = _action(win, text, icon, shortcut, slot)
            menu.addAction(actions[name])
        if title == "&Analysis":
            menu.aboutToShow.connect(win.refresh_scan_followups)
        if title == "&Analysis" and scan_awake.supported():
            menu.addSeparator()
            awake = menu.addAction(tr("Prevent automatic sleep during scans"))
            awake.setCheckable(True)
            awake.setChecked(settings().value(scan_awake.SETTING, False, type=bool))
            awake.toggled.connect(win.set_scan_keep_awake)
    _view_menu(win)
    help_menu = bar.addMenu(tr("&Help"))
    updates = help_menu.addMenu(tr("Updates"))
    check = updates.addAction(tr("Check for program updates"))
    check.triggered.connect(lambda: win.program_updates.check())
    log = updates.addAction(tr("View last program update log"))
    log.triggered.connect(lambda: win.program_updates.show_log())
    rules = updates.addAction(tr("Refresh installed rules"))
    rules.triggered.connect(win.update_installed_rules)
    for title, key, enable in (
        ("Automatically check for program updates", "updates/program_enabled",
         lambda enabled: win.program_updates.set_enabled(enabled)),
        ("Automatically refresh installed rules", "updates/rules_enabled",
         lambda enabled: win.auto_rules.set_enabled(enabled)),
    ):
        action = updates.addAction(tr(title))
        action.setCheckable(True)
        action.setChecked(settings().value(key, False, type=bool))
        action.toggled.connect(enable)
    about = help_menu.addAction(tr("About analizator"))
    about.triggered.connect(lambda: message(win, tr("ABOUT") + "\n\n(c) Cr3pT [MM] 2026", warning=False))
    _toolbar(win, actions)
    return actions


def _toolbar(win: MainWindow, actions: dict[str, QAction]) -> None:
    tool = QToolBar(tr("Main toolbar"))
    tool.setObjectName("main")
    tool.setMovable(False)
    tool.setIconSize(QSize(20, 20))
    tool.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
    for name in TOOLBAR:
        if name is SEP:
            tool.addSeparator()
        else:
            tool.addAction(actions[name])
            button = tool.widgetForAction(actions[name])
            if isinstance(button, QToolButton) and name == "scan":
                menu = QMenu(button)
                for key in ("scan", "known_files", "deep_search"):
                    menu.addAction(actions[key])
                menu.aboutToShow.connect(win.refresh_scan_followups)
                button.setMenu(menu)
                button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
            if button is not None and name == "wizard":
                button.setProperty("role", "primary")
    win.addToolBar(tool)


def _view_menu(win: MainWindow) -> None:
    menu = win.menuBar().addMenu(tr("&View"))
    themes = menu.addMenu(tr("Theme"))
    group = QActionGroup(win)
    current = str(settings().value("ui/theme", "system"))
    for mode in theme.MODES:
        act = themes.addAction(tr(THEME_NAMES[mode]))
        act.setCheckable(True)
        act.setChecked(mode == current)
        act.triggered.connect(lambda _c=False, m=mode: set_theme(m))
        group.addAction(act)
    langs = menu.addMenu(tr("Language"))
    lgroup = QActionGroup(win)
    for code, name in LANGUAGES.items():
        act = langs.addAction(name)
        act.setCheckable(True)
        act.setChecked(code == language())
        act.triggered.connect(lambda _c=False, c=code: _set_language(win, c))
        lgroup.addAction(act)
    menu.addSeparator()
    hide = menu.addAction(tr("Hide known files (NSRL)"))
    hide.setCheckable(True)
    hide.setChecked(win.hide_known)
    hide.setToolTip(tr("KNOWN_HINT"))
    hide.toggled.connect(lambda on: known_view.set_enabled(win, on))
    menu.addSeparator()
    menu.addAction(win.case_panel_action)
    progress = menu.addAction(tr("Scan progress"))
    progress.triggered.connect(win.show_scan_progress)


def set_theme(mode: str) -> None:
    settings().setValue("ui/theme", mode)
    app = QApplication.instance()
    if isinstance(app, QApplication):
        theme.apply(app, mode)


def _set_language(win: MainWindow, code: str) -> None:
    settings().setValue("ui/lang", code)
    message(win, tr("The language changes the next time analizator starts."), warning=False)
