# FILE: src/analizator/gui/i18n.py
"""GUI labels in English (default) or Polish (T-040g).

tr() looks the English text up in gui/i18n_pl.PL; a missing entry stays English, so an untranslated
label never breaks the GUI. Only fixed GUI labels go through tr(); evidence text and CLI errors
never do. init() picks the language once at start: setting, ANALIZATOR_LANG, then the system locale.
"""
import os

LANGUAGES = {"en": "English", "pl": "Polski"}
# longer English texts are kept here under a short key
EN = {
    "START_HINT": "Open evidence... walks through every step: a new or existing case, the disk image or "
                  "device, encryption, partition and scan. You can also open a case you already have, "
                  "or browse an image without recording anything.",
    "READ_ONLY_NOTE": "Evidence is only read: images are decoded in a sandboxed worker and never mounted, "
                      "run or opened by another application.",
    "ABOUT": "analizator: read-only digital forensics (DFIR).\nEvidence is parsed in a sandboxed worker, "
             "never mounted or executed. Every change to a case is recorded in its audit log.",
    "STATUS_READONLY": "Read-only \u00b7 sandboxed",
    "RULES_HINT": "YARA and Sigma rules, the MITRE ATT&CK catalogue, NSRL hash databases and ClamAV signatures "
                  "(fetched by the host's freshclam). Updating is the only "
                  "action that uses the network; analysis reads only the local copy, checked against its manifest "
                  "(SHA-256). YARA rules are compiled and ClamAV signatures loaded by the sandboxed worker.",
    "NSRL_WARNING": "NSRL means a download of several GB and an import that can take hours; it needs tens of GB "
                    "of free space. Continue?",
}
_current = "en"


def set_language(lang: str) -> str:
    global _current
    _current = lang if lang in LANGUAGES else "en"
    return _current


def language() -> str:
    return _current


def tr(text: str) -> str:
    if _current == "pl":
        from analizator.gui.i18n_pl import PL

        return PL.get(text, EN.get(text, text))
    return EN.get(text, text)


def choose(saved: str | None, system_lang: str) -> str:
    """saved setting ("en"/"pl"/"system"), then ANALIZATOR_LANG, then the system language code."""
    for value in (saved, os.environ.get("ANALIZATOR_LANG")):
        if value and value.lower()[:2] in LANGUAGES:
            return value.lower()[:2]
    return "pl" if system_lang.lower().startswith("pl") else "en"


def init(saved: str | None) -> str:
    """Set the language for this run and install Qt's own Polish strings (Next, Cancel, ...)."""
    from PySide6.QtCore import QLibraryInfo, QLocale, QTranslator
    from PySide6.QtWidgets import QApplication

    lang = set_language(choose(saved, QLocale.system().name()))
    app = QApplication.instance()
    if lang == "pl" and app is not None:
        qt = QTranslator(app)
        if qt.load("qtbase_pl", QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)):
            app.installTranslator(qt)
    return lang
