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
    "CASE_VAULT_SETUP": ("In Disk Utility, create a blank APFS sparse bundle and choose AES‑256. "
                         "Open the image in Finder, then select the mounted volume above. "
                         "Enter the passphrase only in macOS and do not save it in Keychain if you require manual unlock. "
                         "Existing evidence and files written elsewhere are not protected by this image."),
    "CASE_VAULT_SETUP_WINDOWS": ("In Windows, unlock an already fully encrypted NTFS BitLocker drive. "
                                 "Select its drive root, for example E:\\, not a folder or container file. "
                                 "Windows may request administrator consent for the read-only status check. "
                                 "Do not run Analizator as administrator."),
    "OPEN_container": "Opening container",
    "OPEN_volume": "Checking volume",
    "OPEN_metadata": "Reading BitLocker metadata",
    "OPEN_unlock": "Unlocking BitLocker",
    "OPEN_filesystem": "Opening filesystem or snapshots",
    "OPEN_root": "Reading root directory",
    "PREVIEW_ONLY": "Quick preview outside the case (read-only)",
    "PREVIEW_NOTICE": "No case, audit log, full image hash, scan or index will be created.",
    "PREVIEW_HASH": "Adding an image to a case reads the whole disk to compute its hash, even with scanning off.",
    "EWF_NEXT_HINT": "The last opened E01 segment indicates another file. Check the acquisition log for the segment list.",
    "EWF_DONE_HINT": "Found the E01 end marker (done). Read failed. Check acquisition range and image integrity.",
    "EWF_READ_HINT": "Image read failed. Verify the complete E01/Ex01 set. This does not establish a wrong key.",
    "STATIC_HINT": "Double-click for preview. Static analysis checks a selected file up to 32 MiB. "
                   "Review indicators and tool errors. No matches do not establish safety.",
    "DETECTION_HINT": "Case-wide ClamAV and known-bad hash matches. Verify the source. "
                      "The same path on the current volume may refer to a different file.",
    "CASE_KEYS_REMEMBER": "Save this verified BitLocker recovery key in an encrypted file in this case? Unlock the file with a separate password when you reopen the case.",
    "CASE_KEYS_FORGET": "Remove the saved recovery key for this volume from the encrypted case key file? The open view will stay unlocked for this session.",
    "BADCLUS_LOGICAL_SIZE": "This NTFS system stream spans the logical volume. Its size does not measure bad clusters or errors reading the image.",
    "CORRELATION_NOTE": "A shared value is a lead. Check the host, time and sources across the case.",
    "DEEP_SEARCH_NEEDS_STANDARD": "Complete the standard scan of this volume, including the deferred known-file pass if applicable, before starting DEEP SEARCH.",
    "SHA256_HISTORY_INTEGRITY": "SHA-256 integrity error for {path}: the file is marked hashed, but the saved digest is missing, invalid or inconsistent. Nothing was copied.",
    "NSRL_KNOWN_OFFER": "Scan the known files now? You can also start this stage later from the Scan menu.",
    "NSRL_KNOWN_NEEDS_FIRST": "Finish the unrecognized-file pass for this volume before scanning known files.",
    "NSRL_REVIEW_LLM": "Results from the unrecognized file pass are saved. Open the local LLM assistant before scanning recognized files? Nothing is sent without consent in the assistant.",
    "DEEP_SEARCH_CONFIRM": "Look for relocated browser histories, renamed Windows event logs and registry copies? "
                           "This analyses matching file formats without repeating the standard scan.",
    "RESCAN_CONFIRM": "Scan {path} from the beginning? This resets saved progress for these settings. "
                      "Previous results remain. Exact repeats with a verified source and finding identity are not added again.",
    "CORRELATE_HINT": "Open the disk image and partition of the same system in Files, then link the memory dump "
                      "with them.",
    "UNPACK_CONFIRM": "{name} is a {fmt} archive, not a disk image.\n\nUnpack it into {folder}? "
                      "Nothing is overwritten; a manifest with hashes is written in the output folder.",
    "UNPACK_CONFIRM_WINDOWS": "{name} is a {fmt} archive, not a disk image.\n\n"
                              "Choose a local NTFS folder for the files and manifest. Continue?",
    "SCAN_WITHOUT_CLAMAV": "ClamAV could not start. After OK the scan will continue without ClamAV.",
    "UNPACK_RETRY_DESTINATION": "This folder cannot be used. Choose an accessible local NTFS folder "
                                "without links, outside the application and Python directories. Choose another?",
    "MEMORY_DETECTED": "{name} is a memory dump ({fmt}), not a disk image. It goes to the Memory tab: "
                       "memory scan runs in the background.",
    "MEMORY_NO_CASE": "{name} is a memory dump ({fmt}), not a disk image. Memory dumps are analysed in a "
                      "case: open or create one, then use Analysis > Memory dump... (Ctrl+M).",
    "MEMORY_ASK": "{name} has no partition table or file system that analizator recognises.\n\n"
                  "Is it a memory dump (RAM)? Analyse it in the Memory tab?",
    "NO_FILESYSTEM": "No file system was recognised in {name}. analizator reads APFS, HFS+, NTFS, ext2/3/4, "
                     "FAT and exFAT, with or without a partition table; choose another partition if the "
                     "image has several. A memory dump (RAM) goes in with Analysis > Memory dump... "
                     "(Ctrl+M).\n\nDetails: {detail}",
    "WIZARD_MEMORY_HINT": "Optional: a RAM dump of the same system. It is scanned after the disk and "
                          "linked with it (memory correlate).",
    "ARCHIVE_DETECTED": "{fmt} archive: press Unpack... to extract the image",
    "EVIDENCE_LOCATION_HINT": "Only check paths in a trusted case. A path being present does not verify "
                              "its contents or all segments. No replacement is found or linked by name.",
    "START_HINT": "Open evidence... walks through every step: a new or existing case, the disk image or "
                  "device, encryption, partition and scan. You can also open a case you already have, "
                  "or browse an image without recording anything.",
    "READ_ONLY_NOTE": "Evidence is only read: images are decoded in a sandboxed worker and never mounted, "
                      "run or opened by another application.",
    "ABOUT": "analizator: read-only digital forensics (DFIR).\nEvidence is parsed in a sandboxed worker, "
             "never mounted or executed. Every change to a case is recorded in its audit log.",
    "STATUS_READONLY": "Read-only \u00b7 sandboxed",
    "DATE_FILTER_HINT": "15.12.2026, 15.12.2026 14:30 or 2026-12-15: a date in the selected time zone. "
                        "48h, 2d, 1d12h, 30min, 1w: that long before the reference time (+48h: after it). "
                        "image: the reference time itself (by default the image acquisition).",
    "RULES_HINT": "YARA and Sigma rules, the MITRE ATT&CK catalogue, NSRL hash databases and ClamAV signatures "
                  "(fetched by the host's freshclam). Updating is the only "
                  "action that uses the network; analysis reads only the local copy, checked against its manifest "
                  "(SHA-256). YARA rules are compiled and ClamAV signatures loaded by the sandboxed worker.",
    "LLM_HINT": "A local language model (Ollama, llama.cpp, LM Studio) gets only records from the case "
                "database, never evidence bytes, and only over localhost. The answer is a lead, not "
                "evidence: check every statement against the cited records.",
    "LLM_BANNER": "Generated by a local LLM ({model}). This is a lead, not evidence: verify every "
                  "statement against the cited records.",
    "LLM_REPORT_QUESTION": "Add the LLM assistant answers to the report? They are marked as generated "
                           "text, not evidence.",
    "LLM_SETTINGS_HINT": "Your own model server on this computer (Splash, Ollama, LM Studio, "
                         "llama.cpp or any OpenAI-compatible one). Only localhost addresses are "
                         "accepted; case data never leaves this machine.",
    "NSRL_WARNING": "NSRL means a download of several GB and an import that can take hours; it needs tens of GB "
                    "of free space. Continue?",
    "KNOWN_HINT": "Hides, in Files and in the filesystem events of the Timeline, files that a scan with a hash "
                  "database (e.g. NSRL) found only on known-good lists. Their artifacts stay visible.",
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
