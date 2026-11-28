"""`analizator gui` entry point. Importing this module never imports Qt."""
import argparse


def cmd_gui(a: argparse.Namespace) -> int:
    try:
        from analizator.gui import app
    except ImportError as exc:
        raise RuntimeError("PySide6 is not installed (pip install PySide6)") from exc
    return int(app.run(a.image, a.case, a.tz))
