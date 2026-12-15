# FILE: tests/test_appimage.py
"""T-021d: AppImage build script. The full build (300 MB, network) runs by hand:
scripts/appimage/build.sh out.AppImage && scripts/appimage/smoke.sh out.AppImage.
Set ANALIZATOR_APPIMAGE=<file> to run the smoke test against a built image here."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts" / "appimage"


@pytest.mark.parametrize("name", ["build.sh", "smoke.sh"])
def test_scripts_parse(name):
    subprocess.run(["bash", "-n", str(SCRIPTS / name)], check=True)


def test_apprun_is_isolated():
    text = (SCRIPTS / "build.sh").read_text()
    apprun = text.split("cat > \"$APPDIR/AppRun\" <<'EOF'", 1)[1].split("\nEOF", 1)[0]
    assert '-I -m analizator "$@"' in apprun and "unset PYTHONHOME PYTHONPATH" in apprun
    assert "EXTERNALLY-MANAGED" in text and "--no-cache" in text


@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get("ANALIZATOR_APPIMAGE") or shutil.which("mke2fs") is None,
                    reason="no built AppImage (ANALIZATOR_APPIMAGE) or mke2fs")
def test_built_appimage_scans_ext4():
    subprocess.run(["bash", str(SCRIPTS / "smoke.sh"), os.environ["ANALIZATOR_APPIMAGE"]], check=True)
