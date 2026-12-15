#!/usr/bin/env bash
# FILE: scripts/appimage/build.sh
# T-021d: Linux AppImage with its own Python 3.15 (python-build-standalone through uv) and extras.
# Usage: scripts/appimage/build.sh [out.AppImage] [extras]   (default: dist/analizator-<ver>-<arch>.AppImage, all)
# Needs: uv, curl, network to GitHub releases (python-build-standalone, appimagetool + its runtime).
# The AppImage runs `python -I -m analizator`: isolated mode, so PYTHONPATH/PYTHONHOME and the user's
# site-packages of the host never reach the tool; the sandboxed worker uses the same bundled Python.
set -euo pipefail
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
ARCH="$(uname -m)"
VER="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$SRC/src/analizator/__init__.py")"
OUT="${1:-$SRC/dist/analizator-$VER-$ARCH.AppImage}"
EXTRAS="${2:-all}"
PYVER="${ANALIZATOR_APPIMAGE_PYTHON:-3.15}"
TOOL_URL="https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-$ARCH.AppImage"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/analizator-appimage.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
APPDIR="$WORK/AppDir"
mkdir -p "$APPDIR/usr" "$(dirname "$OUT")"

# 1. Relocatable CPython (python-build-standalone), copied into the AppDir.
export UV_PYTHON_INSTALL_MIRROR="${UV_PYTHON_INSTALL_MIRROR:-https://github.com/astral-sh/python-build-standalone/releases/download}"
uv python install "$PYVER" --install-dir "$WORK/py" --no-bin >/dev/null
PYDIR="$(find "$WORK/py" -maxdepth 1 -type d -name "cpython-$PYVER*-linux-*" ! -type l | sort | tail -1)"
cp -a "$PYDIR" "$APPDIR/usr/python"
PY="$APPDIR/usr/python/bin/python3"
rm -f "$APPDIR"/usr/python/lib/python3*/EXTERNALLY-MANAGED

# 2. The wheel with its extras into that Python; no caches or tests left in the image.
uv build --quiet --wheel --out-dir "$WORK/dist" "$SRC"
WHEEL="$(ls "$WORK"/dist/analizator-*.whl)"
uv pip install --quiet --python "$PY" --no-cache "${WHEEL}[${EXTRAS}]"
find "$APPDIR/usr/python" -name __pycache__ -prune -exec rm -rf {} +
"$PY" -m compileall -q -j 0 "$APPDIR/usr/python/lib" >/dev/null || true

# 3. AppRun, desktop entry, icon.
cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
unset PYTHONHOME PYTHONPATH
exec "$HERE/usr/python/bin/python3" -I -m analizator "$@"
EOF
chmod +x "$APPDIR/AppRun"
cat > "$APPDIR/analizator.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=analizator
Comment=Read-only DFIR toolkit
Exec=analizator
Icon=analizator
Categories=Utility;
Terminal=false
X-AppImage-Version=$VER
EOF
"$PY" -I - "$APPDIR/analizator.png" <<'EOF'
import sys
from PIL import Image, ImageDraw
im = Image.new("RGBA", (256, 256), (30, 41, 59, 255))
d = ImageDraw.Draw(im)
d.ellipse((48, 48, 168, 168), outline=(96, 165, 250, 255), width=18)
d.line((150, 150, 212, 212), fill=(96, 165, 250, 255), width=22)
im.save(sys.argv[1])
EOF
cp "$APPDIR/analizator.png" "$APPDIR/.DirIcon"

# 4. appimagetool (run extracted, so FUSE is not needed on the build host).
curl -fsSL -o "$WORK/appimagetool" "$TOOL_URL"
chmod +x "$WORK/appimagetool"
ARCH="$ARCH" APPIMAGE_EXTRACT_AND_RUN=1 "$WORK/appimagetool" --no-appstream "$APPDIR" "$OUT" >"$WORK/tool.log" 2>&1 \
  || { cat "$WORK/tool.log"; exit 1; }
sha256sum "$OUT" | tee "$OUT.sha256"
