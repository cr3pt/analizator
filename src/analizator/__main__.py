# FILE: src/analizator/__main__.py
"""`python -m analizator` (the GUI runs every case-changing command this way)."""
import sys

from analizator.cli import main

sys.exit(main())
