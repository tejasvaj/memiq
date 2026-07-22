"""
Packaged entry point for the MEMIQ engine sidecar.
==================================================

When frozen by PyInstaller, the app has no notion of "the project root on
sys.path", so relative imports like `engine.core...` can fail. This shim makes
the engine importable whether we're running from source (`python -m
app.server`) or from inside a PyInstaller bundle, then hands off to the bridge.
"""

from __future__ import annotations

import os
import sys


def _ensure_paths() -> None:
    """Put the project root (or the bundle's root) on sys.path."""
    if getattr(sys, "frozen", False):
        # PyInstaller extracts to sys._MEIPASS; that's where our code lives.
        base = getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    else:
        # Running from source: two levels up from app/server/ is the root.
        base = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    if base not in sys.path:
        sys.path.insert(0, base)


def main() -> None:
    _ensure_paths()
    from app.server.bridge import main as run_bridge
    run_bridge()


if __name__ == "__main__":
    main()
