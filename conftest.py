"""
Pytest configuration hook.

Its only job is to guarantee the project root (the folder containing the
`engine` package) is on Python's import path when the tests run. Placing this
file at the project root is enough for pytest to pick it up automatically, and
adding the root to sys.path lets `from engine.core... import ...` resolve no
matter where pytest is invoked from.
"""

import sys
from pathlib import Path

# The directory this file lives in is the project root.
_PROJECT_ROOT = Path(__file__).resolve().parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))
