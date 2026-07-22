# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec — MEMIQ engine sidecar
=======================================

Packages the FastAPI bridge + engine + Volatility 3 into one standalone
executable so the desktop app can ship without a Python install.

Volatility is the hard part: it discovers plugins and loads OS symbol tables
at runtime by walking its own package directories. PyInstaller's static
analysis can't see those, so we:

  1. collect every submodule of volatility3 (so plugins import-resolve), and
  2. copy volatility3's data files — the framework tree and the bundled
     symbol archives — into the build as real files on disk.

Build from the project root with the venv active:
    pyinstaller memiq-engine.spec --noconfirm
Output: dist/memiq-engine/memiq-engine.exe  (a folder-style build; faster
start and far fewer AV false-positives than a single-file exe).
"""

from PyInstaller.utils.hooks import collect_submodules, collect_data_files

# --- Volatility: pull in all plugins and its on-disk data -------------------
# Every plugin is a submodule; collecting them makes the dynamic importer work.
vol_hidden = collect_submodules("volatility3")

# Framework code + symbol tables ship as data files, not importable modules.
vol_data = collect_data_files("volatility3", include_py_files=True)

# Other libraries the engine imports that PyInstaller may under-collect.
extra_hidden = [
    "yara_x",
    "pydantic",
    "pydantic_core",
    "capstone",
    "uvicorn",
    "uvicorn.logging",
    "uvicorn.loops.auto",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan.on",
    "fastapi",
    "engine.core.timeline",
    "engine.core.mitre",
    "engine.core.verdict",
    "engine.core.reporting",
    "engine.core.iocs",
]

a = Analysis(
    ["app/server/__main__.py"],
    pathex=["."],
    binaries=[],
    datas=vol_data,
    hiddenimports=vol_hidden + extra_hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "PyQt5", "PySide2", "IPython", "pytest"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="memiq-engine",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,           # UPX often trips antivirus; keep it off for a forensic tool
    console=False,       # no console window in the shipped build (clean UX)
    disable_windowed_traceback=False,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="memiq-engine",
)
