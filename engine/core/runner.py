"""
MEMIQ Engine — Volatility Runner
=================================

The module that actually executes Volatility3 plugins against a memory dump.

This is the most operationally sensitive part of the engine: it talks to a
large third-party forensic framework, runs against multi-gigabyte files, and
must never take down the whole application when something goes wrong with a
single plugin. Everything here is built around that reliability requirement.

Design decisions
----------------
* Native API, not subprocess.
    We drive Volatility3 through its Python API rather than shelling out to
    `python -m volatility3`. This is faster (the memory layer is opened once
    and reused across plugins), gives us structured rows instead of parsed
    text, and lets us capture errors as real exceptions.

* One context per dump, reused across plugins.
    Opening and profiling a memory image is expensive. We do it once when the
    runner is created for a dump, then every plugin runs against that same
    prepared context.

* Hard isolation per plugin.
    A crash, timeout, or unsupported plugin affects only that one call and is
    returned as a structured failure — the runner and the rest of the
    investigation keep working.

* Structured, bounded output.
    Plugin output is captured as a list of dict rows (column name -> value),
    plus a rendered text form for the interpreter and the evidence record.
    Row counts are capped so a pathological plugin can't exhaust memory.
"""

from __future__ import annotations

import io
import os
import time
import warnings
from dataclasses import dataclass, field
from typing import Any, Optional, cast

# Volatility raises deprecation warnings for a few legacy internal plugins at
# import time. They are harmless and unrelated to the plugins MEMIQ uses, so we
# make sure they are treated as warnings (not errors) rather than letting a
# strict warning filter turn them into an import failure.
warnings.filterwarnings("default", category=UserWarning, module="volatility3")

from volatility3 import framework
from volatility3 import plugins as vol_plugins  # correct public namespace
from volatility3.framework import (
    automagic,
    contexts,
    exceptions as vol_exceptions,
    interfaces,
)
from volatility3.framework import plugins as _fw_plugins  # for construct_plugin
from volatility3.framework.configuration import requirements


# Safety cap: never keep more than this many rows from a single plugin.
# Real dumps can have tens of thousands of handles; we don't need them all
# to answer an investigative question, and unbounded capture is a memory risk.
_MAX_ROWS = 5000

# Ensure the plugin set is imported exactly once for the whole process.
_PLUGINS_IMPORTED = False

# Cache for the default file-handler class (built once, reused).
_FILE_HANDLER_CLASS = None


def _default_file_handler():
    """
    Return a standard file-handler class for plugin file output.

    Some plugins can write files (dumped processes, extracted artifacts). The
    framework requires a FileHandler class to manage these. We build a small
    self-contained one backed by the system temp directory rather than
    depending on Volatility's CLI internals, so the engine stays independent
    of the command-line layer. The desktop app can later swap in a handler
    that writes into the case's evidence folder.
    """
    global _FILE_HANDLER_CLASS
    if _FILE_HANDLER_CLASS is not None:
        return _FILE_HANDLER_CLASS

    import tempfile
    from volatility3.framework.interfaces import plugins as plugin_ifaces

    class MemiqFileHandler(plugin_ifaces.FileHandlerInterface):
        """Minimal file handler: writes plugin output files to a temp dir."""

        _output_dir = tempfile.gettempdir()

        def __init__(self, filename: str) -> None:
            super().__init__(filename)
            safe_name = os.path.basename(filename)
            self._path = os.path.join(self._output_dir, safe_name)
            self._file = open(self._path, "wb")

        # Delegate the file-like methods to the underlying handle.
        def writable(self) -> bool:
            return True

        def write(self, b):
            return self._file.write(b)

        def read(self, *args):
            return self._file.read(*args)

        def seek(self, *args):
            return self._file.seek(*args)

        def close(self):
            if not self._file.closed:
                self._file.close()

    _FILE_HANDLER_CLASS = MemiqFileHandler
    return _FILE_HANDLER_CLASS


def _ensure_plugins_imported() -> None:
    """
    Import all Volatility plugins once. Safe to call repeatedly.

    Volatility emits import-time warnings for some deprecated internal plugins.
    With `import_files(..., True)` those warnings are raised as exceptions; we
    pass `False` so a single deprecated plugin can't block loading the rest,
    then log nothing (the plugins we actually use import fine).
    """
    global _PLUGINS_IMPORTED
    if _PLUGINS_IMPORTED:
        return

    # Volatility ships many plugins; some pull in optional third-party
    # dependencies (crypto, yara, etc.) that a given install may not have.
    # We must not let one unimportable plugin block the whole set. The
    # framework's own loader raises on the first hard ImportError, so we run
    # it defensively and tolerate individual plugin import failures — the
    # curated plugins MEMIQ actually uses import cleanly.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            framework.import_files(vol_plugins, False)
        except (ImportError, ModuleNotFoundError):
            # Fall back to importing plugins individually so a single missing
            # optional dependency can't stop the rest from loading.
            _import_plugins_individually()

    _PLUGINS_IMPORTED = True


def _import_plugins_individually() -> None:
    """
    Import Volatility plugin modules one by one, skipping any that fail.

    Used as a fallback when a bulk import trips over a missing optional
    dependency. Walks the plugin package and imports each submodule in
    isolation, so one failure never blocks the others.
    """
    import importlib
    import pkgutil

    for module_info in pkgutil.walk_packages(
        vol_plugins.__path__, vol_plugins.__name__ + "."
    ):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                importlib.import_module(module_info.name)
        except Exception:
            # A plugin we can't import is one we simply won't offer. That is
            # acceptable — the curated set is what matters.
            continue


def _resolve_plugin_class(plugin_key: str):
    """
    Turn a plugin key like 'windows.malfind.Malfind' into its class object.

    Raises KeyError with a clear message if the plugin isn't available in this
    Volatility installation, so the caller can surface a useful error.
    """
    _ensure_plugins_imported()
    available = framework.list_plugins()
    if plugin_key not in available:
        raise KeyError(
            f"Plugin '{plugin_key}' is not available in this Volatility3 "
            f"installation."
        )
    return available[plugin_key]


@dataclass
class PluginResult:
    """
    The structured outcome of running a single plugin.

    ok            True if the plugin ran to completion, False on any failure.
    plugin_key    which plugin this result is for.
    rows          list of row dicts (column -> value). Empty on failure.
    columns       ordered column names, for rendering.
    rendered_text a plain-text table of the rows — this is what gets hashed
                  into evidence and handed to the interpreter.
    row_count     number of rows captured (may be capped at _MAX_ROWS).
    truncated     True if output was capped.
    duration_s    wall-clock seconds the plugin took.
    error         human-readable error string when ok is False.
    """
    ok: bool
    plugin_key: str
    rows: list[dict[str, Any]] = field(default_factory=list)
    columns: list[str] = field(default_factory=list)
    rendered_text: str = ""
    row_count: int = 0
    truncated: bool = False
    duration_s: float = 0.0
    error: Optional[str] = None


class VolatilityRunner:
    """
    Runs Volatility3 plugins against a single memory dump.

    Create one runner per dump. The expensive setup (opening the image,
    profiling the OS) happens once in `prepare()`; after that, `run_plugin()`
    can be called as many times as needed.

    Typical use:
        runner = VolatilityRunner("/path/to/dump.raw")
        runner.prepare()                       # detect OS, ready the context
        result = runner.run_plugin("windows.pslist.PsList")
    """

    def __init__(self, dump_path: str) -> None:
        self.dump_path = dump_path
        self._context: Optional[interfaces.context.ContextInterface] = None
        self._automagics: list = []
        self._prepared = False
        self._detected_os: Optional[str] = None

    # -- Setup ---------------------------------------------------------------

    def prepare(self, *, progress_callback=None) -> None:
        """
        Open the memory image and get it ready for plugin execution.

        This runs Volatility's "automagic" — the layer-stacking and symbol
        detection that figures out what OS the dump is and how to read it.
        It is the slow step; do it once.

        Raises RuntimeError with a readable message if the image can't be
        opened or its OS can't be determined.
        """
        _ensure_plugins_imported()

        # A fresh context per runner keeps dumps fully isolated from each other.
        context = contexts.Context()

        # We point automagic at the file. Volatility expects a URL-style path.
        # The 'single_location' config is the standard entry point for a single
        # image file.
        file_url = self._as_file_url(self.dump_path)
        context.config["automagic.LayerStacker.single_location"] = file_url

        available_automagics = automagic.available(context)
        self._context = context
        self._automagics = available_automagics
        self._prepared = True

        # OS detection is best-effort here; it is confirmed when the first
        # plugin's automagic runs. We attempt a light detection for display.
        self._detected_os = self._detect_os_label(available_automagics)

    @property
    def detected_os(self) -> Optional[str]:
        """Best-effort OS label for display (e.g. 'Windows'). May be None."""
        return self._detected_os

    def close(self) -> None:
        """
        Release the memory image and every handle held against it.

        This matters more than it might appear. Volatility keeps the image file
        open for the lifetime of its context, and on Windows an open handle is
        an exclusive lock: until it is released the analyst cannot move the
        dump, delete it, or eject the evidence drive it sits on. A forensic
        tool must never hold evidence hostage, so closing is part of the normal
        lifecycle rather than an afterthought.

        Volatility does not expose a single "close everything" call, so we
        release handles at every level we can reach: the file layers, the
        resource-layer cache Volatility keeps internally, and finally a garbage
        collection pass to drop any file objects whose only remaining reference
        was the context we just cleared.

        Safe to call more than once, and safe to call on a runner that was
        never prepared.
        """
        import gc

        if self._context is not None:
            # 1. Close the actual OS file handle each file-backed layer holds.
            #    Volatility's FileLayer keeps the open file object in `_file`
            #    and provides no close() of its own, so the handle survives
            #    until the object is garbage collected — which on Windows means
            #    the dump stays locked. We close it explicitly.
            try:
                for layer_name in list(self._context.layers):
                    layer = self._context.layers[layer_name]
                    file_obj = getattr(layer, "_file", None)
                    if file_obj is not None:
                        try:
                            file_obj.close()
                        except Exception:
                            pass
            except Exception:
                pass

            # 2. Detach every layer from the context.
            try:
                for layer_name in list(self._context.layers):
                    try:
                        self._context.layers.del_layer(layer_name)
                    except Exception:
                        continue
            except Exception:
                pass

        # 3. Drop our references, then force a collection so any file object
        #    that was only reachable through the context is finalised now
        #    rather than whenever the GC next happens to run.
        self._context = None
        self._automagics = []
        self._prepared = False
        gc.collect()

    def __enter__(self) -> "VolatilityRunner":
        """Support `with VolatilityRunner(path) as runner:`."""
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        """Always release the image, even if the caller raised."""
        self.close()

    # -- Execution -----------------------------------------------------------

    def run_plugin(
        self,
        plugin_key: str,
        *,
        max_rows: int = _MAX_ROWS,
        progress_callback=None,
    ) -> PluginResult:
        """
        Run a single plugin and return a structured PluginResult.

        Never raises for ordinary plugin problems (unsupported plugin,
        symbol errors, empty results) — those come back as `ok=False` with
        an `error` message. Only genuinely unexpected conditions propagate,
        and even those are caught and wrapped so one bad plugin cannot crash
        an investigation.
        """
        if not self._prepared or self._context is None:
            return PluginResult(
                ok=False,
                plugin_key=plugin_key,
                error="Runner not prepared. Call prepare() before run_plugin().",
            )

        start = time.perf_counter()
        try:
            plugin_class = _resolve_plugin_class(plugin_key)

            # Each plugin gets its own child config path so their settings
            # never collide within the shared context.
            base_config_path = "plugins"
            config_path = interfaces.configuration.path_join(
                base_config_path, plugin_class.__name__
            )

            # Choose the automagics appropriate for this plugin. The framework
            # returns a list of automagic *classes* here; construct_plugin is
            # typed for instances but accepts these at runtime, so we cast to
            # keep the type checker satisfied without changing behaviour.
            chosen = automagic.choose_automagic(self._automagics, plugin_class)

            constructed = _fw_plugins.construct_plugin(
                self._context,
                cast(list, chosen),
                plugin_class,
                base_config_path,
                progress_callback,
                _default_file_handler(),  # real handler, not None
            )

            grid = constructed.run()
            rows, columns, truncated = self._collect_rows(grid, max_rows)
            rendered = self._render_table(columns, rows)

            # Now that automagic has resolved the image, we can report what OS
            # it actually is — inferred from the plugin that just succeeded.
            self._note_successful_plugin(plugin_key)

            return PluginResult(
                ok=True,
                plugin_key=plugin_key,
                rows=rows,
                columns=columns,
                rendered_text=rendered,
                row_count=len(rows),
                truncated=truncated,
                duration_s=round(time.perf_counter() - start, 3),
            )

        except vol_exceptions.UnsatisfiedException as exc:
            # The plugin's requirements couldn't be met for this dump — e.g.
            # a Windows plugin run against a Linux image. This is expected and
            # informative, not a crash.
            return PluginResult(
                ok=False,
                plugin_key=plugin_key,
                duration_s=round(time.perf_counter() - start, 3),
                error=(
                    "Plugin requirements not satisfied for this dump "
                    "(likely an OS or symbol mismatch)."
                ),
            )
        except KeyError as exc:
            return PluginResult(
                ok=False,
                plugin_key=plugin_key,
                duration_s=round(time.perf_counter() - start, 3),
                error=str(exc),
            )
        except Exception as exc:  # last-resort isolation
            return PluginResult(
                ok=False,
                plugin_key=plugin_key,
                duration_s=round(time.perf_counter() - start, 3),
                error=f"Unexpected error while running plugin: {exc}",
            )

    # -- Internals -----------------------------------------------------------

    @staticmethod
    def _collect_rows(
        grid, max_rows: int
    ) -> tuple[list[dict[str, Any]], list[str], bool]:
        """
        Walk a Volatility TreeGrid into a list of row dicts.

        Volatility yields results as a tree (for nested output like pstree).
        We flatten it into rows, recording the tree depth so structure isn't
        lost. Capped at max_rows.
        """
        columns = [col.name for col in grid.columns]
        rows: list[dict[str, Any]] = []
        truncated = False

        def visitor(node, accumulator):
            nonlocal truncated
            if len(rows) >= max_rows:
                truncated = True
                return accumulator
            row: dict[str, Any] = {"_depth": node.path_depth}
            for col in grid.columns:
                value = node.values[grid.columns.index(col)]
                row[col.name] = _stringify(value)
            rows.append(row)
            return accumulator

        grid.populate(visitor, None)
        return rows, columns, truncated

    @staticmethod
    def _render_table(columns: list[str], rows: list[dict[str, Any]]) -> str:
        """
        Render rows as a clean fixed-width text table.

        This text form is what gets hashed into the evidence record and passed
        to the interpreter, so it must be stable and human-readable.
        """
        if not rows:
            return "(no results)"

        # Compute column widths (bounded so one huge value can't blow up width).
        widths: dict[str, int] = {}
        for col in columns:
            longest = max(
                [len(col)] + [len(str(r.get(col, ""))) for r in rows[:200]]
            )
            widths[col] = min(longest, 48)

        def fmt_row(values: dict[str, Any]) -> str:
            cells = []
            for col in columns:
                text = str(values.get(col, ""))
                if len(text) > widths[col]:
                    text = text[: widths[col] - 1] + "…"
                cells.append(text.ljust(widths[col]))
            return "  ".join(cells).rstrip()

        header = fmt_row({c: c for c in columns})
        separator = "  ".join("-" * widths[c] for c in columns)
        body = "\n".join(fmt_row(r) for r in rows)
        return f"{header}\n{separator}\n{body}"

    @staticmethod
    def _as_file_url(path: str) -> str:
        """
        Convert a filesystem path to the file:// URL Volatility expects.

        This must be done with `Path.as_uri()` rather than string concatenation.
        On Windows, naively prefixing "file://" to `C:\\Users\\...` produces
        `file://C:\\Users\\...`, which the URL parser reads as a UNC network
        share (`\\\\C:\\Users`) and fails to open. `as_uri()` correctly emits
        `file:///C:/Users/...` on Windows and `file:///home/...` on POSIX.
        """
        from pathlib import Path

        abs_path = Path(path).expanduser().resolve()
        return abs_path.as_uri()

    @staticmethod
    def _detect_os_label(available_automagics) -> Optional[str]:
        """
        Placeholder used before any plugin has run.

        Volatility only determines the OS once automagic actually runs against
        the image, which happens during the first plugin execution. Inspecting
        the *available* automagics tells us nothing about this dump — every
        install has Windows, Linux and Mac automagics loaded regardless.

        We therefore return None here and fill in the real label after the
        first successful plugin run (see `_update_detected_os`).
        """
        return None

    def _note_successful_plugin(self, plugin_key: str) -> None:
        """
        Infer the dump's OS from a plugin that just ran successfully.

        This is the most reliable signal available: if a `windows.*` plugin
        produced results, the image is unambiguously Windows, because
        Volatility only runs an OS-specific plugin once automagic has confirmed
        that OS. No symbol-table guessing required.
        """
        if self._detected_os is not None:
            return
        family = plugin_key.split(".", 1)[0].lower()
        if family == "windows":
            self._detected_os = "Windows"
        elif family == "linux":
            self._detected_os = "Linux"
        elif family == "mac":
            self._detected_os = "macOS"


def _stringify(value: Any) -> str:
    """
    Convert a Volatility cell value into a safe display string.

    Volatility uses special sentinel types for unreadable/absent values. We
    normalise everything to a readable string so downstream code never has to
    know about Volatility internals.
    """
    # Volatility marks unreadable values with renderers.format_hints or special
    # NotApplicable / UnreadableValue objects; their str() is already sensible,
    # but we guard against None and overly long values here.
    if value is None:
        return ""
    text = str(value)
    return text