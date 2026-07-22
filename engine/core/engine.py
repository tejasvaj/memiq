"""
MEMIQ Engine — Orchestrator
============================

The public face of the engine. Everything else in `core/` is an internal
component; this is what the desktop application talks to.

It owns the investigation lifecycle:

    engine = MemiqEngine("/path/to/dump.raw", case)
    engine.load()                                  # hash, profile, prepare
    finding = engine.ask("Any injected process?")  # full pipeline, one call
    engine.findings                                # everything found so far
    engine.custody.events                          # the audit trail

One `ask()` call runs the complete chain: route the question to plugins,
execute them against the dump, interpret the raw output, hash the evidence,
record custody, and return a single Finding.

Design decisions
----------------
* Plugin results are cached per dump.
    Two questions often need the same plugin. Volatility is expensive, so a
    plugin runs at most once per investigation — later questions reuse the
    cached result instantly. This is evidentially sound: the same plugin on
    the same image always produces the same output.

* Many plugins, one Finding.
    A question may need several plugins. Rather than returning a pile of
    fragments, the engine merges them into one coherent Finding, led by the
    plugin that produced the most significant result.

* Never raises for ordinary problems.
    A failed plugin, an unreadable dump, a missing model — all come back as a
    Finding that explains the situation. An investigation must degrade, never
    crash.

* Plugin budget per question.
    The router deliberately over-includes plugins when unsure. The engine caps
    how many actually run, so one question can't turn into a ten-minute wait.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from ..models.schema import CaseInfo, Confidence, DumpProfile, Finding
from . import plugins as plugin_registry
from .evidence import CustodyLedger, hash_file, hash_text
from .interpreter import DEFAULT_MODEL, Interpretation, interpret, is_model_available
from .router import route
from .runner import PluginResult, VolatilityRunner


# How many plugins we're willing to run for a single question. The router ranks
# them by relevance, so the top few carry almost all the signal; running the
# long tail costs minutes and adds little.
_PLUGIN_BUDGET = 3

# Ranking used when merging several plugin readings into one Finding. A reading
# that established a technique with high confidence should lead the answer, not
# an incidental one.
_CONFIDENCE_RANK = {
    Confidence.HIGH: 3,
    Confidence.MEDIUM: 2,
    Confidence.LOW: 1,
    Confidence.INCONCLUSIVE: 0,
}


def _plugin_label(plugin_key: str) -> str:
    """
    A human label for a plugin, robust to Volatility's plugin aliasing.

    Volatility exposes some plugins under more than one key (e.g. malfind is
    reachable as both `windows.malfind.Malfind` and its newer
    `windows.malware.malfind.Malfind` name). A run can come back tagged with
    either. Looking the key up directly in our registry therefore risks a
    KeyError, so we try the registry first and fall back to a title-cased short
    name — which always works and reads fine in a report.
    """
    try:
        return plugin_registry.get(plugin_key).label
    except KeyError:
        return plugin_registry.short_name(plugin_key).title()


@dataclass
class EngineStatus:
    """A snapshot of engine state, for the UI to display in its header."""
    dump_loaded: bool
    dump_profile: Optional[DumpProfile]
    model_available: bool
    model_name: str
    findings_count: int
    plugins_cached: int


class MemiqEngine:
    """
    Orchestrates a single memory forensics investigation.

    One engine instance == one dump == one case. Create it, load the dump,
    then ask questions.
    """

    def __init__(
        self,
        dump_path: str,
        case: CaseInfo,
        *,
        use_model: bool = True,
        model: str = DEFAULT_MODEL,
    ) -> None:
        self.dump_path = dump_path
        self.case = case
        self.use_model = use_model
        self.model = model

        self.custody = CustodyLedger()
        self.findings: list[Finding] = []

        self._profile: Optional[DumpProfile] = None
        self._runner: Optional[VolatilityRunner] = None
        self._plugin_cache: dict[str, PluginResult] = {}
        self._loaded = False

    # -- Lifecycle -----------------------------------------------------------

    def load(self, *, progress_callback: Optional[Callable] = None) -> DumpProfile:
        """
        Open the dump and get the investigation ready.

        Hashes the file (the anchor of the whole chain of custody), builds the
        dump profile, and prepares the Volatility runner. This is the slow step
        — a multi-gigabyte dump takes time to hash and profile.

        Raises FileNotFoundError if the dump isn't there, and RuntimeError if
        Volatility can't open it. Those are the only two conditions worth
        stopping for; everything after this point degrades gracefully instead.
        """
        path = Path(self.dump_path)
        if not path.is_file():
            raise FileNotFoundError(f"Memory dump not found: {self.dump_path}")

        self.custody.record(
            "case_opened",
            f"Case {self.case.case_number} opened by {self.case.analyst}",
        )

        # Hash first, before anything else touches the file. This is the
        # evidentiary anchor: every finding references this hash.
        digest = hash_file(self.dump_path)
        size = path.stat().st_size

        self._runner = VolatilityRunner(self.dump_path)
        try:
            self._runner.prepare(progress_callback=progress_callback)
        except Exception as exc:
            self.custody.record(
                "dump_load_failed", f"Volatility could not open the image: {exc}"
            )
            raise RuntimeError(
                f"Could not open memory image. It may be corrupt or in an "
                f"unsupported format. ({exc})"
            ) from exc

        self._profile = DumpProfile(
            file_path=str(path.resolve()),
            file_name=path.name,
            size_bytes=size,
            sha256=digest,
            detected_os=self._runner.detected_os,
        )
        self._loaded = True

        self.custody.record(
            "dump_loaded",
            f"Loaded {path.name} ({self._profile.size_human}), "
            f"OS: {self._profile.detected_os or 'undetermined'}",
            hash_ref=digest,
        )
        return self._profile

    @property
    def profile(self) -> Optional[DumpProfile]:
        """The loaded dump's profile, or None before load()."""
        return self._profile

    def status(self) -> EngineStatus:
        """Current engine state — what the UI needs to render its header."""
        return EngineStatus(
            dump_loaded=self._loaded,
            dump_profile=self._profile,
            model_available=is_model_available(self.model) if self.use_model else False,
            model_name=self.model,
            findings_count=len(self.findings),
            plugins_cached=len(self._plugin_cache),
        )

    def close(self) -> None:
        """
        Close the investigation and release the memory image.

        Findings and the custody ledger are deliberately kept — they are the
        product of the investigation and outlive the file handle. What is
        released is the lock on the evidence itself, so the analyst can move
        the dump, archive it, or eject the drive it came from.

        The engine records this as a custody event, because when an examiner
        stopped working with an image is part of the audit trail.

        Safe to call more than once.
        """
        if self._runner is not None:
            self._runner.close()
            self._runner = None

        if self._loaded:
            self.custody.record(
                "case_closed",
                f"Released {self._profile.file_name if self._profile else 'image'} — "
                f"{len(self.findings)} finding(s) recorded",
            )
        self._loaded = False

    def __enter__(self) -> "MemiqEngine":
        """Support `with MemiqEngine(path, case) as engine:`."""
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        """Always release the image, even if the caller raised."""
        self.close()

    # -- The main operation --------------------------------------------------

    def ask(
        self,
        question: str,
        *,
        budget: int = _PLUGIN_BUDGET,
        progress_callback: Optional[Callable] = None,
    ) -> Finding:
        """
        Answer one investigative question. The complete pipeline in one call.

        Routes the question to plugins, runs them (or reuses cached results),
        interprets the output, hashes the evidence, records custody, and
        returns a Finding.

        Always returns a Finding — never raises. If nothing can be determined,
        the Finding says so honestly rather than failing silently.
        """
        if not self._loaded or self._runner is None or self._profile is None:
            return self._failure_finding(
                question,
                "No memory dump is loaded. Call load() before asking questions.",
            )

        # 1. Which plugins answer this?
        routing = route(question)
        selected = routing.plugin_keys[:budget]
        self.custody.record(
            "question_routed",
            f"'{question}' → "
            f"{', '.join(plugin_registry.short_name(k) for k in selected)} "
            f"({routing.method})",
        )

        # 2. Run them (cache-aware).
        results = [self._run_cached(key, progress_callback) for key in selected]

        successful = [r for r in results if r.ok]
        if not successful:
            reasons = "; ".join(
                f"{plugin_registry.short_name(r.plugin_key)}: {r.error}" for r in results
            )
            return self._failure_finding(
                question,
                f"No plugin could produce a result for this question. {reasons}",
                plugins_used=selected,
            )

        # 3. Interpret each successful result.
        readings: list[tuple[PluginResult, Interpretation]] = []
        for result in successful:
            reading = interpret(
                question=question,
                plugin_key=result.plugin_key,
                rows=result.rows,
                rendered_text=result.rendered_text,
                use_model=self.use_model,
                model=self.model,
            )
            readings.append((result, reading))

        # 4. Merge into one Finding, led by the most significant reading.
        finding = self._merge(question, readings)
        self.findings.append(finding)

        self.custody.record(
            "finding_created",
            f"{finding.confidence.value} confidence"
            + (f", {finding.mitre_label()}" if finding.mitre_technique else ""),
            hash_ref=finding.evidence_hash,
        )
        return finding

    # -- Internals -----------------------------------------------------------

    def _run_cached(
        self, plugin_key: str, progress_callback: Optional[Callable]
    ) -> PluginResult:
        """
        Run a plugin, or return its cached result if it has already run.

        Volatility work is expensive and deterministic for a given dump, so
        caching is both a large speed win and evidentially sound.
        """
        cached = self._plugin_cache.get(plugin_key)
        if cached is not None:
            self.custody.record(
                "plugin_cached",
                f"Reused cached result for {plugin_registry.short_name(plugin_key)}",
            )
            return cached

        assert self._runner is not None  # guaranteed by ask()
        result = self._runner.run_plugin(
            plugin_key, progress_callback=progress_callback
        )
        self._plugin_cache[plugin_key] = result

        # The runner determines the OS once its first plugin succeeds. Backfill
        # it into the profile so status() and reports show the real OS rather
        # than the "undetermined" placeholder captured at load time.
        if (
            self._profile is not None
            and self._profile.detected_os is None
            and self._runner.detected_os is not None
        ):
            self._profile.detected_os = self._runner.detected_os

        if result.ok:
            self.custody.record(
                "plugin_run",
                f"Ran {plugin_registry.short_name(plugin_key)} — {result.row_count} rows in "
                f"{result.duration_s}s"
                + (" (output truncated)" if result.truncated else ""),
            )
        else:
            self.custody.record(
                "plugin_failed",
                f"{plugin_registry.short_name(plugin_key)} could not run: {result.error}",
            )
        return result

    def _merge(
        self,
        question: str,
        readings: list[tuple[PluginResult, Interpretation]],
    ) -> Finding:
        """
        Combine several plugin readings into a single Finding.

        The lead reading is the one with the strongest evidential weight —
        highest confidence, preferring one that established a technique. Its
        prose becomes the answer. Supporting readings are appended briefly so
        nothing is lost, and all raw output is concatenated for the record.
        """
        def weight(pair: tuple[PluginResult, Interpretation]) -> tuple[int, int]:
            _, reading = pair
            return (
                _CONFIDENCE_RANK.get(reading.confidence, 0),
                1 if reading.mitre_id else 0,
            )

        ordered = sorted(readings, key=weight, reverse=True)
        lead_result, lead_reading = ordered[0]

        answer = lead_reading.answer
        supporting = ordered[1:]
        if supporting:
            extras = []
            for result, reading in supporting:
                label = _plugin_label(result.plugin_key)
                extras.append(f"{label}: {reading.answer}")
            answer += "\n\nSupporting checks — " + " ".join(extras)

        # All raw output goes into the evidence record, clearly delimited so a
        # reviewer can see exactly which plugin produced what.
        evidence_parts = [
            f"===== {result.plugin_key} "
            f"({result.row_count} rows, {result.duration_s}s) =====\n"
            f"{result.rendered_text}"
            for result, _ in ordered
        ]
        evidence_raw = "\n\n".join(evidence_parts)

        assert self._profile is not None
        return Finding(
            question=question,
            plugins_used=[r.plugin_key for r, _ in ordered],
            answer=answer,
            evidence_raw=evidence_raw,
            mitre_technique=lead_reading.mitre_id,
            mitre_name=lead_reading.mitre_name,
            confidence=lead_reading.confidence,
            dump_sha256=self._profile.sha256,
            evidence_hash=hash_text(evidence_raw),
        )

    def _failure_finding(
        self,
        question: str,
        reason: str,
        *,
        plugins_used: Optional[list[str]] = None,
    ) -> Finding:
        """
        Build a Finding that honestly reports why nothing could be determined.

        A forensic tool that silently returns nothing is worse than one that
        explains itself. These are recorded like any other finding, so the
        audit trail stays complete.
        """
        dump_hash = self._profile.sha256 if self._profile else ""
        finding = Finding(
            question=question,
            plugins_used=plugins_used or [],
            answer=reason,
            evidence_raw="",
            confidence=Confidence.INCONCLUSIVE,
            dump_sha256=dump_hash,
            evidence_hash=hash_text(""),
        )
        self.findings.append(finding)
        self.custody.record("finding_inconclusive", reason)
        return finding
