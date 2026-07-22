"""
MEMIQ — Engine Orchestrator Verification
=========================================

Run from the project root:

    python verify_engine.py

Optionally point it at a real memory dump to exercise the full pipeline:

    python verify_engine.py path/to/dump.raw

Without a dump, it verifies the engine's structure, lifecycle guards, custody
recording, and failure handling. With a dump, it additionally runs real
questions end to end and prints the findings.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from engine.core.engine import MemiqEngine, EngineStatus
from engine.models.schema import CaseInfo, Confidence


_passed = 0
_failed = 0


def check(label: str, condition: bool, detail: str = "") -> None:
    global _passed, _failed
    if condition:
        _passed += 1
        print(f"  PASS  {label}")
    else:
        _failed += 1
        print(f"  FAIL  {label}" + (f"  — {detail}" if detail else ""))


def section(title: str) -> None:
    print(f"\n{title}")
    print("-" * len(title))


def _wrap(text: str, width: int = 70) -> list[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    if cur:
        lines.append(cur)
    return lines


def _case() -> CaseInfo:
    return CaseInfo(case_number="2026-0447", analyst="Tejasva")


# ---------------------------------------------------------------------------
# Structure and lifecycle — no dump needed
# ---------------------------------------------------------------------------

def test_lifecycle() -> None:
    section("1. Lifecycle guards")

    engine = MemiqEngine("/tmp/nonexistent_dump.raw", _case())

    check("engine constructs without a dump present", engine is not None)
    check("profile is None before load", engine.profile is None)

    f = engine.ask("Any injected process?")
    check("ask() before load returns a Finding (no crash)", f is not None)
    check("that Finding is Inconclusive", f.confidence == Confidence.INCONCLUSIVE)
    check("that Finding explains why", "load()" in f.answer)

    try:
        engine.load()
        check("load() on missing file raises FileNotFoundError", False,
              "no exception raised")
    except FileNotFoundError:
        check("load() on missing file raises FileNotFoundError", True)
    except Exception as exc:
        check("load() on missing file raises FileNotFoundError", False,
              f"raised {type(exc).__name__} instead")


def test_status() -> None:
    section("2. Status reporting")

    engine = MemiqEngine("/tmp/nonexistent_dump.raw", _case())
    s = engine.status()

    check("status() returns EngineStatus", isinstance(s, EngineStatus))
    check("reports dump not loaded", s.dump_loaded is False)
    check("reports zero findings initially", s.findings_count == 0)
    check("reports zero cached plugins", s.plugins_cached == 0)
    check("reports a model name", len(s.model_name) > 0, s.model_name)


def test_custody() -> None:
    section("3. Custody recording")

    engine = MemiqEngine("/tmp/nonexistent_dump.raw", _case())
    engine.ask("Any injected process?")

    check("custody ledger records the failed ask", len(engine.custody) >= 1)
    check("custody events are ordered", engine.custody.verify_order() is True)
    actions = [e.action for e in engine.custody.events]
    check("records an inconclusive finding event",
          "finding_inconclusive" in actions, str(actions))


def test_invalid_dump() -> None:
    section("4. Invalid dump handling")

    fake = Path(tempfile.gettempdir()) / "_memiq_engine_fake.raw"
    fake.write_bytes(b"\x00" * (1024 * 1024))  # 1 MB of zeros — not a real dump

    engine = None
    try:
        engine = MemiqEngine(str(fake), _case())
        profile = engine.load()

        check("load() succeeds structurally on a readable file", True)
        check("dump is hashed", len(profile.sha256) == 64)
        check("size is reported", profile.size_bytes == 1024 * 1024)
        check("custody records the load",
              any(e.action == "dump_loaded" for e in engine.custody.events))

        # Asking should degrade gracefully — plugins can't run on zeros.
        f = engine.ask("Any injected process?")
        check("ask() on invalid dump returns a Finding (no crash)", f is not None)
        check("that Finding is honest about failure",
              f.confidence == Confidence.INCONCLUSIVE, f.confidence.value)
        check("Finding still carries the dump hash",
              f.dump_sha256 == profile.sha256)

    except RuntimeError:
        # Volatility refusing to open a file of zeros is also correct behaviour.
        check("load() raises a clean RuntimeError on unusable image", True)
    finally:
        if engine is not None:
            engine.close()

    # The decisive lock test: once closed, the image must be deletable. On
    # Windows an open handle is an exclusive lock, so if close() didn't release
    # everything this will fail — which is exactly what we want to catch.
    try:
        fake.unlink()
        check("close() releases the file lock (image is deletable)", True)
    except PermissionError:
        check("close() releases the file lock (image is deletable)", False,
              "file still locked — a handle was left open")
        # Best effort cleanup so we don't litter temp.
        try:
            fake.unlink(missing_ok=True)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Full pipeline — only with a real dump
# ---------------------------------------------------------------------------

def test_real_dump(dump_path: str) -> None:
    section(f"5. Full pipeline on real dump")
    print(f"  Dump: {dump_path}")

    engine = MemiqEngine(dump_path, _case())

    print("\n  Loading and hashing (this takes a while for a large dump)…")
    profile = engine.load()
    check("dump loaded", engine.profile is not None)
    print(f"        File:  {profile.file_name} ({profile.size_human})")
    print(f"        Hash:  {profile.sha256[:16]}…")
    print(f"        OS:    (determined after first plugin runs)")

    status = engine.status()
    print(f"        Model: {status.model_name} "
          f"({'available' if status.model_available else 'not available — using rules'})")

    questions = [
        "Any hidden or injected malicious process?",
        "What network connections were active?",
        "Were there suspicious command lines?",
    ]

    real_results = 0
    for q in questions:
        print(f"\n  ── Q: {q}")
        finding = engine.ask(q)

        # A Finding is always returned — that alone proves nothing. What
        # matters is whether the plugins actually ran and produced evidence.
        produced_evidence = len(finding.evidence_raw) > 0
        if produced_evidence:
            real_results += 1

        check(f"  plugins produced real evidence", produced_evidence,
              "all plugins failed — see finding text below")

        print(f"     Plugins:    "
              f"{', '.join(p.split('.')[-2] for p in finding.plugins_used)}")
        print(f"     Confidence: {finding.confidence.value}")
        if finding.mitre_technique:
            print(f"     MITRE:      {finding.mitre_label()}")
        print(f"     Evidence:   {finding.evidence_hash[:16]}…")
        print("     Finding:")
        for line in _wrap(finding.answer.split("\n\n")[0], 66):
            print(f"       {line}")

    section("6. Post-investigation state")
    s = engine.status()

    # The decisive check: did this dump actually get analysed?
    check("at least one question produced real forensic evidence",
          real_results > 0,
          "no plugin ran successfully — the dump could not be read")
    check("OS was correctly identified",
          engine.profile is not None and engine.profile.detected_os is not None,
          f"detected: {engine.profile.detected_os if engine.profile else 'n/a'}")
    check("all findings recorded", s.findings_count == len(questions))
    check("plugins were cached", s.plugins_cached > 0, str(s.plugins_cached))
    check("custody ledger populated", len(engine.custody) > len(questions))
    check("custody order intact", engine.custody.verify_order() is True)

    print(f"\n  Custody trail ({len(engine.custody)} events):")
    for e in engine.custody.events:
        print(f"    [{e.action:22}] {e.detail[:52]}")

    # Release the image. A forensic tool must never keep a lock on evidence
    # after the examiner is done with it.
    engine.close()
    check("close() releases the image",
          any(e.action == "case_closed" for e in engine.custody.events))
    check("findings survive closing", len(engine.findings) == len(questions))


def main() -> int:
    print("=" * 62)
    print("MEMIQ — Engine Orchestrator Verification")
    print("=" * 62)

    test_lifecycle()
    test_status()
    test_custody()
    test_invalid_dump()

    dump_path = sys.argv[1] if len(sys.argv) > 1 else None
    if dump_path:
        if not Path(dump_path).is_file():
            print(f"\n  Dump not found: {dump_path}")
            return 1
        test_real_dump(dump_path)
    else:
        section("5. Full pipeline")
        print("  SKIP  No dump provided.")
        print("        To run the real pipeline:")
        print("          python verify_engine.py path\\to\\dump.raw")

    print("\n" + "=" * 62)
    print(f"RESULT:  {_passed} passed, {_failed} failed")
    print("=" * 62)

    if _failed == 0:
        print("\n✓ Engine orchestrator is solid. Phase 1 complete.")
        return 0
    print("\n✗ Some checks failed. Share the output and we'll fix it.")
    return 1


if __name__ == "__main__":
    sys.exit(main())