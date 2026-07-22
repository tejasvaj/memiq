"""
MEMIQ — Interpreter Verification
=================================

Run from the project root:

    python verify_interpreter.py

Checks that the interpreter works in both of its modes:

  * Rule mode  — deterministic analysis. Must always pass, no model needed.
  * Model mode — local Ollama model writes the finding prose. Only tested if
                 Ollama is running and the model is pulled; skipped cleanly
                 otherwise (which is a valid configuration, not a failure).
"""

from __future__ import annotations

import sys

from engine.core.interpreter import (
    interpret,
    interpret_by_rules,
    is_model_available,
    DEFAULT_MODEL,
)
from engine.models.schema import Confidence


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


# ---------------------------------------------------------------------------
# Realistic sample plugin output, shaped like what Volatility actually returns.
# ---------------------------------------------------------------------------

MALFIND_ROWS = [
    {"PID": "1892", "Process": "svchost.exe", "Start VPN": "0x1a0000"},
    {"PID": "1892", "Process": "svchost.exe", "Start VPN": "0x2b0000"},
    {"PID": "3344", "Process": "notepad.exe", "Start VPN": "0x4c0000"},
]

MALFIND_TEXT = """PID   Process       Start VPN
----  ------------  ---------
1892  svchost.exe   0x1a0000
1892  svchost.exe   0x2b0000
3344  notepad.exe   0x4c0000"""

CMDLINE_ROWS = [
    {"PID": "2201", "Process": "powershell.exe",
     "Args": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0AVwBl"},
    {"PID": "1100", "Process": "explorer.exe",
     "Args": "C:\\Windows\\explorer.exe"},
]

CMDLINE_TEXT = """PID   Process         Args
----  --------------  ----------------------------------------
2201  powershell.exe  powershell.exe -nop -w hidden -enc SQBFAFgA
1100  explorer.exe    C:\\Windows\\explorer.exe"""

NETSCAN_ROWS = [
    {"Owner": "svchost.exe", "ForeignAddr": "185.220.101.44",
     "ForeignPort": "443", "State": "ESTABLISHED"},
    {"Owner": "backdoor.exe", "LocalPort": "4444", "State": "LISTENING"},
    {"Owner": "svchost.exe", "ForeignAddr": "192.168.1.1",
     "ForeignPort": "53", "State": "ESTABLISHED"},
]

NETSCAN_TEXT = """Owner         ForeignAddr      ForeignPort  State
------------  ---------------  -----------  -----------
svchost.exe   185.220.101.44   443          ESTABLISHED
backdoor.exe                   4444         LISTENING
svchost.exe   192.168.1.1      53           ESTABLISHED"""


# ---------------------------------------------------------------------------
# Rule mode — must always work
# ---------------------------------------------------------------------------

def test_rules() -> None:
    section("1. Rule mode (always available, no model needed)")

    r = interpret_by_rules("windows.malfind.Malfind", MALFIND_ROWS)
    check("malfind tags T1055", r.mitre_id == "T1055", str(r.mitre_id))
    check("malfind confidence High (system process hit)",
          r.confidence == Confidence.HIGH, r.confidence.value)
    check("malfind names svchost.exe", "svchost.exe" in r.answer)
    check("malfind flags sensitive process",
          any("sensitive" in h.lower() for h in r.highlights))

    clean = interpret_by_rules("windows.malfind.Malfind", [])
    check("clean malfind says no injection", "No injected" in clean.answer)
    check("clean malfind has no MITRE tag", clean.mitre_id is None)

    c = interpret_by_rules("windows.cmdline.CmdLine", CMDLINE_ROWS)
    check("cmdline detects encoded PowerShell",
          "Base64-encoded" in " ".join(c.highlights))
    check("cmdline tags T1059", c.mitre_id == "T1059", str(c.mitre_id))
    check("cmdline grammar correct (singular)",
          "1 process was" in c.answer, c.answer[:40])

    n = interpret_by_rules("windows.netscan.NetScan", NETSCAN_ROWS)
    check("netscan spots external IP", "185.220.101.44" in n.answer)
    check("netscan ignores private IP as external",
          "192.168.1.1" not in n.answer)
    check("netscan spots listener", "4444" in n.answer)


# ---------------------------------------------------------------------------
# Model mode — only if Ollama is up
# ---------------------------------------------------------------------------

def test_model() -> None:
    section("2. Model mode (local Ollama)")

    available = is_model_available()
    if not available:
        print(f"  SKIP  Local model '{DEFAULT_MODEL}' not reachable.")
        print("        This is a valid setup — MEMIQ runs on rules alone.")
        print("        To enable: start Ollama, then `ollama pull llama3.1:8b`")
        return

    check(f"model '{DEFAULT_MODEL}' is available", True)

    print("\n  Asking the local model to write a finding (may take ~10-30s)…")
    result = interpret(
        question="Any hidden or injected malicious process?",
        plugin_key="windows.malfind.Malfind",
        rows=MALFIND_ROWS,
        rendered_text=MALFIND_TEXT,
        use_model=True,
    )

    check("model mode was used", result.method == "model", result.method)
    check("model produced prose", len(result.answer) > 40, result.answer[:60])
    check("MITRE still deterministic (T1055)", result.mitre_id == "T1055")
    check("confidence still deterministic (High)",
          result.confidence == Confidence.HIGH)

    print("\n  --- Model-written finding ---")
    for line in _wrap(result.answer, 72):
        print(f"  {line}")
    print("  -----------------------------")


def _wrap(text: str, width: int) -> list[str]:
    """Tiny word wrapper so the output reads nicely in a terminal."""
    words, lines, current = text.split(), [], ""
    for w in words:
        if len(current) + len(w) + 1 > width:
            lines.append(current)
            current = w
        else:
            current = f"{current} {w}".strip()
    if current:
        lines.append(current)
    return lines


# ---------------------------------------------------------------------------
# Fallback behaviour
# ---------------------------------------------------------------------------

def test_fallback() -> None:
    section("3. Fallback safety")

    # Force model off — should still produce a full finding.
    r = interpret(
        question="Any injected process?",
        plugin_key="windows.malfind.Malfind",
        rows=MALFIND_ROWS,
        rendered_text=MALFIND_TEXT,
        use_model=False,
    )
    check("use_model=False falls back to rules", r.method == "rules")
    check("fallback still tags MITRE", r.mitre_id == "T1055")
    check("fallback still writes an answer", len(r.answer) > 40)

    # Nonexistent model name — must degrade, not crash.
    r2 = interpret(
        question="Any injected process?",
        plugin_key="windows.malfind.Malfind",
        rows=MALFIND_ROWS,
        rendered_text=MALFIND_TEXT,
        use_model=True,
        model="this-model-does-not-exist:99b",
    )
    check("bad model name degrades to rules (no crash)", r2.method == "rules")


def test_safety_guard() -> None:
    section("4. Model safety guard")

    from engine.core.interpreter import _contradicts_assessment

    rule = interpret_by_rules("windows.malfind.Malfind", MALFIND_ROWS)

    # This is real output a local model produced during testing — it wrongly
    # dismissed a confirmed injection finding. The guard must catch it.
    bad = ("No evidence of hidden or injected malicious processes was found. "
           "The Malfind plugin identified three potential code injection "
           "points, but all correspond to legitimate system processes.")
    check("rejects model text that dismisses a real finding",
          _contradicts_assessment(bad, rule) is True)

    bad2 = ("Three regions were found in svchost.exe. These appear benign.")
    check("rejects any claim of benignity",
          _contradicts_assessment(bad2, rule) is True)

    good = ("Malfind identified three injected code regions across two "
            "processes: svchost.exe (PID 1892) at 0x1a0000 and 0x2b0000, and "
            "notepad.exe (PID 3344) at 0x4c0000. These are executable memory "
            "regions with no backing file on disk.")
    check("accepts accurate model text",
          _contradicts_assessment(good, rule) is False)


def main() -> int:
    print("=" * 60)
    print("MEMIQ — Interpreter Verification")
    print("=" * 60)

    test_rules()
    test_model()
    test_fallback()
    test_safety_guard()

    print("\n" + "=" * 60)
    print(f"RESULT:  {_passed} passed, {_failed} failed")
    print("=" * 60)

    if _failed == 0:
        print("\n✓ Interpreter is solid. Ready for the engine orchestrator.")
        return 0
    print("\n✗ Some checks failed. Share the output and we'll fix it.")
    return 1


if __name__ == "__main__":
    sys.exit(main())