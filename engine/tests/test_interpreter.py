"""
Tests for the interpreter (engine.core.interpreter).

These cover the deterministic rule layer and — critically — the safety guard
that stops the local model from dismissing a real finding or claiming activity
is benign. The model itself isn't exercised here (that needs Ollama running);
these tests lock down the parts that must be correct with or without a model.
"""

from __future__ import annotations

from engine.core.interpreter import (
    interpret,
    interpret_by_rules,
    _contradicts_assessment,
)
from engine.models.schema import Confidence


# --- Sample plugin output, shaped like real Volatility results -------------

MALFIND_ROWS = [
    {"PID": "1892", "Process": "svchost.exe"},
    {"PID": "1892", "Process": "svchost.exe"},
    {"PID": "3344", "Process": "notepad.exe"},
]

CMDLINE_SUSPICIOUS = [
    {"PID": "2201", "Process": "powershell.exe",
     "Args": "powershell -nop -w hidden -enc SQBFAFgAIAAoAE4A"},
]

CMDLINE_CLEAN = [
    {"PID": "1100", "Process": "explorer.exe", "Args": "C:\\Windows\\explorer.exe"},
]

NETSCAN_EXTERNAL = [
    {"Owner": "svchost.exe", "ForeignAddr": "185.220.101.44",
     "ForeignPort": "443", "State": "ESTABLISHED"},
    {"Owner": "svchost.exe", "ForeignAddr": "192.168.1.1",
     "ForeignPort": "53", "State": "ESTABLISHED"},
]


class TestMalfindRules:
    def test_injection_tags_t1055(self):
        r = interpret_by_rules("windows.malware.malfind.Malfind", MALFIND_ROWS)
        assert r.mitre_id == "T1055"
        assert r.mitre_name == "Process Injection"

    def test_system_process_injection_is_high_confidence(self):
        r = interpret_by_rules("windows.malware.malfind.Malfind", MALFIND_ROWS)
        assert r.confidence == Confidence.HIGH  # svchost.exe is sensitive

    def test_names_the_affected_process(self):
        r = interpret_by_rules("windows.malware.malfind.Malfind", MALFIND_ROWS)
        assert "svchost.exe" in r.answer

    def test_clean_dump_no_mitre_tag(self):
        r = interpret_by_rules("windows.malware.malfind.Malfind", [])
        assert r.mitre_id is None
        assert "No injected" in r.answer


class TestCmdlineRules:
    def test_detects_suspicious_powershell(self):
        r = interpret_by_rules("windows.cmdline.CmdLine", CMDLINE_SUSPICIOUS)
        assert r.mitre_id == "T1059"
        # The command has several red flags (-nop, -w hidden, -enc). The rule
        # layer flags the first it matches; any of these is a valid detection.
        flagged = " ".join(r.highlights).lower()
        assert any(
            marker in flagged
            for marker in ("powershell", "bypass", "hidden", "base64", "encoded")
        )

    def test_clean_commands_no_flag(self):
        r = interpret_by_rules("windows.cmdline.CmdLine", CMDLINE_CLEAN)
        assert r.mitre_id is None

    def test_singular_grammar(self):
        r = interpret_by_rules("windows.cmdline.CmdLine", CMDLINE_SUSPICIOUS)
        assert "1 process was" in r.answer


class TestNetscanRules:
    def test_flags_external_ip(self):
        r = interpret_by_rules("windows.netscan.NetScan", NETSCAN_EXTERNAL)
        assert "185.220.101.44" in r.answer

    def test_ignores_private_ip_as_external(self):
        r = interpret_by_rules("windows.netscan.NetScan", NETSCAN_EXTERNAL)
        # 192.168.x is private and must not be reported as an external connection
        assert "192.168.1.1" not in r.answer


class TestSafetyGuard:
    """The forensic safety net: model prose must never dismiss real findings."""

    def _rule(self):
        return interpret_by_rules("windows.malware.malfind.Malfind", MALFIND_ROWS)

    def test_rejects_dismissal_of_real_finding(self):
        bad = ("No evidence of injected processes was found. The regions all "
               "correspond to legitimate system processes.")
        assert _contradicts_assessment(bad, self._rule()) is True

    def test_rejects_benign_claim(self):
        bad = "Three regions were found in svchost.exe. These appear benign."
        assert _contradicts_assessment(bad, self._rule()) is True

    def test_accepts_accurate_prose(self):
        good = ("Malfind identified injected code regions in svchost.exe "
                "(PID 1892) and notepad.exe (PID 3344), executable memory "
                "with no backing file on disk.")
        assert _contradicts_assessment(good, self._rule()) is False


class TestInterpretFallback:
    def test_use_model_false_uses_rules(self):
        r = interpret(
            question="Any injection?",
            plugin_key="windows.malware.malfind.Malfind",
            rows=MALFIND_ROWS,
            rendered_text="raw",
            use_model=False,
        )
        assert r.method == "rules"
        assert r.mitre_id == "T1055"

    def test_bad_model_name_degrades_gracefully(self):
        r = interpret(
            question="Any injection?",
            plugin_key="windows.malware.malfind.Malfind",
            rows=MALFIND_ROWS,
            rendered_text="raw",
            use_model=True,
            model="nonexistent-model:999b",
        )
        # No crash; falls back to deterministic rules.
        assert r.method == "rules"
        assert r.mitre_id == "T1055"
