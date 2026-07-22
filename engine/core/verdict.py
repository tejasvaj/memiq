"""
MEMIQ — Verdict & threat scoring
================================

Takes the findings of an investigation and produces a single, defensible
assessment of the host: a verdict (Clean / Suspicious / Compromised), a threat
score out of 100, and a short narrative that ties the evidence together.

This is what turns a pile of individual findings into an answer to the question
an investigator actually has — "is this box owned, and how badly?" The scoring
is deterministic and rule-based (never the model's opinion), so the same
findings always yield the same verdict, which matters for a forensic tool.

Scoring model
-------------
Each finding contributes points based on its confidence and the severity of its
MITRE technique. Injection into core processes, C2 channels, and abnormal shell
spawns weigh heavily; informational findings weigh little. The total is capped
and mapped to a verdict band. The bands are intentionally conservative: we would
rather say "Suspicious" and make the analyst look than cry "Compromised" on thin
evidence.
"""

from __future__ import annotations

from dataclasses import dataclass

from engine.models.schema import Confidence, Finding


# Technique severity weights (0–1). Higher = more indicative of real compromise.
_TECHNIQUE_SEVERITY = {
    "T1055": 1.0,   # Process Injection — strong signal
    "T1071": 0.9,   # C2 / Application Layer Protocol
    "T1059": 0.8,   # Command & Scripting Interpreter
    "T1543": 0.8,   # Create/Modify System Process (persistence)
    "T1574": 0.7,   # Hijack Execution Flow
    "T1134": 0.7,   # Access Token Manipulation
    "T1014": 1.0,   # Rootkit
}

_CONFIDENCE_WEIGHT = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.55,
    Confidence.LOW: 0.25,
    Confidence.INCONCLUSIVE: 0.0,
}

# Points a single maximally-severe, high-confidence finding can contribute.
_POINTS_PER_FINDING = 34


@dataclass
class Verdict:
    label: str          # Clean | Suspicious | Compromised
    score: int          # 0–100
    headline: str       # one-line summary
    narrative: str      # a short paragraph tying evidence together

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "score": self.score,
            "headline": self.headline,
            "narrative": self.narrative,
        }


def assess(findings: list[Finding]) -> Verdict:
    """Produce an overall verdict from the findings gathered so far."""
    substantive = [
        f for f in findings
        if f.mitre_technique and f.confidence != Confidence.INCONCLUSIVE
    ]

    if not findings:
        return Verdict("Clean", 0, "No analysis performed yet",
                       "No questions have been put to this image.")

    if not substantive:
        return Verdict(
            "Clean", _clean_score(findings),
            "No indicators of compromise found",
            "The checks performed did not surface injected code, malicious "
            "command lines, persistence, or suspicious network activity on "
            "this host.")

    score = _score(substantive)
    label = _band(score)
    headline = _headline(label, substantive)
    narrative = _narrative(label, substantive)
    return Verdict(label, score, headline, narrative)


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def _score(findings: list[Finding]) -> int:
    """
    Sum weighted contributions, with diminishing returns so a single technique
    seen many times can't alone max out the score. Distinct techniques matter
    more than repetition.
    """
    by_technique: dict[str, float] = {}
    for f in findings:
        sev = _TECHNIQUE_SEVERITY.get(f.mitre_technique, 0.5)
        conf = _CONFIDENCE_WEIGHT.get(f.confidence, 0.3)
        contribution = sev * conf
        # keep the strongest contribution per technique, plus a little for repeats
        prev = by_technique.get(f.mitre_technique, 0.0)
        by_technique[f.mitre_technique] = max(prev, contribution) + prev * 0.1

    raw = sum(by_technique.values()) * _POINTS_PER_FINDING
    return max(0, min(100, round(raw)))


def _clean_score(findings: list[Finding]) -> int:
    # A few low/medium informational findings can still nudge above zero.
    nudge = sum(
        8 for f in findings
        if f.confidence in (Confidence.LOW, Confidence.MEDIUM)
    )
    return min(20, nudge)


def _band(score: int) -> str:
    if score >= 60:
        return "Compromised"
    if score >= 25:
        return "Suspicious"
    return "Clean"


# ---------------------------------------------------------------------------
# Narrative
# ---------------------------------------------------------------------------

def _headline(label: str, findings: list[Finding]) -> str:
    n = len(_distinct_techniques(findings))
    if label == "Compromised":
        return f"Strong evidence of compromise — {n} attack technique{_s(n)} observed"
    if label == "Suspicious":
        return f"Suspicious activity requiring review — {n} technique{_s(n)} observed"
    return "No compromise indicated"


def _narrative(label: str, findings: list[Finding]) -> str:
    techniques = _distinct_techniques(findings)
    high = [f for f in findings if f.confidence == Confidence.HIGH]

    lead = {
        "Compromised": "This host shows strong evidence of compromise.",
        "Suspicious": "This host shows activity that warrants further review.",
        "Clean": "This host appears clean on the evidence examined.",
    }[label]

    parts = [lead]

    # Describe the strongest, most specific findings in plain terms.
    highlights = []
    for f in sorted(findings, key=lambda x: _CONFIDENCE_WEIGHT.get(x.confidence, 0), reverse=True)[:3]:
        first = f.answer.split(". ")[0].rstrip(".")
        highlights.append(first)
    if highlights:
        parts.append(" ".join(h + "." for h in highlights))

    if techniques:
        tnames = ", ".join(t[1] for t in techniques[:3])
        parts.append(
            f"Observed behaviour maps to MITRE ATT&CK {_labelword(len(techniques))}: {tnames}."
        )
    if high and label == "Compromised":
        parts.append(
            f"{len(high)} finding{_s(len(high))} {_was(len(high))} assessed at high "
            f"confidence and should be treated as actionable.")

    return " ".join(parts)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _distinct_techniques(findings: list[Finding]) -> list[tuple[str, str]]:
    seen = {}
    for f in findings:
        if f.mitre_technique and f.mitre_technique not in seen:
            seen[f.mitre_technique] = f.mitre_name or ""
    return list(seen.items())


def _s(n: int) -> str:
    return "" if n == 1 else "s"


def _was(n: int) -> str:
    return "was" if n == 1 else "were"


def _labelword(n: int) -> str:
    return "technique" if n == 1 else "techniques"
