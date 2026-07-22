"""
MEMIQ — Report builder
======================

Turns the raw material of an investigation (the case metadata, the findings,
and the custody ledger) into a structured forensic report: the shape an
examiner would actually hand over.

This module produces a plain data structure — a dictionary of sections — not
HTML or PDF. Keeping it presentation-free means the same report can be rendered
in the desktop UI, exported to PDF later, or serialised to JSON, all from one
source of truth.

Report structure
----------------
- header:      case number, analyst, classification, dump identity, dates
- summary:     a one-paragraph executive overview, generated from the findings
- statistics:  counts the reader wants up front (findings, techniques, etc.)
- techniques:  the distinct MITRE ATT&CK techniques observed, de-duplicated
- findings:    each finding, in full, with its evidence hash
- custody:     the chain-of-custody ledger
- conclusion:  a short closing assessment keyed to the strongest evidence
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Optional

from engine.models.schema import CaseInfo, Confidence, Finding


# Confidence ordering so we can find the "strongest" findings.
_CONFIDENCE_RANK = {
    Confidence.HIGH: 3,
    Confidence.MEDIUM: 2,
    Confidence.LOW: 1,
    Confidence.INCONCLUSIVE: 0,
}


def build_report(
    case: CaseInfo,
    findings: list[Finding],
    custody_events: Optional[list] = None,
    dump_profile=None,
) -> dict:
    """
    Assemble the full report as a structured dictionary.

    Every section is plain data so any renderer (UI, PDF, JSON) can consume it.
    """
    custody_events = custody_events or []

    substantive = [f for f in findings if f.mitre_technique or _is_notable(f)]

    return {
        "header": _header(case, dump_profile),
        "summary": _summary(findings, substantive),
        "statistics": _statistics(findings, custody_events),
        "techniques": _techniques(findings),
        "findings": [_finding_section(f, i) for i, f in enumerate(findings, 1)],
        "custody": [_custody_row(e) for e in custody_events],
        "conclusion": _conclusion(findings, substantive),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------

def _header(case: CaseInfo, dump_profile) -> dict:
    header = {
        "case_number": case.case_number,
        "analyst": case.analyst,
        "classification": case.classification,
        "opened_at": case.opened_at.isoformat() if case.opened_at else None,
    }
    if dump_profile is not None:
        header.update({
            "dump_name": dump_profile.file_name,
            "dump_size": dump_profile.size_human,
            "dump_sha256": dump_profile.sha256,
            "detected_os": dump_profile.detected_os,
        })
    return header


def _summary(findings: list[Finding], substantive: list[Finding]) -> str:
    """A readable executive overview, assembled from what was actually found."""
    if not findings:
        return "No questions have been put to the evidence yet."

    total = len(findings)
    high = [f for f in findings if f.confidence == Confidence.HIGH]
    techniques = _distinct_techniques(findings)

    if not substantive:
        return (
            f"Across {total} line{_s(total)} of enquiry, no malicious activity "
            f"was established. The evidence examined did not surface injected "
            f"code, suspicious command lines, or anomalous network activity."
        )

    parts = []
    parts.append(
        f"This examination pursued {total} line{_s(total)} of enquiry against "
        f"the memory image and established {len(substantive)} "
        f"finding{_s(len(substantive))} of note."
    )
    if techniques:
        tnames = ", ".join(t[1] for t in techniques[:3])
        parts.append(
            f"Observed adversary behaviour maps to {len(techniques)} MITRE "
            f"ATT&CK technique{_s(len(techniques))}, including {tnames}."
        )
    if high:
        parts.append(
            f"{len(high)} finding{_s(len(high))} {_was(len(high))} assessed at "
            f"high confidence and should be treated as actionable."
        )
    return " ".join(parts)


def _statistics(findings: list[Finding], custody_events: list) -> dict:
    plugins = set()
    for f in findings:
        plugins.update(f.plugins_used or [])
    return {
        "findings": len(findings),
        "high_confidence": sum(1 for f in findings if f.confidence == Confidence.HIGH),
        "techniques": len(_distinct_techniques(findings)),
        "plugins_run": len(plugins),
        "custody_events": len(custody_events),
    }


def _techniques(findings: list[Finding]) -> list[dict]:
    """Distinct MITRE techniques observed, with how many findings cite each."""
    counter = Counter()
    names = {}
    for f in findings:
        if f.mitre_technique:
            counter[f.mitre_technique] += 1
            names[f.mitre_technique] = f.mitre_name
    return [
        {"id": tid, "name": names.get(tid, ""), "count": n}
        for tid, n in counter.most_common()
    ]


def _finding_section(f: Finding, index: int) -> dict:
    return {
        "index": index,
        "question": f.question,
        "answer": f.answer,
        "mitre_technique": f.mitre_technique,
        "mitre_name": f.mitre_name,
        "mitre_label": f.mitre_label(),
        "confidence": f.confidence.value,
        "plugins_used": f.plugins_used,
        "evidence_hash": f.evidence_hash,
        "created_at": f.created_at.isoformat(),
    }


def _custody_row(e) -> dict:
    return {
        "timestamp": e.timestamp.isoformat(),
        "action": e.action,
        "detail": e.detail,
        "hash_ref": e.hash_ref,
    }


def _conclusion(findings: list[Finding], substantive: list[Finding]) -> str:
    if not findings:
        return "The investigation is in progress; no conclusion can yet be drawn."
    if not substantive:
        return (
            "On the evidence examined, no indicators of compromise were "
            "identified. This does not exhaustively exclude compromise; it "
            "reflects the specific questions put to the image."
        )

    strongest = max(substantive, key=lambda f: _CONFIDENCE_RANK.get(f.confidence, 0))
    techniques = _distinct_techniques(findings)
    ttxt = (
        f" consistent with {', '.join(t[1] for t in techniques[:2])}"
        if techniques else ""
    )
    return (
        f"The evidence supports a finding of malicious activity on the imaged "
        f"host{ttxt}. The most significant indicator concerns "
        f"\"{_short(strongest.question)}\", assessed at "
        f"{strongest.confidence.value.lower()} confidence. Each finding above "
        f"is anchored to a cryptographic hash of its underlying evidence and "
        f"recorded in the chain of custody."
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _distinct_techniques(findings: list[Finding]) -> list[tuple[str, str]]:
    seen = {}
    for f in findings:
        if f.mitre_technique and f.mitre_technique not in seen:
            seen[f.mitre_technique] = f.mitre_name or ""
    return list(seen.items())


def _is_notable(f: Finding) -> bool:
    return f.confidence in (Confidence.HIGH, Confidence.MEDIUM)


def _s(n: int) -> str:
    return "" if n == 1 else "s"


def _was(n: int) -> str:
    return "was" if n == 1 else "were"


def _short(text: str, limit: int = 60) -> str:
    text = text.strip().rstrip("?.")
    return text if len(text) <= limit else text[:limit] + "…"
