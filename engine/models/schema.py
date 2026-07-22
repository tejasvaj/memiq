"""
MEMIQ Engine — Data Models
===========================

These are the core data structures that flow through the entire engine.
Everything the engine produces is one of these types. Keeping them strict
and well-defined here means every other module can rely on their shape.

Design principle: a Finding is the atomic unit of forensic evidence.
It must always be self-contained and independently verifiable — it carries
its own hash, its source dump's hash, and enough metadata to stand alone
in a court report.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional
import uuid

from pydantic import BaseModel, Field


def _utc_now() -> datetime:
    """Single source of truth for timestamps. Always UTC, always aware."""
    return datetime.now(timezone.utc)


def _new_id() -> str:
    """Short, unique, human-readable-ish identifier."""
    return uuid.uuid4().hex[:12]


class Confidence(str, Enum):
    """
    How much we trust a finding.

    This is a forensic product, so we never overstate certainty. The
    interpreter assigns this based on how directly the evidence supports
    the answer.
    """
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INCONCLUSIVE = "Inconclusive"


class DumpProfile(BaseModel):
    """
    Metadata about the memory dump under investigation.

    Captured once, when the dump is loaded. The sha256 is the anchor of
    the entire chain of custody — every Finding references it.
    """
    file_path: str
    file_name: str
    size_bytes: int
    sha256: str
    detected_os: Optional[str] = None       # e.g. "Windows 10 x64 19041"
    loaded_at: datetime = Field(default_factory=_utc_now)

    @property
    def size_human(self) -> str:
        """Human-friendly size string for display."""
        size = float(self.size_bytes)
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if size < 1024.0:
                return f"{size:.1f} {unit}"
            size /= 1024.0
        return f"{size:.1f} PB"


class CaseInfo(BaseModel):
    """
    The investigation context. Filled in by the analyst when a case opens.

    This is what makes the output a *case file* rather than just tool output.
    """
    case_number: str
    analyst: str
    classification: str = "Confidential — Internal"
    opened_at: datetime = Field(default_factory=_utc_now)
    notes: str = ""


class Finding(BaseModel):
    """
    The atomic unit of forensic evidence. The spine of the whole engine.

    Every question the analyst asks produces exactly one Finding. It bundles
    together the question, the plain-language answer, the raw evidence that
    supports it, the forensic classification, and the integrity hashes.

    A Finding must be able to stand alone in a report. If you handed a single
    Finding to a reviewer, they should be able to understand what was asked,
    what was found, how confident we are, and verify the evidence hasn't
    been altered.
    """
    id: str = Field(default_factory=_new_id)

    # --- What was asked ---
    question: str

    # --- What the engine did to answer it ---
    plugins_used: list[str] = Field(default_factory=list)

    # --- The answer ---
    answer: str                                    # plain-language finding
    evidence_raw: str = ""                          # raw plugin output backing it
    mitre_technique: Optional[str] = None           # e.g. "T1055"
    mitre_name: Optional[str] = None                # e.g. "Process Injection"
    confidence: Confidence = Confidence.INCONCLUSIVE

    # --- Integrity & provenance ---
    dump_sha256: str                                # which dump this came from
    evidence_hash: str = ""                         # sha256 of evidence_raw
    created_at: datetime = Field(default_factory=_utc_now)

    def mitre_label(self) -> Optional[str]:
        """Combined MITRE display string, e.g. 'T1055 · Process Injection'."""
        if not self.mitre_technique:
            return None
        if self.mitre_name:
            return f"{self.mitre_technique} · {self.mitre_name}"
        return self.mitre_technique


class CustodyEvent(BaseModel):
    """
    A single entry in the chain-of-custody ledger.

    Every meaningful action — dump loaded, plugin run, finding generated —
    appends one of these. Together they form an auditable timeline of the
    investigation itself (distinct from the timeline of the *attack*).
    """
    id: str = Field(default_factory=_new_id)
    timestamp: datetime = Field(default_factory=_utc_now)
    action: str                                     # e.g. "dump_loaded"
    detail: str = ""                                # human-readable description
    hash_ref: Optional[str] = None                  # relevant hash, if any
