"""
MEMIQ — Indicator (IOC) extraction
==================================

Scans the findings of an investigation and pulls out the concrete indicators
of compromise an analyst would want to pivot on or hand to a SOC: IP addresses,
process names, file paths, and any hashes that surface in the evidence.

The extractor works over the text that findings already contain — the answers
and the raw plugin evidence — using conservative patterns. It deliberately
errs toward precision over recall: a handful of clean, real indicators is more
useful in a report than a long list padded with false positives. Each
indicator carries the finding it came from, so a reader can trace it back.

Indicator types
---------------
- ip        external / notable IP addresses (private ranges are filtered out)
- process   executable image names (foo.exe)
- path      Windows file paths
- hash      MD5 / SHA-1 / SHA-256 digests
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


# --- patterns --------------------------------------------------------------

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PROCESS = re.compile(r"\b[A-Za-z0-9_\-]+\.(?:exe|dll|sys|scr|bat|ps1|vbs)\b", re.I)
_WINPATH = re.compile(r"[A-Za-z]:\\(?:[^\s\"'<>|]+\\)*[^\s\"'<>|]+")
_HASH = re.compile(r"\b[a-fA-F0-9]{32,64}\b")


# Private / reserved IPv4 ranges we don't report as external indicators.
def _is_private_ip(ip: str) -> bool:
    try:
        octets = [int(x) for x in ip.split(".")]
    except ValueError:
        return True
    if len(octets) != 4 or any(o > 255 for o in octets):
        return True  # malformed → drop it
    a, b = octets[0], octets[1]
    return (
        a == 10
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or a == 127
        or a == 0
        or a == 255
        or (a == 169 and b == 254)
    )


@dataclass
class Indicator:
    type: str          # ip | process | path | hash
    value: str
    sources: set = field(default_factory=set)  # finding indices citing it

    def to_dict(self) -> dict:
        return {
            "type": self.type,
            "value": self.value,
            "count": len(self.sources),
        }


def extract_iocs(findings: list) -> dict:
    """
    Pull indicators from a list of findings.

    Returns a dict grouped by type, each a list of indicator dicts sorted so
    the most-cited indicators come first. `findings` are the engine's Finding
    objects (we read `.answer`, `.evidence_raw`, and index by position).
    """
    table: dict[tuple[str, str], Indicator] = {}

    def add(kind: str, value: str, source: int):
        key = (kind, value.lower())
        if key not in table:
            table[key] = Indicator(type=kind, value=value)
        table[key].sources.add(source)

    for idx, f in enumerate(findings, 1):
        text = " ".join(filter(None, [
            getattr(f, "answer", "") or "",
            getattr(f, "evidence_raw", "") or "",
        ]))

        # Hashes first, so their hex digits aren't mistaken for anything else.
        for h in _HASH.findall(text):
            # Skip the dump's own digest noise by length sanity (keep 32/40/64).
            if len(h) in (32, 40, 64):
                add("hash", h.lower(), idx)

        for ip in _IPV4.findall(text):
            if not _is_private_ip(ip):
                add("ip", ip, idx)

        for proc in _PROCESS.findall(text):
            add("process", proc, idx)

        for path in _WINPATH.findall(text):
            # Trim trailing punctuation the regex may have grabbed.
            cleaned = path.rstrip('.,;:)"\'')
            if len(cleaned) > 3:
                add("path", cleaned, idx)

    grouped: dict[str, list] = {"ip": [], "process": [], "path": [], "hash": []}
    for ind in table.values():
        grouped.setdefault(ind.type, []).append(ind)

    for kind in grouped:
        grouped[kind].sort(key=lambda i: (-len(i.sources), i.value.lower()))
        grouped[kind] = [i.to_dict() for i in grouped[kind]]

    grouped["total"] = sum(
        len(v) for k, v in grouped.items() if k != "total"
    )
    return grouped
