"""
MEMIQ — MITRE ATT&CK mapping
============================

A small, self-contained reference that places the techniques MEMIQ can detect
into their MITRE ATT&CK tactics (the "why" columns of the ATT&CK matrix:
Execution, Persistence, Defense Evasion, and so on).

This lets the UI draw a heatmap — the ATT&CK matrix with the observed
techniques lit up — which is the standard way analysts and reports communicate
"what the adversary did" at a glance.

The mapping is deliberately local and fixed to the techniques the engine
actually emits. It is not a full copy of ATT&CK; it covers what MEMIQ can
find, which keeps the heatmap honest — every cell shown is a technique the
tool can genuinely detect.
"""

from __future__ import annotations


# tactic order follows the ATT&CK matrix left-to-right
TACTICS = [
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Command and Control",
]

# technique id -> (name, tactic)
TECHNIQUES = {
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1543": ("Create or Modify System Process", "Persistence"),
    "T1574": ("Hijack Execution Flow", "Persistence"),
    "T1134": ("Access Token Manipulation", "Privilege Escalation"),
    "T1055": ("Process Injection", "Defense Evasion"),
    "T1014": ("Rootkit", "Defense Evasion"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
}


def build_heatmap(findings: list) -> dict:
    """
    Build the ATT&CK heatmap data from a list of findings.

    Returns the full matrix (every technique MEMIQ knows, grouped by tactic),
    with each technique marked observed or not and how many findings cite it.
    The UI renders every cell; observed ones are highlighted. Showing the whole
    matrix — not just hits — makes clear what MEMIQ looked for, not only what
    it found.
    """
    # Count how many findings cite each technique.
    hits: dict[str, int] = {}
    for f in findings:
        tid = getattr(f, "mitre_technique", None)
        if tid:
            hits[tid] = hits.get(tid, 0) + 1

    # Group techniques under their tactic, preserving matrix order.
    columns = []
    for tactic in TACTICS:
        cells = []
        for tid, (name, t_tactic) in TECHNIQUES.items():
            if t_tactic != tactic:
                continue
            cells.append({
                "id": tid,
                "name": name,
                "observed": tid in hits,
                "count": hits.get(tid, 0),
            })
        columns.append({"tactic": tactic, "techniques": cells})

    return {
        "tactics": columns,
        "observed_count": len(hits),
        "total_count": len(TECHNIQUES),
    }
