"""
MEMIQ Engine — Interpreter
===========================

Turns raw Volatility3 plugin output into a plain-language forensic Finding.

This is the module that makes MEMIQ feel like talking to a senior analyst
rather than reading a table. It takes the investigator's question plus the
raw plugin output, and produces a written answer with a MITRE technique tag
and a calibrated confidence level.

Two interpretation modes
------------------------
1. Local model (preferred)
     A model running locally via Ollama reads the raw output and writes the
     finding. Nothing leaves the machine — no API, no network. This gives
     natural, context-aware answers.

2. Rule-based (always available fallback)
     Deterministic heuristics per plugin. Used when no local model is
     present, when the model fails, or when the analyst explicitly wants a
     reproducible, non-probabilistic reading. An air-gapped forensic
     workstation with no model installed still gets useful findings.

The interpreter never invents evidence. Both modes are constrained to
describe only what is actually present in the plugin output, and the
rule-based layer independently derives the MITRE tag and confidence — so
even in model mode we have a deterministic cross-check.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional

from ..models.schema import Confidence


# ---------------------------------------------------------------------------
# Default local model. Chosen because it fits comfortably in ~8-16 GB of RAM,
# reasons well over tabular forensic output, and runs fully offline.
# ---------------------------------------------------------------------------

DEFAULT_MODEL = "llama3.1:8b"

# How much raw plugin output we hand to the model. Memory dumps can produce
# thousands of rows; we send a bounded, representative slice so the prompt
# stays fast and focused. The full output is still hashed into evidence.
_MAX_PROMPT_ROWS = 60
_MAX_PROMPT_CHARS = 6000


# ---------------------------------------------------------------------------
# MITRE mapping. Each plugin, when it produces meaningful results, points at a
# specific adversary technique. This mapping is deterministic and auditable —
# it is derived from the plugin's forensic meaning, not guessed by a model.
# ---------------------------------------------------------------------------

_MITRE_BY_PLUGIN: dict[str, tuple[str, str]] = {
    "windows.malware.malfind.Malfind": ("T1055", "Process Injection"),
    # Volatility also exposes malfind under its older key; map both so a run
    # tagged with either name resolves correctly.
    "windows.malfind.Malfind": ("T1055", "Process Injection"),
    "windows.psscan.PsScan": ("T1014", "Rootkit"),
    "windows.cmdline.CmdLine": ("T1059", "Command and Scripting Interpreter"),
    "windows.svcscan.SvcScan": ("T1543.003", "Create or Modify System Process: Windows Service"),
    "windows.netscan.NetScan": ("T1071", "Application Layer Protocol"),
    "windows.dlllist.DllList": ("T1574.002", "Hijack Execution Flow: DLL Side-Loading"),
    "windows.getsids.GetSIDs": ("T1134", "Access Token Manipulation"),
}

# Command-line patterns that are strong indicators of malicious activity.
# Used by the rule layer to raise confidence and flag specific behaviour.
_SUSPICIOUS_CMDLINE_PATTERNS: list[tuple[str, str]] = [
    (r"-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}", "Base64-encoded PowerShell command"),
    (r"-nop|-noprofile", "PowerShell profile bypass"),
    (r"-w\s+hidden|-windowstyle\s+hidden", "Hidden window execution"),
    (r"-exec(utionpolicy)?\s+bypass", "Execution policy bypass"),
    (r"downloadstring|downloadfile|invoke-webrequest|iwr\s", "Remote payload download"),
    (r"invoke-expression|\biex\b", "Dynamic code execution"),
    (r"certutil.*-decode|certutil.*-urlcache", "Certutil abuse for download/decode"),
    (r"rundll32.*javascript:", "Rundll32 script execution"),
    (r"mshta\s+http", "Mshta remote execution"),
    (r"wmic.*process.*call.*create", "WMI process creation"),
    (r"vssadmin.*delete.*shadows", "Shadow copy deletion (ransomware indicator)"),
    (r"bcdedit.*recoveryenabled\s+no", "Recovery disabled (ransomware indicator)"),
]

# Processes that are commonly abused or impersonated. Their presence isn't
# malicious by itself, but an unusual parent or path is worth flagging.
_SENSITIVE_PROCESSES = {
    "lsass.exe", "svchost.exe", "csrss.exe", "winlogon.exe",
    "services.exe", "smss.exe", "explorer.exe", "rundll32.exe",
    "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "regsvr32.exe", "certutil.exe",
}

# Private, non-routable ranges. Connections outside these are "external".
_PRIVATE_IP_PREFIXES = (
    "10.", "192.168.", "127.", "0.0.0.0", "::1", "::", "169.254.",
    *[f"172.{i}." for i in range(16, 32)],
)


@dataclass
class Interpretation:
    """
    The interpreter's reading of one plugin's output.

    answer      the plain-language finding text
    mitre_id    MITRE technique ID, e.g. "T1055" (None if nothing notable)
    mitre_name  human name for the technique
    confidence  how strongly the evidence supports the answer
    method      "model" or "rules" — how this reading was produced
    highlights  specific notable items the rule layer spotted
    """
    answer: str
    mitre_id: Optional[str] = None
    mitre_name: Optional[str] = None
    confidence: Confidence = Confidence.INCONCLUSIVE
    method: str = "rules"
    highlights: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.highlights is None:
            self.highlights = []


# ===========================================================================
# Rule layer — deterministic analysis. Always runs.
# ===========================================================================

def _is_external_ip(value: str) -> bool:
    """True if the address looks like a routable, non-local address."""
    addr = value.strip()
    if not addr or addr == "*":
        return False
    return not any(addr.startswith(p) for p in _PRIVATE_IP_PREFIXES)


def _analyse_malfind(rows: list[dict[str, Any]]) -> Interpretation:
    """Injected/unpacked code regions. Any hit here is significant."""
    if not rows:
        return Interpretation(
            answer="No injected or unpacked code regions were detected. "
                   "Malfind found no executable private memory without a "
                   "backing file, which is what a clean system looks like.",
            confidence=Confidence.MEDIUM,
        )

    procs: dict[str, int] = {}
    for r in rows:
        name = str(r.get("Process", r.get("ImageFileName", "unknown")))
        procs[name] = procs.get(name, 0) + 1

    parts = [f"{n} ({c} region{'s' if c > 1 else ''})" for n, c in
             sorted(procs.items(), key=lambda kv: kv[1], reverse=True)[:5]]
    listed = ", ".join(parts)

    highlights = [f"Injected region in {n}" for n in list(procs)[:5]]
    sensitive_hits = [n for n in procs if n.lower() in _SENSITIVE_PROCESSES]
    if sensitive_hits:
        highlights.append(
            f"Injection into sensitive system process: {', '.join(sensitive_hits)}"
        )

    answer = (
        f"Injected or unpacked code was found in {len(procs)} process"
        f"{'es' if len(procs) > 1 else ''}: {listed}. These are executable "
        f"memory regions with no backing file on disk, which is the signature "
        f"of code injected at runtime rather than loaded normally."
    )
    if sensitive_hits:
        answer += (
            f" Injection into {', '.join(sensitive_hits)} is particularly "
            f"notable, as these are core system processes commonly targeted "
            f"to hide malicious activity."
        )

    return Interpretation(
        answer=answer,
        mitre_id="T1055",
        mitre_name="Process Injection",
        confidence=Confidence.HIGH if sensitive_hits else Confidence.MEDIUM,
        highlights=highlights,
    )


def _analyse_cmdline(rows: list[dict[str, Any]]) -> Interpretation:
    """Process command lines. Look for known malicious patterns."""
    if not rows:
        return Interpretation(
            answer="No command-line data was recovered from this dump.",
            confidence=Confidence.LOW,
        )

    flagged: list[tuple[str, str, str]] = []  # (process, pattern label, cmdline)
    for r in rows:
        cmd = str(r.get("Args", r.get("CommandLine", "")))
        proc = str(r.get("Process", r.get("ImageFileName", "?")))
        low = cmd.lower()
        for pattern, label in _SUSPICIOUS_CMDLINE_PATTERNS:
            if re.search(pattern, low):
                flagged.append((proc, label, cmd[:120]))
                break

    if not flagged:
        return Interpretation(
            answer=f"Command lines were recovered for {len(rows)} processes. "
                   f"None matched known suspicious patterns such as encoded "
                   f"PowerShell, download cradles, or shadow-copy deletion.",
            confidence=Confidence.MEDIUM,
        )

    labels = sorted({label for _, label, _ in flagged})
    procs = sorted({p for p, _, _ in flagged})
    count = len(flagged)
    answer = (
        f"{count} process{'es were' if count > 1 else ' was'} launched with "
        f"suspicious command lines. Detected behaviour: {'; '.join(labels)}. "
        f"Affected processes: {', '.join(procs[:6])}."
    )
    highlights = [f"{p} — {label}" for p, label, _ in flagged[:6]]

    return Interpretation(
        answer=answer,
        mitre_id="T1059",
        mitre_name="Command and Scripting Interpreter",
        confidence=Confidence.HIGH,
        highlights=highlights,
    )


def _analyse_netscan(rows: list[dict[str, Any]]) -> Interpretation:
    """Network connections. External connections and listeners matter most."""
    if not rows:
        return Interpretation(
            answer="No network connections or listening sockets were recovered.",
            confidence=Confidence.LOW,
        )

    external: list[str] = []
    listeners: list[str] = []
    for r in rows:
        foreign = str(r.get("ForeignAddr", ""))
        state = str(r.get("State", ""))
        owner = str(r.get("Owner", r.get("Process", "?")))
        if state.upper() == "LISTENING":
            port = str(r.get("LocalPort", "?"))
            listeners.append(f"{owner}:{port}")
        elif _is_external_ip(foreign):
            port = str(r.get("ForeignPort", "?"))
            external.append(f"{owner} → {foreign}:{port}")

    parts = []
    if external:
        parts.append(
            f"{len(external)} connection{'s' if len(external) > 1 else ''} to "
            f"external addresses: {', '.join(external[:5])}"
            + ("…" if len(external) > 5 else "")
        )
    if listeners:
        parts.append(
            f"{len(listeners)} listening socket{'s' if len(listeners) > 1 else ''}: "
            f"{', '.join(listeners[:5])}" + ("…" if len(listeners) > 5 else "")
        )

    if not parts:
        return Interpretation(
            answer=f"{len(rows)} network artifacts were recovered, all local or "
                   f"loopback. No external connections were present.",
            confidence=Confidence.MEDIUM,
        )

    answer = (
        f"Network activity recovered from memory shows " + "; ".join(parts) + ". "
        f"External connections should be checked against threat intelligence to "
        f"determine whether any represent command-and-control traffic."
    )
    return Interpretation(
        answer=answer,
        mitre_id="T1071" if external else None,
        mitre_name="Application Layer Protocol" if external else None,
        confidence=Confidence.MEDIUM,
        highlights=external[:6] + listeners[:3],
    )


def _analyse_pstree(rows: list[dict[str, Any]]) -> Interpretation:
    """Parent-child relationships. Look for abnormal ancestry."""
    if not rows:
        return Interpretation(
            answer="No process tree could be reconstructed from this dump.",
            confidence=Confidence.LOW,
        )

    # Known-bad ancestry: an office/browser/explorer process spawning a shell.
    shells = {"cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
    parents_of_concern = {"winword.exe", "excel.exe", "outlook.exe",
                          "explorer.exe", "chrome.exe", "firefox.exe", "msedge.exe"}

    by_pid: dict[str, str] = {}
    for r in rows:
        pid = str(r.get("PID", ""))
        name = str(r.get("ImageFileName", r.get("Process", "")))
        if pid:
            by_pid[pid] = name

    suspicious: list[str] = []
    for r in rows:
        name = str(r.get("ImageFileName", r.get("Process", ""))).lower()
        ppid = str(r.get("PPID", ""))
        parent = by_pid.get(ppid, "").lower()
        if name in shells and parent in parents_of_concern:
            suspicious.append(f"{parent} spawned {name} (PID {r.get('PID')})")

    if not suspicious:
        return Interpretation(
            answer=f"The process tree contains {len(rows)} processes with normal "
                   f"parent-child relationships. No shell processes were spawned "
                   f"from unexpected parents such as browsers or Office apps.",
            confidence=Confidence.MEDIUM,
        )

    answer = (
        f"Abnormal parent-child relationships were found: "
        f"{'; '.join(suspicious[:5])}. A document or browser process spawning a "
        f"command shell is a classic sign of exploitation or a malicious macro."
    )
    return Interpretation(
        answer=answer,
        mitre_id="T1059",
        mitre_name="Command and Scripting Interpreter",
        confidence=Confidence.HIGH,
        highlights=suspicious[:6],
    )


def _analyse_generic(plugin_key: str, rows: list[dict[str, Any]]) -> Interpretation:
    """Fallback reading for plugins without a bespoke rule."""
    mitre = _MITRE_BY_PLUGIN.get(plugin_key)
    parts = plugin_key.split(".")
    label = parts[-2] if len(parts) >= 2 else plugin_key
    if not rows:
        return Interpretation(
            answer=f"The {label} plugin returned no results for this dump.",
            confidence=Confidence.LOW,
        )
    return Interpretation(
        answer=f"The {label} plugin returned {len(rows)} entries. Review the raw "
               f"evidence below for detail.",
        mitre_id=mitre[0] if mitre else None,
        mitre_name=mitre[1] if mitre else None,
        confidence=Confidence.LOW,
    )


# Dispatch table: plugin -> its bespoke analyser.
_RULE_ANALYSERS = {
    "windows.malware.malfind.Malfind": _analyse_malfind,
    "windows.malfind.Malfind": _analyse_malfind,  # older alias
    "windows.cmdline.CmdLine": _analyse_cmdline,
    "windows.netscan.NetScan": _analyse_netscan,
    "windows.pstree.PsTree": _analyse_pstree,
}


def interpret_by_rules(plugin_key: str, rows: list[dict[str, Any]]) -> Interpretation:
    """
    Deterministic interpretation of one plugin's output.

    Always available, never fails, fully reproducible. This is both the
    fallback when no model is present and the cross-check that keeps the
    model honest about MITRE tagging and confidence.
    """
    analyser = _RULE_ANALYSERS.get(plugin_key)
    if analyser is not None:
        return analyser(rows)
    return _analyse_generic(plugin_key, rows)


# ===========================================================================
# Model layer — local Ollama. Optional enhancement.
# ===========================================================================

_SYSTEM_PROMPT = """You are a senior digital forensics analyst writing findings \
for a court-admissible incident report.

You will be given an investigator's question, the raw output of a Volatility \
memory forensics plugin, and a deterministic assessment already produced by the \
analysis engine. Your job is ONLY to rewrite that assessment as clear prose that \
answers the investigator's question.

Absolute rules:
- The engine's assessment is authoritative. NEVER contradict it. If the \
assessment says something was found, your text must say it was found.
- NEVER claim anything is "legitimate", "benign", "expected", or "normal". You \
cannot determine that from memory artifacts alone. Report what was observed, \
not what it means about intent.
- Describe ONLY what appears in the plugin output. Do not infer, assume, or add \
context that is not shown.
- Cite specific evidence: process names, PIDs, addresses, ports.
- Write 2-4 sentences of plain professional English. No bullets, no headings, \
no markdown.
- Do not speculate about attacker identity or motive.
- Do not state a confidence level or MITRE ID; those are assigned separately.

Write only the finding text and nothing else."""


def _build_model_prompt(
    question: str,
    plugin_key: str,
    rendered_text: str,
    row_count: int,
    rule_assessment: str = "",
) -> str:
    """
    Assemble the user prompt for the local model.

    The deterministic rule assessment is included as authoritative ground
    truth. This is what stops the model from drawing its own conclusions —
    its job is to rephrase a finding that has already been established, not
    to decide what the evidence means.

    The raw output is truncated to keep inference fast and focused; the full
    output is preserved separately in the evidence record regardless.
    """
    excerpt = rendered_text
    lines = excerpt.splitlines()
    if len(lines) > _MAX_PROMPT_ROWS:
        kept = lines[: _MAX_PROMPT_ROWS]
        kept.append(f"… ({len(lines) - _MAX_PROMPT_ROWS} more rows omitted)")
        excerpt = "\n".join(kept)
    if len(excerpt) > _MAX_PROMPT_CHARS:
        excerpt = excerpt[:_MAX_PROMPT_CHARS] + "\n… (truncated)"

    prompt = (
        f"Investigator's question: {question}\n\n"
        f"Plugin run: {plugin_key}\n"
        f"Rows returned: {row_count}\n\n"
    )
    if rule_assessment:
        prompt += (
            f"ENGINE ASSESSMENT (authoritative — do not contradict this):\n"
            f"{rule_assessment}\n\n"
        )
    prompt += f"Raw plugin output:\n{excerpt}\n"
    return prompt


# Phrases a forensic finding must never contain. A memory artifact cannot
# establish that activity was benign or authorised — only that it was observed.
# If the model produces any of these, its output is rejected and we fall back
# to the deterministic rule text.
_FORBIDDEN_PHRASES = (
    "legitimate", "benign", "no evidence of", "not malicious",
    "appears normal", "is normal", "expected behaviour", "expected behavior",
    "no malicious", "nothing suspicious", "no indication of",
)


def _contradicts_assessment(model_text: str, rule_reading: "Interpretation") -> bool:
    """
    Reject model prose that conflicts with the deterministic assessment.

    Two guards:

    1. If the rule layer established a MITRE technique — meaning something
       notable was genuinely found — the model must not use language that
       dismisses it.

    2. Regardless of the finding, the model must never characterise activity
       as legitimate or benign. That is an intent judgement no memory artifact
       supports, and stating it in a report is a forensic error.

    Returns True when the text should be discarded.
    """
    low = model_text.lower()

    # Guard 2 applies always: never claim benignity.
    for phrase in ("legitimate", "benign", "not malicious", "nothing suspicious"):
        if phrase in low:
            return True

    # Guard 1 applies only when the rules found something notable.
    if rule_reading.mitre_id:
        for phrase in _FORBIDDEN_PHRASES:
            if phrase in low:
                return True

    return False


def is_model_available(model: str = DEFAULT_MODEL) -> bool:
    """
    Check whether a local model is reachable.

    Returns False for any problem — Ollama not installed, service not running,
    model not pulled. Callers treat this as "use rules instead", never as an
    error, because rule-based interpretation is a fully valid mode.
    """
    try:
        import ollama
        available = ollama.list()
        names = [m.get("model", m.get("name", "")) for m in available.get("models", [])]
        return any(str(n).startswith(model.split(":")[0]) for n in names)
    except Exception:
        return False


def interpret_by_model(
    question: str,
    plugin_key: str,
    rendered_text: str,
    row_count: int,
    *,
    rule_assessment: str = "",
    model: str = DEFAULT_MODEL,
) -> Optional[str]:
    """
    Ask the local model to write the finding text.

    `rule_assessment` is the deterministic reading the engine already made; it
    is given to the model as authoritative so the prose can never drift away
    from what the evidence actually established.

    Returns the finding string, or None if the model is unavailable or fails —
    in which case the caller falls back to the rule layer. Runs entirely on the
    local machine via Ollama; no data leaves the host.
    """
    try:
        import ollama

        response = ollama.chat(
            model=model,
            messages=[
                {"role": "system", "content": _SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": _build_model_prompt(
                        question, plugin_key, rendered_text, row_count,
                        rule_assessment,
                    ),
                },
            ],
            options={
                # Low temperature: forensic findings must be consistent and
                # conservative, not creative.
                "temperature": 0.2,
                "num_predict": 300,
            },
        )
        text = response["message"]["content"].strip()
        return text or None
    except Exception:
        # Any failure — service down, model missing, timeout — degrades to rules.
        return None


# ===========================================================================
# Public entry point
# ===========================================================================

def interpret(
    question: str,
    plugin_key: str,
    rows: list[dict[str, Any]],
    rendered_text: str,
    *,
    use_model: bool = True,
    model: str = DEFAULT_MODEL,
) -> Interpretation:
    """
    Produce a Finding-ready interpretation of one plugin's output.

    The rule layer always runs — it supplies the MITRE technique and the
    confidence level, both of which stay deterministic and auditable. If a
    local model is available and `use_model` is set, its prose replaces the
    rule-generated wording, giving a more natural answer to the specific
    question asked while keeping the forensic classification unchanged.

    This design means the model improves readability but can never inflate a
    confidence rating or invent a MITRE tag.
    """
    rule_reading = interpret_by_rules(plugin_key, rows)

    if not use_model:
        return rule_reading

    model_text = interpret_by_model(
        question,
        plugin_key,
        rendered_text,
        len(rows),
        rule_assessment=rule_reading.answer,
        model=model,
    )
    if model_text is None:
        return rule_reading

    # Safety gate: if the model's prose conflicts with what the evidence
    # actually established — or claims activity was benign, which no memory
    # artifact can prove — discard it and use the deterministic text instead.
    # A slightly stiffer sentence is always preferable to a misleading one in
    # a forensic report.
    if _contradicts_assessment(model_text, rule_reading):
        return rule_reading

    return Interpretation(
        answer=model_text,
        mitre_id=rule_reading.mitre_id,
        mitre_name=rule_reading.mitre_name,
        confidence=rule_reading.confidence,
        method="model",
        highlights=rule_reading.highlights,
    )
