"""
MEMIQ Engine — Plugin Registry
===============================

The catalog of Volatility3 plugins that MEMIQ knows how to use.

Each entry describes, in plain language, what a plugin reveals and what
kinds of investigative questions it answers. This serves two purposes:

  1. It is the menu the Question Router chooses from when mapping a
     natural-language question to the right plugins.

  2. It is a deterministic fallback — if the language model is
     unavailable, we can still route questions using the keyword hints
     defined here. This is what keeps MEMIQ usable fully offline.

Only Windows plugins are catalogued for now (the most common in DFIR).
Linux and macOS can be added later without changing any other module.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class PluginSpec:
    """
    A single plugin MEMIQ can run.

    key           volatility3 plugin identifier, e.g. "windows.pslist.PsList"
    label         short human name, e.g. "Process List"
    reveals       one-line description of what it shows
    answers       kinds of questions it helps answer (for the router prompt)
    keywords      words that hint this plugin is relevant (offline routing)
    cost          rough relative runtime — helps avoid running slow plugins
                  unless they're actually needed ("low" | "medium" | "high")
    """
    key: str
    label: str
    reveals: str
    answers: str
    keywords: tuple[str, ...] = field(default_factory=tuple)
    cost: str = "low"


# ---------------------------------------------------------------------------
# The registry. Curated, ordered roughly from most to least commonly used.
# ---------------------------------------------------------------------------

REGISTRY: dict[str, PluginSpec] = {
    spec.key: spec
    for spec in [
        PluginSpec(
            key="windows.pslist.PsList",
            label="Process List",
            reveals="Active processes as seen in the kernel's process list.",
            answers="What processes were running? Is a specific process present?",
            keywords=("process", "running", "pslist", "programs", "executable"),
            cost="low",
        ),
        PluginSpec(
            key="windows.pstree.PsTree",
            label="Process Tree",
            reveals="Parent-child relationships between processes.",
            answers="What launched this process? Are there abnormal parent-child "
                    "relationships (e.g. explorer.exe spawning cmd.exe)?",
            keywords=("parent", "child", "tree", "spawned", "launched", "hierarchy"),
            cost="low",
        ),
        PluginSpec(
            key="windows.psscan.PsScan",
            label="Process Scan",
            reveals="Processes found by scanning memory, including hidden or "
                    "terminated ones that pslist may miss.",
            answers="Are there hidden processes? Was a process unlinked to hide it? "
                    "What terminated recently?",
            keywords=("hidden", "unlinked", "terminated", "psscan", "rootkit",
                      "concealed", "stealth"),
            cost="medium",
        ),
        PluginSpec(
            key="windows.malware.malfind.Malfind",
            label="Malicious Injection Finder",
            reveals="Memory regions that look like injected or unpacked code "
                    "(executable private memory with no backing file).",
            answers="Is there injected code? Is a process hollowed? Any shellcode "
                    "in memory?",
            keywords=("injected", "injection", "malicious", "shellcode", "malfind",
                      "hollow", "unpacked", "code cave"),
            cost="medium",
        ),
        PluginSpec(
            key="windows.cmdline.CmdLine",
            label="Command Lines",
            reveals="The full command-line arguments each process was started with.",
            answers="What command launched this process? Were suspicious arguments "
                    "used (encoded PowerShell, download commands)?",
            keywords=("command", "cmdline", "arguments", "powershell", "launched with",
                      "invoked"),
            cost="low",
        ),
        PluginSpec(
            key="windows.netscan.NetScan",
            label="Network Connections",
            reveals="Network connections and listening sockets recovered from memory.",
            answers="What network connections were active? Any connections to "
                    "external IPs? Any listening backdoors?",
            keywords=("network", "connection", "ip", "socket", "netscan", "c2",
                      "remote", "listening", "port", "outbound"),
            cost="medium",
        ),
        PluginSpec(
            key="windows.dlllist.DllList",
            label="Loaded DLLs",
            reveals="DLLs loaded by each process.",
            answers="What libraries did a process load? Any suspicious or unusual "
                    "DLLs loaded?",
            keywords=("dll", "library", "loaded", "module", "dlllist"),
            cost="medium",
        ),
        PluginSpec(
            key="windows.svcscan.SvcScan",
            label="Windows Services",
            reveals="Installed Windows services and their state.",
            answers="What services were installed? Any suspicious service used for "
                    "persistence?",
            keywords=("service", "svcscan", "persistence", "installed service",
                      "daemon"),
            cost="medium",
        ),
        PluginSpec(
            key="windows.handles.Handles",
            label="Open Handles",
            reveals="Open handles (files, registry keys, mutexes) per process.",
            answers="What files or registry keys did a process have open? Any "
                    "malware mutex present?",
            keywords=("handle", "mutex", "open file", "registry key", "handles"),
            cost="high",
        ),
        PluginSpec(
            key="windows.getsids.GetSIDs",
            label="Process SIDs",
            reveals="Security identifiers (user/privilege context) of each process.",
            answers="What user or privilege level was a process running as? Any "
                    "unexpected SYSTEM-level process?",
            keywords=("sid", "privilege", "user context", "permission", "getsids",
                      "system level"),
            cost="low",
        ),
    ]
}


# ---------------------------------------------------------------------------
# Convenience accessors
# ---------------------------------------------------------------------------

def all_keys() -> list[str]:
    """Every plugin key MEMIQ knows about."""
    return list(REGISTRY.keys())


def get(key: str) -> PluginSpec:
    """Look up a plugin spec by key. Raises KeyError if unknown."""
    return REGISTRY[key]


def short_name(key: str) -> str:
    """
    A concise, human-friendly name for a plugin key, for logs and the UI.

    Plugin keys are dotted paths whose depth varies:

        windows.pslist.PsList                 → "pslist"
        windows.malware.malfind.Malfind       → "malfind"
        linux.pslist.PsList                   → "pslist"

    The class name (last segment) is capitalised; the segment before it is the
    actual command name and the one people recognise. Taking a fixed index like
    [1] breaks when a plugin sits in a sub-namespace such as `malware`, which is
    exactly what happened when Volatility moved malfind. Deriving it from the
    second-to-last segment is robust to that.

    Falls back to the whole key if it has an unexpected shape.
    """
    parts = key.split(".")
    if len(parts) >= 2:
        return parts[-2]
    return key


def catalog_for_prompt() -> str:
    """
    Render the registry as a compact catalog string for the router's LLM
    prompt. Each line: key — reveals / answers.

    Kept terse on purpose; the router only needs enough to choose.
    """
    lines = []
    for spec in REGISTRY.values():
        lines.append(f"- {spec.key}: {spec.reveals} ({spec.answers})")
    return "\n".join(lines)