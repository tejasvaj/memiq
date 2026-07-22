"""
MEMIQ — Forensic timeline
=========================

Builds a time-ordered view of what happened inside the memory image: when
processes were created, when network connections were established, and other
timestamped artefacts the plugins surface. This is the *evidence's* timeline —
the events on the imaged host — as distinct from the analyst's sequence of
questions.

The builder reads the rows that plugins have already produced (cached on the
engine), so it adds no extra analysis time. It pulls timestamps from the
columns Volatility emits — chiefly process creation times from pslist/psscan
and connection times from netscan — normalises them, and returns them sorted.

Each event carries: when, what kind, a short description, and the process or
artefact it concerns, so the UI can render a clean chronological narrative.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional


# Column names Volatility uses for the timestamps we care about. Plugins vary
# in exact casing/spelling across versions, so we check several.
_CREATE_TIME_KEYS = ["CreateTime", "Created", "Start", "StartTime"]
_EXIT_TIME_KEYS = ["ExitTime", "Exited"]
_PROCESS_KEYS = ["ImageFileName", "Process", "Name", "Owner"]
_PID_KEYS = ["PID", "Pid"]


@dataclass
class TimelineEvent:
    timestamp: str          # ISO string
    kind: str               # process_start | process_exit | connection
    description: str
    process: Optional[str] = None
    pid: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "kind": self.kind,
            "description": self.description,
            "process": self.process,
            "pid": self.pid,
        }


def build_timeline(plugin_results: dict) -> list[dict]:
    """
    Assemble a sorted timeline from cached plugin results.

    `plugin_results` maps a plugin key to its PluginResult (the engine's cache).
    We look at the plugins that carry timestamps and extract events from their
    rows. Unknown or timestamp-free plugins are simply skipped.
    """
    events: list[TimelineEvent] = []

    for plugin_key, result in plugin_results.items():
        rows = getattr(result, "rows", None) or []
        short = plugin_key.split(".")[-2] if "." in plugin_key else plugin_key

        for row in rows:
            if short in ("pslist", "psscan", "pstree"):
                events.extend(_process_events(row))
            elif short == "netscan":
                ev = _connection_event(row)
                if ev:
                    events.append(ev)

    # De-duplicate (same time + description) and sort chronologically.
    seen = set()
    unique: list[TimelineEvent] = []
    for e in events:
        key = (e.timestamp, e.description)
        if key not in seen:
            seen.add(key)
            unique.append(e)

    unique.sort(key=lambda e: e.timestamp)
    return [e.to_dict() for e in unique]


# ---------------------------------------------------------------------------
# Event extractors
# ---------------------------------------------------------------------------

def _process_events(row: dict) -> list[TimelineEvent]:
    out: list[TimelineEvent] = []
    proc = _first(row, _PROCESS_KEYS)
    pid = _first(row, _PID_KEYS)

    created = _first(row, _CREATE_TIME_KEYS)
    ts = _normalise_time(created)
    if ts:
        out.append(TimelineEvent(
            timestamp=ts, kind="process_start",
            description=f"Process {proc or 'unknown'} started",
            process=proc, pid=_str(pid),
        ))

    exited = _first(row, _EXIT_TIME_KEYS)
    ts_exit = _normalise_time(exited)
    if ts_exit:
        out.append(TimelineEvent(
            timestamp=ts_exit, kind="process_exit",
            description=f"Process {proc or 'unknown'} exited",
            process=proc, pid=_str(pid),
        ))
    return out


def _connection_event(row: dict) -> Optional[TimelineEvent]:
    created = _first(row, _CREATE_TIME_KEYS)
    ts = _normalise_time(created)
    if not ts:
        return None
    owner = _first(row, ["Owner", "Process"])
    foreign = _first(row, ["ForeignAddr", "ForeignAddress"])
    fport = _first(row, ["ForeignPort"])
    dest = foreign if not fport else f"{foreign}:{fport}"
    return TimelineEvent(
        timestamp=ts, kind="connection",
        description=f"Connection to {dest or 'remote host'}"
                    + (f" by {owner}" if owner else ""),
        process=owner,
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _first(row: dict, keys: list[str]) -> Optional[Any]:
    for k in keys:
        if k in row and row[k] not in (None, "", "-"):
            return row[k]
    return None


def _str(v) -> Optional[str]:
    return None if v is None else str(v)


def _normalise_time(value) -> Optional[str]:
    """
    Turn a plugin's timestamp into a sortable ISO string, or None.

    Volatility renders times as datetime objects or strings like
    '2019-12-11 13:41:55.000000 +0000'. Some rows carry 'N/A' or 'Disabled';
    those aren't real events and are dropped.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    s = str(value).strip()
    if not s or s.upper() in ("N/A", "NA", "DISABLED", "-", "0"):
        return None
    # Common Volatility string form → ISO. Be forgiving: try a few shapes.
    for fmt in (
        "%Y-%m-%d %H:%M:%S.%f %z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            return datetime.strptime(s.replace("UTC", "").strip(), fmt).isoformat()
        except ValueError:
            continue
    # Last resort: if it already looks ISO-ish, keep the leading portion.
    if s[:4].isdigit() and "-" in s[:10]:
        return s.replace(" ", "T")[:26]
    return None
