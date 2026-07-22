"""
MEMIQ Engine — Evidence Manager
================================

Handles the two things that make MEMIQ forensically sound rather than just
a convenient analysis tool:

  1. Integrity hashing  — every dump and every piece of evidence is
     SHA-256 hashed, so tampering is detectable.

  2. Chain of custody   — every meaningful action is logged in order,
     producing an auditable record of the investigation itself.

Nothing in here talks to Volatility or the LLM. It is deliberately simple
and dependency-free so it can be trusted and tested in isolation.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Optional

from ..models.schema import CustodyEvent


# Read the dump in chunks so we never load a multi-GB file into memory.
_CHUNK_SIZE = 8 * 1024 * 1024   # 8 MB


def hash_file(file_path: str, *, chunk_size: int = _CHUNK_SIZE) -> str:
    """
    Compute the SHA-256 of a file on disk, streaming it in chunks.

    Memory dumps are large (often several GB). Reading the whole file at
    once would be wasteful and could fail on constrained forensic
    workstations, so we stream it.

    Returns the hex digest string.
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Cannot hash — file not found: {file_path}")

    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def hash_text(text: str) -> str:
    """
    Compute the SHA-256 of a string (used for hashing raw evidence output).

    Encoded as UTF-8 first. Empty string produces the well-known SHA-256
    of empty input, which is fine — it is still deterministic and verifiable.
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def short_hash(full_hash: str, *, head: int = 6, tail: int = 6) -> str:
    """
    Shorten a hash for display, e.g. 'a3f9c1…7b2e40'.

    The full hash is always kept in the data model; this is purely for
    showing to a human without dominating the screen.
    """
    if len(full_hash) <= head + tail:
        return full_hash
    return f"{full_hash[:head]}…{full_hash[-tail:]}"


class CustodyLedger:
    """
    An append-only record of the investigation.

    Every action the engine takes on a case appends an event here. The
    ledger can only grow — there is no method to edit or delete an event,
    by design. This is what an auditor or a court would want to see.
    """

    def __init__(self) -> None:
        self._events: list[CustodyEvent] = []

    def record(
        self,
        action: str,
        detail: str = "",
        hash_ref: Optional[str] = None,
    ) -> CustodyEvent:
        """
        Append a new custody event and return it.

        `action` is a short machine-ish key (e.g. "dump_loaded",
        "plugin_run", "finding_created"). `detail` is human-readable.
        """
        event = CustodyEvent(action=action, detail=detail, hash_ref=hash_ref)
        self._events.append(event)
        return event

    @property
    def events(self) -> list[CustodyEvent]:
        """A read-only view of the ledger (returns a copy)."""
        return list(self._events)

    def __len__(self) -> int:
        return len(self._events)

    def verify_order(self) -> bool:
        """
        Sanity check: confirm events are in non-decreasing time order.

        Because the ledger is append-only and timestamps are assigned at
        append time, this should always be true. If it ever isn't, that is
        a strong signal something has tampered with the ledger.
        """
        timestamps = [e.timestamp for e in self._events]
        return all(
            earlier <= later
            for earlier, later in zip(timestamps, timestamps[1:])
        )
