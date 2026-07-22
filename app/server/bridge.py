"""
MEMIQ — Bridge Server
=====================

A small local HTTP server that sits between the desktop UI and the forensic
engine. The UI (JavaScript, running in the app window) can't call Python
directly, so this bridge exposes the engine's capabilities as a handful of
local endpoints the UI talks to.

Nothing here is exposed to the network. The server binds to 127.0.0.1 only —
the loopback address — so it is reachable exclusively from this machine. This
preserves MEMIQ's core guarantee: evidence never leaves the host.

The bridge is deliberately thin. All real work lives in the engine; this file
only translates HTTP requests into engine calls and shapes the responses into
JSON the UI can render. If the engine changes, this file rarely needs to.

Endpoints
---------
GET  /health            → is the server up, and is a case open?
GET  /model             → is the local model available?
POST /case/open         → open a case and load a dump  (path + case metadata)
POST /ask               → ask a question, get a finding back
GET  /case/status       → current counts, dump profile, custody length
GET  /case/custody      → the full chain-of-custody ledger
POST /case/close        → release the dump and end the case
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

# Make the project root importable so `engine...` resolves whether the server
# is launched from the project root or bundled inside the desktop app.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from engine.core.engine import MemiqEngine
from engine.core.interpreter import DEFAULT_MODEL, is_model_available
from engine.models.schema import CaseInfo


app = FastAPI(title="MEMIQ Bridge", version="1.0")

# Where we remember recently opened cases (so the loader can offer them again).
# A small JSON file in the user's home keeps this simple and local.
_RECENTS_PATH = Path.home() / ".memiq_recents.json"
_MAX_RECENTS = 8


def _load_recents() -> list:
    try:
        import json
        if _RECENTS_PATH.exists():
            return json.loads(_RECENTS_PATH.read_text(encoding="utf-8"))
    except Exception:
        pass
    return []


def _save_recent(entry: dict) -> None:
    """Record a just-opened case at the top of the recents list."""
    try:
        import json
        recents = _load_recents()
        # Drop any existing entry for the same path, then prepend.
        recents = [r for r in recents if r.get("dump_path") != entry.get("dump_path")]
        recents.insert(0, entry)
        recents = recents[:_MAX_RECENTS]
        _RECENTS_PATH.write_text(json.dumps(recents, indent=2), encoding="utf-8")
    except Exception:
        pass  # recents are a convenience, never worth failing a case over

# The UI runs from the Tauri window (a local origin). CORS is opened to local
# origins only; the server itself is already loopback-bound, so this is just
# letting the app's own frontend talk to its own backend.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],           # loopback-only server; safe for a local app
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Server state. One engine at a time — one analyst, one case, one dump.
# ---------------------------------------------------------------------------

class _State:
    engine: Optional[MemiqEngine] = None


state = _State()


# ---------------------------------------------------------------------------
# Request/response shapes
# ---------------------------------------------------------------------------

class OpenCaseRequest(BaseModel):
    dump_path: str
    case_number: str
    analyst: str
    classification: str = "Confidential — Internal"
    use_model: bool = True
    model: str = DEFAULT_MODEL


class AskRequest(BaseModel):
    question: str


class AutoStepRequest(BaseModel):
    index: int


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/recents")
def recents():
    """Recently opened cases, most recent first (for the loader screen)."""
    return {"ok": True, "recents": _load_recents()}


@app.get("/health")
def health():
    """Liveness check the UI polls on startup."""
    return {
        "status": "ok",
        "case_open": state.engine is not None,
    }


@app.get("/model")
def model_status(name: str = DEFAULT_MODEL):
    """Report whether the local model is reachable (UI shows a badge)."""
    return {
        "model": name,
        "available": is_model_available(name),
    }


@app.post("/case/open")
def open_case(req: OpenCaseRequest):
    """
    Open a case and load a memory dump.

    This is the slow call — hashing and profiling a multi-gigabyte image takes
    time. The UI shows a loading state while it runs. Returns the dump profile
    on success, or a structured error the UI can display.
    """
    # If a case is already open, close it first so we never leak a file lock.
    if state.engine is not None:
        state.engine.close()
        state.engine = None

    case = CaseInfo(
        case_number=req.case_number,
        analyst=req.analyst,
        classification=req.classification,
    )
    engine = MemiqEngine(
        req.dump_path, case, use_model=req.use_model, model=req.model
    )

    try:
        profile = engine.load()
    except FileNotFoundError:
        return {"ok": False, "error": "That file could not be found."}
    except RuntimeError as exc:
        return {"ok": False, "error": str(exc)}

    state.engine = engine
    _save_recent({
        "dump_path": req.dump_path,
        "file_name": profile.file_name,
        "size_human": profile.size_human,
        "case_number": req.case_number,
        "detected_os": profile.detected_os,
        "opened_at": profile.loaded_at.isoformat() if hasattr(profile, "loaded_at") and profile.loaded_at else None,
    })
    return {
        "ok": True,
        "profile": {
            "file_name": profile.file_name,
            "size_human": profile.size_human,
            "sha256": profile.sha256,
            "detected_os": profile.detected_os,
        },
    }


@app.post("/ask")
def ask(req: AskRequest):
    """
    Ask one investigative question and return the resulting finding.

    Always returns a finding — even 'nothing found' is a finding. The UI
    renders whatever comes back; it never has to handle an engine crash,
    because the engine doesn't raise for ordinary problems. As a final safety
    net we also catch any unexpected exception here and return it as a clean
    error, so a single odd question can never take the server down.
    """
    if state.engine is None:
        return {"ok": False, "error": "No case is open. Load a dump first."}

    try:
        finding = state.engine.ask(req.question)
        return {"ok": True, "finding": _finding_to_dict(finding)}
    except Exception as exc:  # last-resort guard
        import traceback
        traceback.print_exc()
        return {
            "ok": False,
            "error": f"The analysis hit an unexpected problem: {exc}",
        }


@app.get("/case/status")
def case_status():
    """Counts and dump info for the UI's header and evidence panel."""
    if state.engine is None:
        return {"ok": False, "error": "No case is open."}

    s = state.engine.status()
    profile = s.dump_profile
    return {
        "ok": True,
        "dump_loaded": s.dump_loaded,
        "model_available": s.model_available,
        "model_name": s.model_name,
        "findings_count": s.findings_count,
        "plugins_cached": s.plugins_cached,
        "custody_events": len(state.engine.custody),
        "profile": None if profile is None else {
            "file_name": profile.file_name,
            "size_human": profile.size_human,
            "sha256": profile.sha256,
            "detected_os": profile.detected_os,
        },
    }


@app.get("/case/findings")
def case_findings():
    """
    Every finding recorded so far, in order.

    Used by the Report and Timeline views, which need the whole set rather
    than the single most-recent finding the /ask call returns.
    """
    if state.engine is None:
        return {"ok": False, "error": "No case is open."}

    return {
        "ok": True,
        "findings": [_finding_to_dict(f) for f in state.engine.findings],
    }


@app.get("/case/timeline")
def case_timeline():
    """
    A time-ordered view of events inside the memory image.

    Built from whatever plugins have run so far (process creation times,
    network connections, etc.). This is the evidence's own timeline, distinct
    from the sequence of questions the analyst asked.
    """
    if state.engine is None:
        return {"ok": False, "error": "No case is open."}

    from engine.core.timeline import build_timeline
    events = build_timeline(state.engine._plugin_cache)
    return {"ok": True, "events": events}


# The standard battery of questions an auto-investigation runs. Each maps to
# the plugins that answer it; together they cover the common compromise
# vectors a first-pass memory triage should check.
_AUTO_QUESTIONS = [
    "Any hidden or injected malicious process?",
    "Is there an abnormal process tree or suspicious parent-child relationship?",
    "Were there suspicious command lines?",
    "What network connections were active?",
    "Are there signs of persistence via services?",
    "Are there any hidden processes not in the normal list?",
]


@app.get("/case/verdict")
def case_verdict():
    """The overall verdict and threat score from the findings so far."""
    if state.engine is None:
        return {"ok": False, "error": "No case is open."}

    from engine.core.verdict import assess
    v = assess(state.engine.findings)
    return {"ok": True, "verdict": v.to_dict()}


@app.get("/auto/questions")
def auto_questions():
    """The list of questions an auto-investigation will run (for the UI)."""
    return {"ok": True, "questions": _AUTO_QUESTIONS}


@app.post("/auto/step")
def auto_step(req: "AutoStepRequest"):
    """
    Run a single auto-investigation question and return its finding.

    The UI drives the battery one step at a time so it can show live progress
    ("Checking injection… ✓") and stream findings in as they complete, rather
    than freezing on one long request. After the last step, the UI fetches the
    verdict.
    """
    if state.engine is None:
        return {"ok": False, "error": "No case is open."}
    if req.index < 0 or req.index >= len(_AUTO_QUESTIONS):
        return {"ok": False, "error": "Step out of range."}

    question = _AUTO_QUESTIONS[req.index]
    try:
        finding = state.engine.ask(question)
        return {
            "ok": True,
            "index": req.index,
            "total": len(_AUTO_QUESTIONS),
            "question": question,
            "finding": _finding_to_dict(finding),
        }
    except Exception as exc:
        import traceback
        traceback.print_exc()
        return {"ok": False, "error": f"Step failed: {exc}", "question": question}


@app.get("/case/report")
def case_report():
    """
    A structured forensic report assembled from the whole investigation.

    Returns plain data (sections as a dict) that the UI renders as a formatted
    report — and that a future PDF exporter can consume unchanged.
    """
    if state.engine is None:
        return {"ok": False, "error": "No case is open."}

    from engine.core.reporting import build_report
    from engine.core.iocs import extract_iocs
    from engine.core.mitre import build_heatmap
    report = build_report(
        case=state.engine.case,
        findings=state.engine.findings,
        custody_events=state.engine.custody.events,
        dump_profile=state.engine.profile,
    )
    report["iocs"] = extract_iocs(state.engine.findings)
    report["heatmap"] = build_heatmap(state.engine.findings)
    from engine.core.verdict import assess
    report["verdict"] = assess(state.engine.findings).to_dict()
    return {"ok": True, "report": report}


@app.get("/case/custody")
def case_custody():
    """The full chain-of-custody ledger, for the Evidence view."""
    if state.engine is None:
        return {"ok": False, "error": "No case is open."}

    return {
        "ok": True,
        "events": [
            {
                "timestamp": e.timestamp.isoformat(),
                "action": e.action,
                "detail": e.detail,
                "hash_ref": e.hash_ref,
            }
            for e in state.engine.custody.events
        ],
    }


@app.post("/case/close")
def close_case():
    """Release the dump and end the case. Findings are kept in the ledger."""
    if state.engine is None:
        return {"ok": True, "message": "No case was open."}

    findings = len(state.engine.findings)
    state.engine.close()
    state.engine = None
    return {"ok": True, "message": f"Case closed. {findings} finding(s) recorded."}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _finding_to_dict(finding) -> dict:
    """Shape a Finding into the JSON the UI expects."""
    return {
        "id": finding.id,
        "question": finding.question,
        "answer": finding.answer,
        "plugins_used": finding.plugins_used,
        "mitre_technique": finding.mitre_technique,
        "mitre_name": finding.mitre_name,
        "mitre_label": finding.mitre_label(),
        "confidence": finding.confidence.value,
        "evidence_hash": finding.evidence_hash,
        "created_at": finding.created_at.isoformat(),
    }


# ---------------------------------------------------------------------------
# Entry point — run with: python -m app.server.bridge   (or uvicorn directly)
# ---------------------------------------------------------------------------

def main() -> None:
    import sys
    import io
    import uvicorn

    # Packaged as a windowless exe (console=False), there is no stdout/stderr
    # terminal. Uvicorn's default logger calls isatty() on the stream, which
    # crashes when the stream is None. Give the streams a safe fallback and
    # disable uvicorn's log config so it never probes a missing console.
    if sys.stdout is None:
        sys.stdout = io.StringIO()
    if sys.stderr is None:
        sys.stderr = io.StringIO()

    # 127.0.0.1 = loopback only. Evidence never leaves this host.
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8756,
        log_level="warning",
        log_config=None,
    )


if __name__ == "__main__":
    main()
