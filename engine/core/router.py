"""
MEMIQ Engine — Question Router
===============================

Turns a natural-language investigative question into a concrete list of
Volatility plugins to run.

Two routing strategies, in priority order:

  1. Offline keyword router (always available)
     Scores every plugin against the question using the keyword hints in
     the registry. Deterministic, instant, and needs no model. This is the
     default and guarantees MEMIQ works in an air-gapped forensic lab.

  2. Local-model router (optional enhancement)
     If a local language model is wired in, it can refine or override the
     keyword result for ambiguous questions. It is never *required*.

The router deliberately errs toward including a plugin when unsure — a
missed plugin means a missed finding, which is worse than running one
extra plugin.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from . import plugins


# A small set of very common words we don't want to match on.
_STOPWORDS = {
    "the", "a", "an", "is", "are", "was", "were", "any", "did", "do", "does",
    "in", "on", "at", "of", "to", "for", "and", "or", "with", "this", "that",
    "there", "were", "been", "have", "has", "what", "which", "show", "me",
    "tell", "find", "look", "check", "see", "during", "when", "how", "it",
}


@dataclass
class RouteResult:
    """
    The outcome of routing a question.

    plugin_keys   ordered list of plugin keys to run
    method        "keyword" or "model" — how the decision was made
    rationale     short human-readable explanation (useful for the UI and
                  for the custody log)
    """
    plugin_keys: list[str]
    method: str
    rationale: str


def _tokenize(question: str) -> list[str]:
    """Lowercase, split into words, drop stopwords and very short tokens."""
    words = re.findall(r"[a-zA-Z0-9.]+", question.lower())
    return [w for w in words if w not in _STOPWORDS and len(w) > 2]


def _score_plugin(spec: plugins.PluginSpec, tokens: list[str], question_lc: str) -> int:
    """
    Score how relevant a plugin is to the question.

    Scoring is intentionally simple and explainable:
      +3  a keyword phrase appears verbatim in the question
      +2  a single keyword token matches a question token
      +1  the plugin label word appears in the question
    """
    score = 0
    token_set = set(tokens)

    for kw in spec.keywords:
        if " " in kw:
            # multi-word keyword — check the whole phrase
            if kw in question_lc:
                score += 3
        else:
            if kw in token_set:
                score += 2

    # Label words (e.g. "process", "network") give a light nudge
    for label_word in spec.label.lower().split():
        if len(label_word) > 3 and label_word in token_set:
            score += 1

    return score


def route_by_keywords(question: str) -> RouteResult:
    """
    The always-available offline router.

    Scores every plugin, keeps those with a positive score, ordered by
    score (highest first). If nothing scores, falls back to a sensible
    default triage set so the analyst still gets something useful.
    """
    tokens = _tokenize(question)
    question_lc = question.lower()

    scored: list[tuple[int, plugins.PluginSpec]] = []
    for spec in plugins.REGISTRY.values():
        s = _score_plugin(spec, tokens, question_lc)
        if s > 0:
            scored.append((s, spec))

    if not scored:
        # Nothing matched — give a broad triage baseline rather than nothing.
        default = [
            "windows.pslist.PsList",
            "windows.pstree.PsTree",
            "windows.malfind.Malfind",
        ]
        return RouteResult(
            plugin_keys=default,
            method="keyword",
            rationale="No specific match; running a default triage set "
                      "(process list, tree, and injection scan).",
        )

    # Highest score first; tie-break by registry order (stable sort).
    scored.sort(key=lambda pair: pair[0], reverse=True)
    keys = [spec.key for _, spec in scored]

    top_labels = ", ".join(plugins.get(k).label for k in keys[:3])
    return RouteResult(
        plugin_keys=keys,
        method="keyword",
        rationale=f"Matched on keywords → {top_labels}"
                  + ("…" if len(keys) > 3 else "") + ".",
    )


def route(question: str, *, model_router=None) -> RouteResult:
    """
    Public entry point. Routes a question to plugins.

    If `model_router` is provided (a callable that takes the question and
    the plugin catalog and returns a list of plugin keys), it is used to
    refine the result. Otherwise the keyword router is used alone.

    The model is treated as advisory: we validate its suggestions against
    the registry and fall back to keyword routing if it returns nothing
    usable. This keeps the engine robust and fully functional offline.
    """
    keyword_result = route_by_keywords(question)

    if model_router is None:
        return keyword_result

    try:
        suggested = model_router(question, plugins.catalog_for_prompt())
        # Keep only keys the registry actually knows about.
        valid = [k for k in suggested if k in plugins.REGISTRY]
        if valid:
            return RouteResult(
                plugin_keys=valid,
                method="model",
                rationale="Selected by local model based on question intent.",
            )
    except Exception:
        # Any model failure silently degrades to the reliable keyword path.
        pass

    return keyword_result
