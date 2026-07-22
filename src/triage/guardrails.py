"""Guardrails that bound what the agent can do and validate what it produces.

Three independent controls, mirroring how an FDE would harden a customer-facing
agent:

1. Read-only tool surface — an allowlist. The agent physically cannot take a
   destructive action because no such tool is registered, and the executor
   rejects any tool name outside the allowlist as defence in depth.
2. Bounded loop — a hard iteration cap enforced by the graph.
3. Validated output — the final report must parse against the TriageReport
   schema; anything else is replaced with a safe "inconclusive" fallback rather
   than shipped downstream.
"""
from __future__ import annotations

import json
from typing import Any

from pydantic import ValidationError

from .models import TriageReport

# The only tools the agent is ever allowed to call. All are read-only.
ALLOWED_TOOLS: frozenset[str] = frozenset(
    {"search_logs", "get_timeline", "lookup_ip", "get_asset", "get_user"}
)

MAX_TOOL_RESULT_CHARS = 4000


def is_tool_allowed(name: str) -> bool:
    return name in ALLOWED_TOOLS


def clamp_tool_result(text: str) -> str:
    if len(text) > MAX_TOOL_RESULT_CHARS:
        return text[:MAX_TOOL_RESULT_CHARS] + "\n…[truncated]"
    return text


def fallback_report(reason: str) -> TriageReport:
    """A safe report used when the model fails to produce a valid one."""
    return TriageReport(
        verdict="inconclusive",
        severity="medium",
        root_cause=f"Automated triage could not reach a validated conclusion: {reason}",
        attack_chain=[],
        key_evidence=[],
        affected_assets=[],
        recommended_actions=["Escalate to a human analyst for manual review."],
        confidence="low",
    )


def validate_report(raw: Any) -> tuple[TriageReport, str | None]:
    """Coerce a model output into a TriageReport.

    Returns (report, guardrail_message). ``guardrail_message`` is non-None when
    the fallback had to be used, so the tracer can record that a guardrail fired.
    """
    if isinstance(raw, TriageReport):
        return raw, None
    try:
        if isinstance(raw, str):
            raw = json.loads(raw)
        return TriageReport.model_validate(raw), None
    except (ValidationError, json.JSONDecodeError, TypeError) as exc:
        return fallback_report(str(exc)[:200]), f"invalid report replaced by fallback: {exc}"
