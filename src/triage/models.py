"""Typed models for events, alerts, and the structured triage report.

The TriageReport schema is the agent's contract with the outside world: the
final output is validated against it, so a malformed or hallucinated field is
caught as a guardrail rather than shipped downstream.
"""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

Verdict = Literal["true_positive", "false_positive", "inconclusive"]
Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]


class LogEvent(BaseModel):
    """A single security event as returned to the agent (internal fields stripped)."""

    id: str
    ts: str
    source: str
    host: str
    action: str
    detail: str
    severity: str
    user: Optional[str] = None
    src_ip: Optional[str] = None
    bytes_out: Optional[int] = None


class Alert(BaseModel):
    """The signal that triggers a triage investigation."""

    alert_id: str
    created_at: str
    title: str
    signal: str
    entity: dict
    summary: str


class TriageReport(BaseModel):
    """The structured verdict the agent must produce."""

    verdict: Verdict = Field(description="Whether the alert reflects a real incident.")
    severity: Severity = Field(description="Business impact severity.")
    root_cause: str = Field(description="One or two sentences: the underlying cause.")
    attack_chain: list[str] = Field(
        default_factory=list,
        description="Ordered steps of what happened, earliest first.",
    )
    key_evidence: list[str] = Field(
        default_factory=list,
        description="Event ids or concrete facts that support the verdict.",
    )
    affected_assets: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    confidence: Confidence = Field(description="Confidence in this verdict.")
