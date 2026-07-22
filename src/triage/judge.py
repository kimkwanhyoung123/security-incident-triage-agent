"""LLM-as-judge: semantic grading of a triage report against ground truth.

Keyword matching is brittle — a report can be correct and still miss the exact
word the rubric expected. A judge model reads the report and the ground truth and
decides whether the stated root cause *means* the same thing.

Two deliberate choices:
  - The judge runs on a **different local model** than the agent, so the system
    isn't grading its own output (self-preference bias).
  - The judge returns a structured verdict validated against a schema; if it
    fails to produce one, the result is reported as an error rather than being
    silently counted as a pass.

It runs locally through Ollama, so evaluation costs nothing to run.
"""
from __future__ import annotations

import time
from typing import Optional

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_ollama import ChatOllama
from pydantic import BaseModel, Field

from .config import Config
from .models import TriageReport

JUDGE_SYSTEM = """\
You are grading a SOC analyst's triage report against the known ground truth for \
an alert. You are strict but fair: judge meaning, not wording.

Decide two things:
1. root_cause_correct — does the report's root cause describe the SAME underlying \
cause as the ground truth? Different words are fine; a different cause is not. \
If the report is vague to the point of saying nothing, mark it false.
2. grounded — does the report cite specific evidence (event ids, hosts, users, \
IPs, counts) rather than asserting conclusions with no support?

Return your judgement in the required structure. Keep the reason to one sentence.
"""


class JudgeVerdict(BaseModel):
    root_cause_correct: bool = Field(
        description="True if the reported root cause means the same as ground truth."
    )
    grounded: bool = Field(
        description="True if the report cites concrete evidence."
    )
    reason: str = Field(description="One sentence explaining the judgement.")


class JudgeResult(BaseModel):
    """What the harness records for one graded report."""

    root_cause_correct: bool = False
    grounded: bool = False
    reason: str = ""
    ok: bool = True          # False when the judge itself failed
    latency_s: float = 0.0


class ReportJudge:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.llm = ChatOllama(
            model=cfg.judge_model,
            base_url=cfg.ollama_base_url,
            temperature=0,
            num_ctx=8192,
        ).with_structured_output(JudgeVerdict)

    def grade(self, alert: dict, report: TriageReport, ground_truth: dict) -> JudgeResult:
        prompt = [
            SystemMessage(content=JUDGE_SYSTEM),
            HumanMessage(content=(
                f"ALERT\ntitle: {alert.get('title')}\nsummary: {alert.get('summary')}\n\n"
                f"GROUND TRUTH\n"
                f"verdict: {ground_truth.get('verdict')}\n"
                f"severity: {ground_truth.get('severity')}\n"
                f"description: {ground_truth.get('notes')}\n"
                f"expected cause concepts: "
                f"{', '.join(ground_truth.get('root_cause_keywords', []))}\n\n"
                f"ANALYST REPORT\n"
                f"verdict: {report.verdict}\nseverity: {report.severity}\n"
                f"root_cause: {report.root_cause}\n"
                f"attack_chain: {report.attack_chain}\n"
                f"key_evidence: {report.key_evidence}\n"
            )),
        ]
        t0 = time.perf_counter()
        try:
            verdict: Optional[JudgeVerdict] = self.llm.invoke(prompt)
        except Exception as exc:
            return JudgeResult(ok=False, reason=f"judge failed: {exc}"[:200],
                               latency_s=time.perf_counter() - t0)
        if verdict is None:
            return JudgeResult(ok=False, reason="judge returned no structured verdict",
                               latency_s=time.perf_counter() - t0)
        return JudgeResult(
            root_cause_correct=verdict.root_cause_correct,
            grounded=verdict.grounded,
            reason=verdict.reason,
            ok=True,
            latency_s=time.perf_counter() - t0,
        )
