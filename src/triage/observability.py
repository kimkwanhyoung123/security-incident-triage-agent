"""Per-run tracing and metrics.

Production FDE work lives and dies on observability: every LLM call and every
tool call is timed and token-counted, and the whole trace is persisted so a run
can be replayed and debugged after the fact. The tracer is model-agnostic — it
reads token usage from LangChain's ``usage_metadata`` when the backend supplies
it and falls back to a character-based estimate otherwise.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


def _estimate_tokens(text: str) -> int:
    # ~4 chars/token is a reasonable rule of thumb when no exact count is given.
    return max(1, len(text) // 4)


@dataclass
class LLMCall:
    node: str
    latency_s: float
    input_tokens: int
    output_tokens: int
    estimated: bool


@dataclass
class ToolCall:
    name: str
    args: dict
    latency_s: float
    ok: bool
    error: Optional[str] = None
    result_preview: str = ""


@dataclass
class RunTrace:
    alert_id: str
    model: str
    started_at: str
    llm_calls: list[LLMCall] = field(default_factory=list)
    tool_calls: list[ToolCall] = field(default_factory=list)
    iterations: int = 0
    finished_at: Optional[str] = None
    wall_time_s: float = 0.0
    verdict: Optional[str] = None
    guardrail_events: list[str] = field(default_factory=list)

    # -- aggregates --------------------------------------------------------
    @property
    def total_input_tokens(self) -> int:
        return sum(c.input_tokens for c in self.llm_calls)

    @property
    def total_output_tokens(self) -> int:
        return sum(c.output_tokens for c in self.llm_calls)

    @property
    def tool_call_count(self) -> int:
        return len(self.tool_calls)

    @property
    def tool_error_count(self) -> int:
        return sum(1 for c in self.tool_calls if not c.ok)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["summary"] = {
            "llm_calls": len(self.llm_calls),
            "total_input_tokens": self.total_input_tokens,
            "total_output_tokens": self.total_output_tokens,
            "tool_calls": self.tool_call_count,
            "tool_errors": self.tool_error_count,
            "iterations": self.iterations,
            "wall_time_s": round(self.wall_time_s, 2),
        }
        return d


class RunTracer:
    """Collects a RunTrace over the life of one investigation."""

    def __init__(self, alert_id: str, model: str):
        self.trace = RunTrace(
            alert_id=alert_id,
            model=model,
            started_at=datetime.now(timezone.utc).isoformat(),
        )
        self._t0 = time.perf_counter()

    def record_llm(self, node: str, latency_s: float, response: Any) -> None:
        usage = getattr(response, "usage_metadata", None) or {}
        if usage.get("input_tokens") is not None:
            in_tok = int(usage.get("input_tokens", 0))
            out_tok = int(usage.get("output_tokens", 0))
            estimated = False
        else:
            text = getattr(response, "content", "") or ""
            in_tok = 0
            out_tok = _estimate_tokens(str(text))
            estimated = True
        self.trace.llm_calls.append(
            LLMCall(node=node, latency_s=round(latency_s, 3),
                    input_tokens=in_tok, output_tokens=out_tok, estimated=estimated)
        )

    def record_llm_estimated(self, node: str, latency_s: float, output_text: str) -> None:
        """Record an LLM call whose response object isn't an AIMessage
        (e.g. structured-output calls that return a parsed model)."""
        self.trace.llm_calls.append(
            LLMCall(node=node, latency_s=round(latency_s, 3), input_tokens=0,
                    output_tokens=_estimate_tokens(output_text), estimated=True)
        )

    def record_tool(self, name: str, args: dict, latency_s: float, ok: bool,
                    result: Any = None, error: Optional[str] = None) -> None:
        preview = "" if result is None else str(result)
        if len(preview) > 300:
            preview = preview[:300] + "…"
        self.trace.tool_calls.append(
            ToolCall(name=name, args=args, latency_s=round(latency_s, 3),
                     ok=ok, error=error, result_preview=preview)
        )

    def record_guardrail(self, message: str) -> None:
        self.trace.guardrail_events.append(message)

    def bump_iteration(self) -> None:
        self.trace.iterations += 1

    def finish(self, verdict: Optional[str]) -> RunTrace:
        self.trace.finished_at = datetime.now(timezone.utc).isoformat()
        self.trace.wall_time_s = time.perf_counter() - self._t0
        self.trace.verdict = verdict
        return self.trace

    def save(self, runs_dir: Path) -> Path:
        runs_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out = runs_dir / f"{self.trace.alert_id}-{stamp}.json"
        out.write_text(json.dumps(self.trace.to_dict(), ensure_ascii=False, indent=2),
                       encoding="utf-8")
        return out
