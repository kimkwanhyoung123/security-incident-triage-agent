r"""The LangGraph incident-triage agent.

Graph shape (a guarded ReAct loop):

    START -> investigate -> (has tool calls & under cap?) -> tools -> investigate
                          \-> (done or cap hit) ----------> conclude -> END

- ``investigate`` lets the model reason and request read-only tools.
- ``tools`` executes those calls behind the guardrails (allowlist, result
  clamping) and records each one for observability.
- ``conclude`` turns the gathered evidence into a schema-validated TriageReport.

Every LLM and tool call is timed and token-counted by the RunTracer, and the
loop is bounded by a hard iteration cap.
"""
from __future__ import annotations

import time
from types import SimpleNamespace
from typing import Annotated, Optional, TypedDict

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages

from .config import Config, config as default_config
from .guardrails import clamp_tool_result, is_tool_allowed, validate_report
from .llm import build_llm
from .log_store import LogStore
from .models import Alert, TriageReport
from .observability import RunTracer
from .prompts import CONCLUDE_SYSTEM, INVESTIGATE_SYSTEM
from .tools import build_tools


class TriageState(TypedDict):
    messages: Annotated[list, add_messages]
    alert: dict
    iterations: int
    report: Optional[dict]


class TriageAgent:
    def __init__(self, store: LogStore, cfg: Config = default_config):
        self.cfg = cfg
        self.store = store
        self.tools = build_tools(store)
        self.tool_map = {t.name: t for t in self.tools}
        self.llm = build_llm(cfg)
        self.llm_with_tools = self.llm.bind_tools(self.tools)
        self._tracer: Optional[RunTracer] = None
        self.graph = self._build_graph()

    # -- nodes -------------------------------------------------------------
    def _investigate(self, state: TriageState) -> dict:
        t0 = time.perf_counter()
        response = self.llm_with_tools.invoke(state["messages"])
        self._tracer.record_llm("investigate", time.perf_counter() - t0, response)
        self._tracer.bump_iteration()
        return {"messages": [response], "iterations": state["iterations"] + 1}

    def _run_tools(self, state: TriageState) -> dict:
        last = state["messages"][-1]
        results: list[ToolMessage] = []
        for call in getattr(last, "tool_calls", []) or []:
            name, args, call_id = call["name"], call.get("args", {}), call["id"]
            if not is_tool_allowed(name):
                self._tracer.record_guardrail(f"blocked disallowed tool '{name}'")
                results.append(ToolMessage(
                    content=f'{{"error": "tool {name} is not permitted"}}',
                    tool_call_id=call_id, name=name))
                continue
            tool = self.tool_map[name]
            t0 = time.perf_counter()
            try:
                raw = tool.invoke(args)
                out = clamp_tool_result(str(raw))
                self._tracer.record_tool(name, args, time.perf_counter() - t0,
                                         ok=True, result=out)
            except Exception as exc:  # tool-level failure must not crash the run
                out = f'{{"error": "{type(exc).__name__}: {exc}"}}'
                self._tracer.record_tool(name, args, time.perf_counter() - t0,
                                         ok=False, error=str(exc))
            results.append(ToolMessage(content=out, tool_call_id=call_id, name=name))
        return {"messages": results}

    def _conclude(self, state: TriageState) -> dict:
        digest = self._build_digest(state["messages"])
        alert = state["alert"]
        prompt = [
            SystemMessage(content=CONCLUDE_SYSTEM),
            HumanMessage(content=(
                f"ALERT:\n{alert}\n\nINVESTIGATION NOTES:\n{digest}\n\n"
                "Produce the triage report now."
            )),
        ]
        structured = self.llm.with_structured_output(TriageReport)
        t0 = time.perf_counter()
        try:
            raw = structured.invoke(prompt)
        except Exception as exc:
            self._tracer.record_guardrail(f"structured-output call failed: {exc}")
            raw = None
        report, guard_msg = validate_report(raw)
        self._tracer.record_llm_estimated("conclude", time.perf_counter() - t0,
                                          report.model_dump_json())
        if guard_msg:
            self._tracer.record_guardrail(guard_msg)
        return {"report": report.model_dump()}

    # -- routing -----------------------------------------------------------
    def _route(self, state: TriageState) -> str:
        last = state["messages"][-1]
        wants_tools = bool(getattr(last, "tool_calls", None))
        if wants_tools and state["iterations"] < self.cfg.max_iterations:
            return "tools"
        if wants_tools:  # cap hit while still requesting tools
            self._tracer.record_guardrail(
                f"iteration cap ({self.cfg.max_iterations}) reached; forcing conclusion")
        return "conclude"

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _build_digest(messages: list, max_chars: int = 9000,
                      per_result_chars: int = 1800) -> str:
        """Compose the evidence digest for the conclusion step.

        The analyst's own reasoning notes are always kept in full (they are the
        synthesis). Raw tool results are kept in chronological order — earliest
        first, since an attack chain starts at the beginning — and each is bounded
        so one noisy timeline can't crowd the signal out of the budget.
        """
        notes: list[str] = []
        evidence: list[str] = []
        for msg in messages:
            if isinstance(msg, AIMessage):
                if msg.content:
                    notes.append(f"[analyst] {msg.content}")
                for call in getattr(msg, "tool_calls", []) or []:
                    notes.append(f"[tool-call] {call['name']}({call.get('args', {})})")
            elif isinstance(msg, ToolMessage):
                content = msg.content
                if len(content) > per_result_chars:
                    content = content[:per_result_chars] + "…[truncated]"
                evidence.append(f"[tool-result:{msg.name}] {content}")
        notes_text = "\n".join(notes)
        evidence_text = "\n".join(evidence)
        # Reserve at least half the budget for tool evidence; notes get the rest.
        notes_budget = max_chars - min(len(evidence_text), max_chars // 2)
        digest = notes_text[:notes_budget] + "\n\n" + evidence_text
        return digest[:max_chars]

    def _build_graph(self):
        g = StateGraph(TriageState)
        g.add_node("investigate", self._investigate)
        g.add_node("tools", self._run_tools)
        g.add_node("conclude", self._conclude)
        g.add_edge(START, "investigate")
        g.add_conditional_edges("investigate", self._route,
                                {"tools": "tools", "conclude": "conclude"})
        g.add_edge("tools", "investigate")
        g.add_edge("conclude", END)
        return g.compile()

    # -- public API --------------------------------------------------------
    def run(self, alert: dict) -> tuple[TriageReport, RunTracer]:
        alert = Alert.model_validate(alert).model_dump()
        self._tracer = RunTracer(alert_id=alert["alert_id"], model=self.cfg.ollama_model)
        initial: TriageState = {
            "messages": [
                SystemMessage(content=INVESTIGATE_SYSTEM),
                HumanMessage(content=f"Triage this alert:\n{alert}"),
            ],
            "alert": alert,
            "iterations": 0,
            "report": None,
        }
        recursion_limit = self.cfg.max_iterations * 2 + 5
        final = self.graph.invoke(initial, config={"recursion_limit": recursion_limit})
        report = TriageReport.model_validate(final["report"])
        self._tracer.finish(verdict=report.verdict)
        return report, self._tracer
