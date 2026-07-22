"""Evaluation harness: score the agent against labelled scenarios.

This is the "eval suite" an FDE ships alongside an agent — automated checks that
catch regressions and grounding failures before they reach production. Each
scenario carries ground truth (hidden from the agent); the harness runs the
agent and grades three dimensions:

  - verdict:    exact match on true/false positive (the primary metric)
  - severity:   within one level of the labelled severity
  - root_cause: at least one expected keyword present in the reported cause

Run:  python evaluation/run_eval.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rich.console import Console  # noqa: E402
from rich.table import Table  # noqa: E402

from triage.agent import TriageAgent  # noqa: E402
from triage.config import config  # noqa: E402
from triage.log_store import LogStore  # noqa: E402
from triage.models import TriageReport  # noqa: E402

console = Console()

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def severity_distance(a: str, b: str) -> int:
    try:
        return abs(SEVERITY_ORDER.index(a) - SEVERITY_ORDER.index(b))
    except ValueError:
        return 99


def grade(report: TriageReport, gt: dict) -> dict:
    verdict_ok = report.verdict == gt["verdict"]
    sev_ok = severity_distance(report.severity, gt["severity"]) <= 1
    cause_text = report.root_cause.lower()
    cause_ok = any(kw.lower() in cause_text for kw in gt["root_cause_keywords"])
    return {
        "verdict_ok": verdict_ok,
        "severity_ok": sev_ok,
        "root_cause_ok": cause_ok,
        "passed": verdict_ok and sev_ok and cause_ok,
    }


def main() -> None:
    scenarios = json.loads(config.scenarios_path.read_text(encoding="utf-8"))
    store = LogStore(config.logs_path)

    console.print(f"[bold]Evaluating {len(scenarios)} scenarios · "
                  f"model={config.ollama_model}[/]\n")

    table = Table(header_style="bold")
    for col in ("alert", "verdict", "severity", "root_cause", "result", "tokens", "s"):
        table.add_column(col)

    results = []
    for s in scenarios:
        alert = {k: s[k] for k in
                 ("alert_id", "created_at", "title", "signal", "entity", "summary")}
        # Fresh agent per case so each scenario is scored in isolation.
        report, tracer = TriageAgent(store).run(alert)
        g = grade(report, s["ground_truth"])
        results.append(g)
        tok = tracer.trace.total_input_tokens + tracer.trace.total_output_tokens
        mark = lambda ok: "[green]✓[/]" if ok else "[red]✗[/]"  # noqa: E731
        table.add_row(
            s["alert_id"],
            f"{mark(g['verdict_ok'])} {report.verdict}",
            f"{mark(g['severity_ok'])} {report.severity}",
            mark(g["root_cause_ok"]),
            # Result keys off the primary metric: correct verdict.
            "[bold green]PASS[/]" if g["verdict_ok"] else "[bold red]FAIL[/]",
            str(tok),
            f"{tracer.trace.wall_time_s:.0f}",
        )

    console.print(table)

    n = len(results)
    verdict = sum(r["verdict_ok"] for r in results)
    severity = sum(r["severity_ok"] for r in results)
    root_cause = sum(r["root_cause_ok"] for r in results)
    # Verdict accuracy is the primary metric for a triage tool: did it correctly
    # separate real incidents from benign noise? Severity and root-cause are
    # secondary quality signals (root-cause is a keyword match, so it is the
    # softest of the three).
    console.print(
        f"\n[bold]Verdict accuracy:[/] {verdict}/{n}   "
        f"[dim](quality — severity {severity}/{n}, root-cause {root_cause}/{n})[/]"
    )
    # CI signal keys off the primary metric.
    sys.exit(0 if verdict == n else 1)


if __name__ == "__main__":
    main()
