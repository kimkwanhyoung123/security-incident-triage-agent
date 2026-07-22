"""CLI entrypoint: run the triage agent against an alert and print the result.

Examples:
    python run.py --list                 # list available alerts
    python run.py --alert ALRT-1001      # triage one alert
    python run.py --all                  # triage every scenario alert
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Make the `triage` package importable without an install step.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from rich.console import Console  # noqa: E402
from rich.panel import Panel  # noqa: E402
from rich.table import Table  # noqa: E402

from triage.agent import TriageAgent  # noqa: E402
from triage.config import config  # noqa: E402
from triage.log_store import LogStore  # noqa: E402
from triage.models import TriageReport  # noqa: E402
from triage.observability import RunTracer  # noqa: E402

console = Console()

SEV_COLOR = {"critical": "bold red", "high": "red", "medium": "yellow",
             "low": "green", "info": "blue"}
VERDICT_COLOR = {"true_positive": "bold red", "false_positive": "green",
                 "inconclusive": "yellow"}


def load_scenarios() -> list[dict]:
    scenarios = json.loads(config.scenarios_path.read_text(encoding="utf-8"))
    for s in scenarios:
        s.setdefault("dataset", "synthetic")
    public = config.public_dir / "scenarios_public.json"
    if public.exists():
        scenarios += json.loads(public.read_text(encoding="utf-8"))
    return scenarios


def print_report(alert: dict, report: TriageReport, tracer: RunTracer) -> None:
    v = report.verdict
    sev = report.severity
    header = (f"[{VERDICT_COLOR.get(v, 'white')}]{v.upper()}[/]  ·  "
              f"severity [{SEV_COLOR.get(sev, 'white')}]{sev.upper()}[/]  ·  "
              f"confidence {report.confidence}")
    body = [
        f"[bold]Alert:[/] {alert['alert_id']} — {alert['title']}",
        "",
        header,
        "",
        f"[bold]Root cause:[/] {report.root_cause}",
    ]
    if report.attack_chain:
        body.append("\n[bold]Attack chain:[/]")
        body += [f"  {i+1}. {step}" for i, step in enumerate(report.attack_chain)]
    if report.key_evidence:
        body.append("\n[bold]Key evidence:[/]")
        body += [f"  • {e}" for e in report.key_evidence]
    if report.affected_assets:
        body.append(f"\n[bold]Affected assets:[/] {', '.join(report.affected_assets)}")
    if report.recommended_actions:
        body.append("\n[bold]Recommended actions:[/]")
        body += [f"  • {a}" for a in report.recommended_actions]
    console.print(Panel("\n".join(body), title="Triage Report", border_style="cyan"))

    t = tracer.trace
    metrics = Table(title="Run metrics", show_header=True, header_style="bold")
    metrics.add_column("metric")
    metrics.add_column("value", justify="right")
    metrics.add_row("model", t.model)
    metrics.add_row("iterations", str(t.iterations))
    metrics.add_row("LLM calls", str(len(t.llm_calls)))
    metrics.add_row("tool calls", str(t.tool_call_count))
    metrics.add_row("tool errors", str(t.tool_error_count))
    metrics.add_row("input tokens", str(t.total_input_tokens))
    metrics.add_row("output tokens", str(t.total_output_tokens))
    metrics.add_row("wall time (s)", f"{t.wall_time_s:.1f}")
    if t.guardrail_events:
        metrics.add_row("guardrails fired", str(len(t.guardrail_events)))
    console.print(metrics)


def triage_alert(agent: TriageAgent, alert: dict) -> None:
    console.print(f"\n[dim]Investigating {alert['alert_id']}…[/]")
    report, tracer = agent.run(alert)
    path = tracer.save(config.runs_dir)
    print_report(alert, report, tracer)
    console.print(f"[dim]trace saved: {path}[/]\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Security incident triage agent")
    parser.add_argument("--alert", help="alert_id to triage (e.g. ALRT-1001)")
    parser.add_argument("--all", action="store_true", help="triage every scenario alert")
    parser.add_argument("--list", action="store_true", help="list available alerts")
    args = parser.parse_args()

    scenarios = load_scenarios()
    alerts = {s["alert_id"]: s for s in scenarios}

    if args.list:
        table = Table(title="Available alerts", header_style="bold")
        table.add_column("alert_id")
        table.add_column("dataset")
        table.add_column("title")
        for s in scenarios:
            table.add_row(s["alert_id"], s["dataset"], s["title"])
        console.print(table)
        return

    console.print(f"[dim]model={config.ollama_model}[/]")
    agents: dict[str, TriageAgent] = {}

    def agent_for(dataset: str) -> TriageAgent:
        if dataset not in agents:
            path = config.dataset_logs_path(dataset)
            store = LogStore(path)
            console.print(f"[dim]Loaded {len(store)} events from {path.name}[/]")
            agents[dataset] = TriageAgent(store)
        return agents[dataset]

    if args.all:
        targets = list(alerts.values())
    elif args.alert:
        if args.alert not in alerts:
            console.print(f"[red]Unknown alert '{args.alert}'. Use --list.[/]")
            sys.exit(1)
        targets = [alerts[args.alert]]
    else:
        targets = [scenarios[0]]  # default: first scenario

    # The agent takes the public alert fields only; ground_truth stays hidden.
    for s in targets:
        alert = {k: s[k] for k in
                 ("alert_id", "created_at", "title", "signal", "entity", "summary")}
        triage_alert(agent_for(s["dataset"]), alert)


if __name__ == "__main__":
    main()
