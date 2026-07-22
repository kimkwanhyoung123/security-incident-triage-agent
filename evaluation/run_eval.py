"""Evaluation harness: score the agent across synthetic and real public logs.

Metrics
-------
Primary — **precision / recall / F1** on the "is this a real incident?" decision,
treating `true_positive` as the positive class. Recall answers "how many real
incidents did we catch"; precision answers "how much of what we escalated was
real" (i.e. alert fatigue). An `inconclusive` verdict counts as *not* escalated.

Secondary — severity within one level, and two LLM-judge checks (semantic
root-cause correctness and whether the report is grounded in cited evidence).
The judge is a different local model than the agent, so the system does not
grade its own work. Keyword matching is kept only as a cheap baseline.

Run:
    python evaluation/run_eval.py                # everything
    python evaluation/run_eval.py --no-judge     # fast, skip the judge
    python evaluation/run_eval.py --dataset openssh
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rich.console import Console  # noqa: E402
from rich.table import Table  # noqa: E402

from triage.agent import TriageAgent  # noqa: E402
from triage.config import config  # noqa: E402
from triage.judge import JudgeResult, ReportJudge  # noqa: E402
from triage.log_store import LogStore  # noqa: E402
from triage.models import TriageReport  # noqa: E402

console = Console()
SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
ALERT_FIELDS = ("alert_id", "created_at", "title", "signal", "entity", "summary")


def load_scenarios() -> list[dict]:
    scenarios: list[dict] = json.loads(
        config.scenarios_path.read_text(encoding="utf-8"))
    for s in scenarios:
        s.setdefault("dataset", "synthetic")
    public = config.public_dir / "scenarios_public.json"
    if public.exists():
        scenarios += json.loads(public.read_text(encoding="utf-8"))
    else:
        console.print("[yellow]No public scenarios found — running synthetic only.\n"
                      "Run: python data/download_public_logs.py && "
                      "python data/build_public_scenarios.py[/]\n")
    return scenarios


def severity_distance(a: str, b: str) -> int:
    try:
        return abs(SEVERITY_ORDER.index(a) - SEVERITY_ORDER.index(b))
    except ValueError:
        return 99


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate the triage agent")
    parser.add_argument("--no-judge", action="store_true", help="skip LLM-judge grading")
    parser.add_argument("--dataset", help="only evaluate one dataset")
    parser.add_argument("--limit", type=int, help="cap number of scenarios")
    args = parser.parse_args()

    scenarios = load_scenarios()
    if args.dataset:
        scenarios = [s for s in scenarios if s["dataset"] == args.dataset]
    if args.limit:
        scenarios = scenarios[: args.limit]
    if not scenarios:
        console.print("[red]No scenarios to evaluate.[/]")
        sys.exit(1)

    use_judge = config.judge_enabled and not args.no_judge
    console.print(
        f"[bold]Evaluating {len(scenarios)} scenarios[/]  "
        f"agent={config.ollama_model}"
        + (f"  judge={config.judge_model}" if use_judge else "  judge=off")
    )

    judge = ReportJudge(config) if use_judge else None
    agents: dict[str, TriageAgent] = {}

    table = Table(header_style="bold")
    for col in ("alert", "dataset", "predicted", "truth", "sev", "cause", "grounded", "s"):
        table.add_column(col)

    tp = fp = fn = tn = 0
    sev_ok = kw_ok = judge_cause_ok = judge_grounded_ok = judge_errors = 0

    for s in scenarios:
        dataset = s["dataset"]
        if dataset not in agents:
            path = config.dataset_logs_path(dataset)
            if not path.exists():
                console.print(f"[yellow]skip {s['alert_id']}: missing {path.name}[/]")
                continue
            agents[dataset] = TriageAgent(LogStore(path), config)
        agent = agents[dataset]

        alert = {k: s[k] for k in ALERT_FIELDS}
        gt = s["ground_truth"]
        report, tracer = agent.run(alert)

        predicted_positive = report.verdict == "true_positive"
        actual_positive = gt["verdict"] == "true_positive"
        if predicted_positive and actual_positive:
            tp += 1
        elif predicted_positive and not actual_positive:
            fp += 1
        elif not predicted_positive and actual_positive:
            fn += 1
        else:
            tn += 1

        this_sev = severity_distance(report.severity, gt["severity"]) <= 1
        sev_ok += this_sev
        cause_text = report.root_cause.lower()
        this_kw = any(k.lower() in cause_text for k in gt["root_cause_keywords"])
        kw_ok += this_kw

        jr = JudgeResult()
        if judge is not None:
            jr = judge.grade(alert, report, gt)
            if not jr.ok:
                judge_errors += 1
            else:
                judge_cause_ok += jr.root_cause_correct
                judge_grounded_ok += jr.grounded

        mark = lambda ok: "[green]✓[/]" if ok else "[red]✗[/]"  # noqa: E731
        table.add_row(
            s["alert_id"],
            dataset,
            f"{mark(predicted_positive == actual_positive)} {report.verdict}",
            gt["verdict"],
            f"{mark(this_sev)} {report.severity}",
            (mark(jr.root_cause_correct) if judge and jr.ok else
             ("[yellow]?[/]" if judge else mark(this_kw))),
            (mark(jr.grounded) if judge and jr.ok else "-"),
            f"{tracer.trace.wall_time_s:.0f}",
        )

    console.print(table)

    n = tp + fp + fn + tn
    if n == 0:
        console.print("[red]Nothing evaluated.[/]")
        sys.exit(1)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    cm = Table(title="Incident decision (positive = true_positive)", header_style="bold")
    cm.add_column("")
    cm.add_column("actual +", justify="right")
    cm.add_column("actual −", justify="right")
    cm.add_row("predicted +", str(tp), str(fp))
    cm.add_row("predicted −", str(fn), str(tn))
    console.print(cm)

    console.print(
        f"\n[bold]Precision[/] {precision:.2f}   "
        f"[bold]Recall[/] {recall:.2f}   "
        f"[bold]F1[/] {f1:.2f}   "
        f"[dim](accuracy {(tp + tn) / n:.2f}, n={n})[/]"
    )
    line = f"[dim]severity ±1: {sev_ok}/{n}   keyword baseline: {kw_ok}/{n}[/]"
    if judge is not None:
        graded = n - judge_errors
        line += (f"\n[dim]judge — root cause {judge_cause_ok}/{graded}, "
                 f"grounded {judge_grounded_ok}/{graded}"
                 + (f", errors {judge_errors}" if judge_errors else "") + "[/]")
    console.print(line)

    # CI signal: recall is what a SOC cares about most (missed incidents).
    sys.exit(0 if fn == 0 else 1)


if __name__ == "__main__":
    main()
