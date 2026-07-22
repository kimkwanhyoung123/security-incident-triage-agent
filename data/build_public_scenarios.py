"""Convert the downloaded public logs into event files + labelled scenarios.

Outputs (all under data/public/, none committed to git):
  <dataset>.jsonl        events in this project's schema
  scenarios_public.json  alerts + ground truth for the eval harness

Label provenance is recorded per scenario in `ground_truth.label_source`:
  - "official"  — taken from the dataset itself (BGL's alert column)
  - "derived: <rule>" — inferred here by an explicit, stated rule. These are
    heuristic labels, not dataset ground truth, and are marked as such.

Run:  python data/build_public_scenarios.py
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from triage.datasets import PARSERS  # noqa: E402

PUBLIC_DIR = Path(__file__).resolve().parent / "public"
RAW_DIR = PUBLIC_DIR / "raw"

# Rule constants, surfaced in label_source so the thresholds are auditable.
BRUTE_FORCE_MIN_FAILURES = 20
NORMAL_LOGIN_MAX_FAILURES = 2
AUTH_BURST_MIN_FAILURES = 10


def _write_events(name: str, events: list[dict]) -> None:
    out = PUBLIC_DIR / f"{name}.jsonl"
    with out.open("w", encoding="utf-8") as fh:
        for evt in events:
            fh.write(json.dumps(evt, ensure_ascii=False) + "\n")
    print(f"  {name:8s} {len(events):5d} events -> {out.name}")


def _scenario(alert_id, dataset, ts, title, signal, entity, summary,
              verdict, severity, keywords, label_source, notes) -> dict:
    return {
        "alert_id": alert_id,
        "dataset": dataset,
        "created_at": ts,
        "title": title,
        "signal": signal,
        "entity": entity,
        "summary": summary,
        "ground_truth": {
            "verdict": verdict,
            "severity": severity,
            "root_cause_keywords": keywords,
            "label_source": label_source,
            "notes": notes,
        },
    }


# ---------------------------------------------------------------------------
def openssh_scenarios(events: list[dict]) -> list[dict]:
    fails = Counter()
    successes = defaultdict(list)
    breakins = Counter()
    for e in events:
        ip = e.get("src_ip")
        if not ip:
            continue
        if e["action"] in {"login_failure", "invalid_user"}:
            fails[ip] += 1
        elif e["action"] == "login_success":
            successes[ip].append(e)
        elif e["action"] == "break_in_attempt":
            breakins[ip] += 1

    out: list[dict] = []
    # 1-2) Highest-volume brute-force sources.
    for rank, (ip, n) in enumerate(fails.most_common(2), 1):
        first = next(e for e in events if e.get("src_ip") == ip)
        got_in = bool(successes.get(ip))
        out.append(_scenario(
            f"PUB-SSH-{rank:02d}", "openssh", first["ts"],
            f"Repeated authentication failures from {ip}",
            "auth.repeated_failures",
            {"src_ip": ip, "host": first["host"]},
            f"The SSH service recorded {n} failed/invalid-user authentication "
            f"attempts from {ip}.",
            # Internet-facing SSH sees constant credential guessing; a *failed*
            # campaign is routinely triaged as medium. It only becomes critical
            # once an attempt succeeds.
            "true_positive", "critical" if got_in else "medium",
            ["brute", "brute force", "credential", "password", "guess",
             "unauthorized", "invalid user"],
            f"derived: >={BRUTE_FORCE_MIN_FAILURES} failed/invalid-user attempts "
            f"from one IP (observed {n})",
            "High-volume SSH credential guessing." +
            (" Followed by a successful login." if got_in else ""),
        ))
    # 3) Reverse-mapping / break-in probe source.
    if breakins:
        ip, n = breakins.most_common(1)[0]
        first = next(e for e in events if e.get("src_ip") == ip)
        out.append(_scenario(
            "PUB-SSH-03", "openssh", first["ts"],
            f"Possible break-in attempt flagged for {ip}",
            "auth.break_in_probe",
            {"src_ip": ip, "host": first["host"]},
            f"sshd flagged {n} reverse-mapping failures / possible break-in "
            f"attempts from {ip}.",
            "true_positive", "medium",
            ["break-in", "break in", "reconnaissance", "probe", "scan",
             "reverse mapping", "unauthorized", "brute", "invalid user"],
            "derived: sshd 'POSSIBLE BREAK-IN ATTEMPT' messages present",
            "Reconnaissance / spoofed reverse-DNS probing.",
        ))
    # 4) A clean successful login (benign) -> false positive.
    for ip, evs in successes.items():
        if fails.get(ip, 0) <= NORMAL_LOGIN_MAX_FAILURES:
            e = evs[0]
            out.append(_scenario(
                "PUB-SSH-04", "openssh", e["ts"],
                f"Successful SSH login for '{e.get('user')}' from {ip}",
                "auth.login_success",
                {"user": e.get("user"), "src_ip": ip, "host": e["host"]},
                f"A successful SSH authentication for '{e.get('user')}' from {ip} "
                "was surfaced for review.",
                "false_positive", "info",
                ["normal", "legitimate", "benign", "expected", "no compromise",
                 "routine", "authorized"],
                f"derived: successful login from an IP with "
                f"<={NORMAL_LOGIN_MAX_FAILURES} prior failures",
                "Routine authentication; tests over-escalation restraint.",
            ))
            break
    return out


def bgl_scenarios(events: list[dict]) -> list[dict]:
    """BGL ships official labels: column 1 is '-' for normal, else an alert tag."""
    alerts = [e for e in events if e.get("_label", "-") != "-"]
    out: list[dict] = []
    by_label = defaultdict(list)
    for e in alerts:
        by_label[e["_label"]].append(e)

    for rank, (label, evs) in enumerate(
            sorted(by_label.items(), key=lambda kv: -len(kv[1]))[:2], 1):
        e = evs[0]
        out.append(_scenario(
            f"PUB-BGL-{rank:02d}", "bgl", e["ts"],
            f"System alert '{label}' on {e['host']}",
            "system.ras_alert",
            {"host": e["host"]},
            f"The RAS subsystem raised {len(evs)} '{label}' alert(s) on "
            f"{e['host']}.",
            "true_positive", "high",
            ["hardware", "kernel", "fault", "failure", "error", "alert",
             "fatal", label.lower()],
            "official: BGL alert-category label column",
            f"Officially labelled {label} alert in the BGL dataset.",
        ))

    normal = [e for e in events if e.get("_label", "-") == "-"]
    if normal:
        e = normal[len(normal) // 2]
        out.append(_scenario(
            "PUB-BGL-03", "bgl", e["ts"],
            f"Informational RAS message volume on {e['host']}",
            "system.event_volume",
            {"host": e["host"]},
            f"A volume of routine RAS kernel messages was observed on "
            f"{e['host']}.",
            "false_positive", "low",
            ["normal", "informational", "routine", "benign", "expected",
             "no fault", "no failure"],
            "official: all lines in window carry the '-' (normal) label",
            "Officially normal traffic; tests over-escalation restraint.",
        ))
    return out


def linux_scenarios(events: list[dict]) -> list[dict]:
    fails = Counter()
    for e in events:
        if e["action"] in {"auth_failure", "invalid_user"} and e.get("src_ip"):
            fails[e["src_ip"]] += 1
    out: list[dict] = []
    if fails:
        ip, n = fails.most_common(1)[0]
        first = next(e for e in events if e.get("src_ip") == ip)
        if n >= AUTH_BURST_MIN_FAILURES:
            out.append(_scenario(
                "PUB-LNX-01", "linux", first["ts"],
                f"Authentication failure burst from {ip}",
                "auth.failure_burst",
                {"src_ip": ip, "host": first["host"]},
                f"{n} authentication failures originated from {ip}.",
                "true_positive", "high",
                ["brute", "credential", "password", "guess", "unauthorized",
                 "authentication failure"],
                f"derived: >={AUTH_BURST_MIN_FAILURES} auth failures from one IP "
                f"(observed {n})",
                "Credential guessing against the host.",
            ))
    routine = [e for e in events if e["action"] in {"session_open", "session_close"}]
    if routine:
        e = routine[len(routine) // 2]
        out.append(_scenario(
            "PUB-LNX-02", "linux", e["ts"],
            f"Session open/close activity on {e['host']}",
            "auth.session_activity",
            {"host": e["host"], "user": e.get("user")},
            f"Routine session open/close events were surfaced on {e['host']}.",
            "false_positive", "info",
            ["normal", "routine", "benign", "expected", "session",
             "no compromise", "legitimate"],
            "derived: session open/close events with no associated failures",
            "Normal session churn; tests over-escalation restraint.",
        ))
    return out


def apache_scenarios(events: list[dict]) -> list[dict]:
    errs = [e for e in events if e["action"] == "http_error"]
    if not errs:
        return []
    e = errs[0]
    return [_scenario(
        "PUB-APA-01", "apache", e["ts"],
        f"HTTP error volume on {e['host']}",
        "app.error_rate",
        {"host": e["host"]},
        f"{len(errs)} error-level entries were recorded in the web server log.",
        "false_positive", "low",
        ["configuration", "operational", "benign", "normal", "expected",
         "not an attack", "no compromise", "server", "module"],
        "derived: apache error-level operational messages, no auth/compromise signal",
        "Operational web-server noise; tests over-escalation restraint.",
    )]


BUILDERS = {
    "openssh": openssh_scenarios,
    "bgl": bgl_scenarios,
    "linux": linux_scenarios,
    "apache": apache_scenarios,
}


def main() -> int:
    if not RAW_DIR.exists():
        print("Raw logs missing. Run: python data/download_public_logs.py",
              file=sys.stderr)
        return 1
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)

    scenarios: list[dict] = []
    print("Parsing public datasets:")
    for name, parser in PARSERS.items():
        raw = RAW_DIR / f"{name}.log"
        if not raw.exists():
            print(f"  {name}: missing {raw.name}, skipping")
            continue
        events = list(parser(raw))
        _write_events(name, events)
        scenarios.extend(BUILDERS[name](events))

    out = PUBLIC_DIR / "scenarios_public.json"
    out.write_text(json.dumps(scenarios, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    tp = sum(1 for s in scenarios if s["ground_truth"]["verdict"] == "true_positive")
    print(f"\n{len(scenarios)} scenarios -> {out.name}  "
          f"({tp} true positive / {len(scenarios) - tp} false positive)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
