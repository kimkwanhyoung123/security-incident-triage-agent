"""Deterministically generate the synthetic SOC dataset.

Produces two files under data/:
  - logs.jsonl      one security event per line (noise + 3 embedded incidents)
  - scenarios.json  the alerts that trigger triage, plus ground truth for eval

The data is entirely fictional. IP ranges use the RFC 5737 documentation blocks
(203.0.113.0/24, 198.51.100.0/24) and RFC 1918 private space, so nothing maps to
a real host. Run:  python data/generate_data.py
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent
SEED = 20260720
random.seed(SEED)

BASE = datetime(2026, 7, 20, 8, 0, 0, tzinfo=timezone.utc)

USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "svc_backup"]
HOSTS = ["web-01", "web-02", "app-01", "db-01", "vpn-gw", "carol-laptop", "bob-laptop"]
INTERNAL_IPS = [f"10.0.0.{i}" for i in range(2, 40)]

_events: list[dict] = []
_counter = 0


def _ts(offset_seconds: int) -> str:
    return (BASE + timedelta(seconds=offset_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def add(offset: int, *, source: str, host: str, action: str, detail: str,
        user: str | None = None, src_ip: str | None = None, severity: str = "info",
        bytes_out: int | None = None, scenario: str | None = None) -> str:
    """Append one event and return its id (so scenarios can reference it)."""
    global _counter
    _counter += 1
    eid = f"evt-{_counter:05d}"
    evt = {
        "id": eid,
        "ts": _ts(offset),
        "source": source,
        "host": host,
        "user": user,
        "src_ip": src_ip,
        "action": action,
        "detail": detail,
        "severity": severity,
        # internal-only field, stripped before it ever reaches the model:
        "_scenario": scenario,
    }
    if bytes_out is not None:
        evt["bytes_out"] = bytes_out
    _events.append(evt)
    return eid


def add_noise(n: int) -> None:
    """Benign day-to-day activity so incidents aren't trivially separable."""
    actions = [
        ("auth", "login_success", "info"),
        ("app", "api_call", "info"),
        ("app", "file_access", "info"),
        ("network", "outbound_connection", "info"),
        ("endpoint", "process_exec", "info"),
        ("auth", "login_failure", "low"),
    ]
    for _ in range(n):
        off = random.randint(0, 6 * 3600)
        source, action, sev = random.choice(actions)
        user = random.choice(USERS)
        host = random.choice(HOSTS)
        add(
            off,
            source=source,
            host=host,
            action=action,
            detail=f"routine {action} by {user}",
            user=user,
            src_ip=random.choice(INTERNAL_IPS),
            severity=sev,
        )


# --------------------------------------------------------------------------
# Scenario A — external brute force -> account takeover -> data exfiltration
# --------------------------------------------------------------------------
def scenario_a() -> dict:
    ip = "203.0.113.45"  # external attacker
    exfil_ip = "198.51.100.9"
    t0 = 2 * 3600  # 10:00
    key = []
    for i in range(18):  # burst of failures
        add(t0 + i * 7, source="auth", host="vpn-gw", action="login_failure",
            detail="invalid password for bob", user="bob", src_ip=ip,
            severity="low", scenario="A")
    key.append(add(t0 + 140, source="auth", host="vpn-gw", action="login_success",
                   detail="login succeeded for bob after repeated failures",
                   user="bob", src_ip=ip, severity="medium", scenario="A"))
    key.append(add(t0 + 200, source="auth", host="app-01", action="privilege_grant",
                   detail="user bob added to group 'admins'", user="bob",
                   src_ip=ip, severity="high", scenario="A"))
    for i in range(6):
        add(t0 + 260 + i * 20, source="app", host="db-01", action="file_access",
            detail=f"read /finance/records/q{i+1}.csv", user="bob",
            src_ip=ip, severity="medium", scenario="A")
    key.append(add(t0 + 520, source="network", host="db-01", action="outbound_connection",
                   detail="large transfer to external host 198.51.100.9",
                   user="bob", src_ip=ip, severity="high", bytes_out=734_003_200,
                   scenario="A"))
    return {
        "alert_id": "ALRT-1001",
        "dataset": "synthetic",
        "created_at": _ts(t0 + 150),
        "title": "Repeated failed logins followed by success for user 'bob'",
        "signal": "auth.bruteforce_success",
        "entity": {"user": "bob", "host": "vpn-gw", "src_ip": ip},
        "summary": "Authentication service flagged 18 failed logins for 'bob' from "
                   f"{ip} within ~2 minutes, immediately followed by a successful login.",
        "ground_truth": {
            "verdict": "true_positive",
            "severity": "critical",
            "root_cause_keywords": ["brute", "credential", "password", "account takeover"],
            "must_find_events": key,
            "affected_assets": ["vpn-gw", "app-01", "db-01"],
            "notes": "Brute force -> account takeover -> privilege escalation -> exfiltration.",
        },
    }


# --------------------------------------------------------------------------
# Scenario B — phishing -> malware exec -> C2 beacon -> lateral movement
# --------------------------------------------------------------------------
def scenario_b() -> dict:
    c2_ip = "203.0.113.200"
    t0 = 3 * 3600 + 1800  # 11:30
    key = []
    key.append(add(t0, source="app", host="carol-laptop", action="email_link_click",
                   detail="user clicked link in email 'Invoice_overdue.html'",
                   user="carol", src_ip="10.0.0.21", severity="low", scenario="B"))
    key.append(add(t0 + 45, source="endpoint", host="carol-laptop", action="process_exec",
                   detail="spawned powershell -enc <base64> from Office parent process",
                   user="carol", src_ip="10.0.0.21", severity="high", scenario="B"))
    for i in range(4):
        key.append(add(t0 + 90 + i * 60, source="network", host="carol-laptop",
                       action="outbound_connection",
                       detail=f"periodic beacon to {c2_ip}:443", user="carol",
                       src_ip="10.0.0.21", severity="high", bytes_out=2048,
                       scenario="B"))
    key.append(add(t0 + 400, source="auth", host="db-01", action="login_success",
                   detail="login for carol from carol-laptop (first time on db-01)",
                   user="carol", src_ip="10.0.0.21", severity="medium", scenario="B"))
    return {
        "alert_id": "ALRT-1002",
        "dataset": "synthetic",
        "created_at": _ts(t0 + 120),
        "title": "Suspicious PowerShell execution on carol-laptop",
        "signal": "endpoint.suspicious_process",
        "entity": {"user": "carol", "host": "carol-laptop"},
        "summary": "EDR flagged an encoded PowerShell command spawned from an Office "
                   "process on carol-laptop, followed by repeated outbound connections.",
        "ground_truth": {
            "verdict": "true_positive",
            "severity": "high",
            "root_cause_keywords": ["phishing", "malware", "c2", "command and control",
                                    "lateral"],
            "must_find_events": key,
            "affected_assets": ["carol-laptop", "db-01"],
            "notes": "Phishing -> malware exec -> C2 beacon -> lateral movement to db-01.",
        },
    }


# --------------------------------------------------------------------------
# Scenario C — benign: bad deploy causes 4xx spike (false positive)
# --------------------------------------------------------------------------
def scenario_c() -> dict:
    t0 = 5 * 3600  # 13:00
    add(t0 - 30, source="app", host="app-01", action="deploy",
        detail="release v2.4.1 deployed by svc_backup", user="svc_backup",
        src_ip="10.0.0.7", severity="info", scenario="C")
    for i in range(25):
        add(t0 + i * 5, source="app", host="app-01", action="api_call",
            detail="HTTP 404 /api/v2/orders (route removed in v2.4.1)",
            user=None, src_ip=random.choice(INTERNAL_IPS), severity="low",
            scenario="C")
    return {
        "alert_id": "ALRT-1003",
        "dataset": "synthetic",
        "created_at": _ts(t0 + 60),
        "title": "Spike in HTTP 4xx errors on app-01",
        "signal": "app.error_rate_spike",
        "entity": {"host": "app-01"},
        "summary": "Error-rate monitor flagged a spike of HTTP 404 responses on app-01 "
                   "shortly after 13:00.",
        "ground_truth": {
            "verdict": "false_positive",
            "severity": "low",
            "root_cause_keywords": ["deploy", "misconfiguration", "route", "release",
                                    "benign", "404", "version", "expected", "normal",
                                    "no compromise", "no unauthorized"],
            "must_find_events": [],
            "affected_assets": ["app-01"],
            "notes": "Benign: a deploy removed a route; no auth compromise. Tests precision.",
        },
    }


def main() -> None:
    add_noise(220)
    scenarios = [scenario_a(), scenario_b(), scenario_c()]

    _events.sort(key=lambda e: e["ts"])
    with (DATA_DIR / "logs.jsonl").open("w", encoding="utf-8") as fh:
        for evt in _events:
            fh.write(json.dumps(evt, ensure_ascii=False) + "\n")

    with (DATA_DIR / "scenarios.json").open("w", encoding="utf-8") as fh:
        json.dump(scenarios, fh, ensure_ascii=False, indent=2)

    print(f"Wrote {len(_events)} events to logs.jsonl")
    print(f"Wrote {len(scenarios)} scenarios to scenarios.json")


if __name__ == "__main__":
    main()
