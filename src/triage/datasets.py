"""Parsers that map public log datasets into this project's event schema.

Source: LogHub (https://github.com/logpai/loghub) — the standard public
collection of system/security log datasets used in log-analysis research. We use
the 2k-line samples, which ship pre-trimmed and are small enough to keep runs fast.

Label provenance (important — stated honestly):
  - BGL carries **official labels**: the first column is "-" for normal lines and
    an alert category otherwise. Those labels are used as-is.
  - OpenSSH / Linux / Apache have **no official labels**. Any ground truth for
    those is *derived* by the documented rules in build_public_scenarios.py
    (e.g. "N+ failed passwords from one IP" = brute force), not taken from the
    dataset. Treat them as heuristic labels.
"""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional

# Syslog-style sources (OpenSSH/Linux) carry no year; LogHub's OpenSSH sample is
# from a 2016 capture. A fixed year keeps timestamps sortable and comparable.
ASSUMED_YEAR = 2016
_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _syslog_ts(month: str, day: str, clock: str, year: int = ASSUMED_YEAR) -> Optional[str]:
    try:
        h, m, s = (int(x) for x in clock.split(":"))
        return _iso(datetime(year, _MONTHS[month], int(day), h, m, s))
    except (KeyError, ValueError):
        return None


def _first_ip(text: str) -> Optional[str]:
    match = _IP_RE.search(text)
    return match.group(1) if match else None


# ---------------------------------------------------------------------------
# OpenSSH — authentication log (brute force / invalid users / break-in probes)
# ---------------------------------------------------------------------------
_SSH_LINE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s(?P<clock>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>\S+)\s(?P<proc>\S+?):\s(?P<msg>.*)$"
)


def _ssh_action_and_user(msg: str) -> tuple[str, str, Optional[str]]:
    """Classify an sshd message -> (action, severity, user)."""
    low = msg.lower()
    user = None
    m = re.search(r"(?:invalid user|user)\s+(\S+?)(?:\s+from|\s|$)", msg)
    if m:
        user = m.group(1)
    if "possible break-in attempt" in low:
        return "break_in_attempt", "medium", user
    # Order matters: "Failed password for invalid user X" is a failed login,
    # not a bare invalid-user probe, so the failure check comes first.
    if "failed password" in low:
        m2 = re.search(r"failed password for (?:invalid user )?(\S+)", msg, re.I)
        return "login_failure", "low", (m2.group(1) if m2 else user)
    if "invalid user" in low:
        return "invalid_user", "low", user
    if "accepted password" in low or "accepted publickey" in low:
        m2 = re.search(r"accepted \w+ for (\S+)", msg, re.I)
        return "login_success", "info", (m2.group(1) if m2 else user)
    if "authentication failure" in low:
        return "auth_failure", "low", user
    if "disconnect" in low or "connection closed" in low:
        return "disconnect", "info", user
    return "ssh_event", "info", user


def parse_openssh(path: Path) -> Iterator[dict]:
    for i, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = _SSH_LINE.match(line.strip())
        if not m:
            continue
        ts = _syslog_ts(m["mon"], m["day"], m["clock"])
        if ts is None:
            continue
        msg = m["msg"]
        action, severity, user = _ssh_action_and_user(msg)
        yield {
            "id": f"ssh-{i:05d}",
            "ts": ts,
            "source": "auth",
            "host": m["host"],
            "user": user,
            "src_ip": _first_ip(msg),
            "action": action,
            "detail": msg,
            "severity": severity,
        }


# ---------------------------------------------------------------------------
# Linux — syslog (auth failures, sessions, cron)
# ---------------------------------------------------------------------------
def parse_linux(path: Path) -> Iterator[dict]:
    for i, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = _SSH_LINE.match(line.strip())
        if not m:
            continue
        ts = _syslog_ts(m["mon"], m["day"], m["clock"])
        if ts is None:
            continue
        msg, low = m["msg"], m["msg"].lower()
        if "authentication failure" in low or "failed password" in low:
            action, severity = "auth_failure", "low"
        elif "session opened" in low:
            action, severity = "session_open", "info"
        elif "session closed" in low:
            action, severity = "session_close", "info"
        elif "illegal user" in low or "invalid user" in low:
            action, severity = "invalid_user", "low"
        else:
            action, severity = "system_event", "info"
        user = None
        mu = re.search(r"user=(\S+)", msg) or re.search(r"for (?:invalid user )?(\S+) from", msg)
        if mu:
            user = mu.group(1)
        rhost = re.search(r"rhost=(\S+)", msg)
        yield {
            "id": f"lnx-{i:05d}",
            "ts": ts,
            "source": "system",
            "host": m["host"],
            "user": user,
            "src_ip": _first_ip(rhost.group(1) if rhost else msg),
            "action": action,
            "detail": f"{m['proc']}: {msg}",
            "severity": severity,
        }


# ---------------------------------------------------------------------------
# Apache — error log (benign operational noise)
# ---------------------------------------------------------------------------
_APACHE_LINE = re.compile(
    r"^\[(?P<when>[^\]]+)\]\s\[(?P<level>\w+)\]\s(?P<msg>.*)$"
)


def parse_apache(path: Path) -> Iterator[dict]:
    for i, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = _APACHE_LINE.match(line.strip())
        if not m:
            continue
        try:
            dt = datetime.strptime(m["when"], "%a %b %d %H:%M:%S %Y")
        except ValueError:
            continue
        level = m["level"].lower()
        yield {
            "id": f"apa-{i:05d}",
            "ts": _iso(dt),
            "source": "app",
            "host": "web-apache",
            "user": None,
            "src_ip": _first_ip(m["msg"]),
            "action": "http_error" if level == "error" else "app_event",
            "detail": m["msg"],
            "severity": "low" if level == "error" else "info",
        }


# ---------------------------------------------------------------------------
# BGL — supercomputer RAS log. Column 1 is the OFFICIAL label ("-" = normal).
# ---------------------------------------------------------------------------
def parse_bgl(path: Path) -> Iterator[dict]:
    for i, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        parts = line.strip().split(maxsplit=9)
        if len(parts) < 10:
            continue
        label, _epoch, _date, node, when, _node2, _kind, component, level, msg = parts
        try:
            dt = datetime.strptime(when, "%Y-%m-%d-%H.%M.%S.%f")
        except ValueError:
            continue
        is_alert = label != "-"
        yield {
            "id": f"bgl-{i:05d}",
            "ts": _iso(dt),
            "source": "system",
            "host": node,
            "user": None,
            "src_ip": None,
            "action": f"{component.lower()}_{level.lower()}",
            "detail": msg,
            "severity": ("high" if level in {"FATAL", "SEVERE"} else
                         "medium" if is_alert else "info"),
            # Official dataset label, kept internal (stripped by LogStore).
            "_label": label,
        }


PARSERS = {
    "openssh": parse_openssh,
    "linux": parse_linux,
    "apache": parse_apache,
    "bgl": parse_bgl,
}
