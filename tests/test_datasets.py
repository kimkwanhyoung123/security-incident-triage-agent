"""Parser tests for the public log datasets.

These run against small inline fixtures so they pass without downloading
anything; the real files are fetched by data/download_public_logs.py.
"""
import pytest

from triage.datasets import PARSERS, parse_apache, parse_bgl, parse_linux, parse_openssh

OPENSSH = """\
Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186
Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2
Dec 10 07:02:47 LabSZ sshd[24503]: Accepted password for curi from 31.184.195.156 port 42167 ssh2
Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for ns.example.com [173.234.31.186] failed - POSSIBLE BREAK-IN ATTEMPT!
"""

BGL = """\
- 1117838570 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.42.50.675872 R02-M1-N0-C:J12-U11 RAS KERNEL INFO instruction cache parity error corrected
KERNDTLB 1117869872 2005.06.04 R23-M0-N4-C:J06-U11 2005-06-04-00.24.32.432192 R23-M0-N4-C:J06-U11 RAS KERNEL FATAL data TLB error interrupt
"""

LINUX = """\
Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=218.188.2.4
Jun 14 15:16:02 combo sshd(pam_unix)[19937]: session opened for user cyrus by (uid=0)
"""

APACHE = """\
[Sun Dec 04 04:47:44 2005] [notice] workerEnv.init() ok /etc/httpd/conf/workers2.properties
[Sun Dec 04 04:51:08 2005] [error] mod_jk child workerEnv in error state 6
"""


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_openssh_actions_users_and_ips(tmp_path):
    events = list(parse_openssh(_write(tmp_path, "s.log", OPENSSH)))
    assert len(events) == 4
    by_action = {e["action"] for e in events}
    assert {"invalid_user", "login_failure", "login_success", "break_in_attempt"} <= by_action
    fail = next(e for e in events if e["action"] == "login_failure")
    assert fail["user"] == "webmaster"
    assert fail["src_ip"] == "173.234.31.186"
    ok = next(e for e in events if e["action"] == "login_success")
    assert ok["user"] == "curi"


def test_bgl_keeps_official_label(tmp_path):
    events = list(parse_bgl(_write(tmp_path, "b.log", BGL)))
    assert len(events) == 2
    assert events[0]["_label"] == "-"          # normal
    assert events[1]["_label"] == "KERNDTLB"   # official alert label
    assert events[1]["severity"] == "high"     # FATAL


def test_linux_auth_failure_and_session(tmp_path):
    events = list(parse_linux(_write(tmp_path, "l.log", LINUX)))
    actions = [e["action"] for e in events]
    assert "auth_failure" in actions and "session_open" in actions
    fail = next(e for e in events if e["action"] == "auth_failure")
    assert fail["src_ip"] == "218.188.2.4"


def test_apache_levels(tmp_path):
    events = list(parse_apache(_write(tmp_path, "a.log", APACHE)))
    assert {e["action"] for e in events} == {"app_event", "http_error"}


@pytest.mark.parametrize("name", ["openssh", "linux", "apache", "bgl"])
def test_parsers_registered(name):
    assert name in PARSERS


def test_events_share_the_common_schema(tmp_path):
    """Every parser must emit the fields the LogStore and tools rely on."""
    required = {"id", "ts", "source", "host", "action", "detail", "severity"}
    for name, text in [("openssh", OPENSSH), ("bgl", BGL),
                       ("linux", LINUX), ("apache", APACHE)]:
        events = list(PARSERS[name](_write(tmp_path, f"{name}.log", text)))
        assert events, name
        for e in events:
            assert required <= set(e), (name, e)
