import json

from triage.config import config
from triage.log_store import LogStore
from triage.tools import build_tools


def _tools():
    store = LogStore(config.logs_path)
    return {t.name: t for t in build_tools(store)}


def test_tool_surface_is_exactly_the_allowlist():
    from triage.guardrails import ALLOWED_TOOLS
    assert set(_tools()) == set(ALLOWED_TOOLS)


def test_search_logs_returns_json():
    tools = _tools()
    out = json.loads(tools["search_logs"].invoke({"user": "bob", "action": "login_failure"}))
    assert out["count"] >= 1
    assert all(e["user"] == "bob" for e in out["events"])


def test_search_logs_clamps_limit():
    tools = _tools()
    out = json.loads(tools["search_logs"].invoke({"limit": 999}))
    assert out["count"] <= 50


def test_lookup_ip_flags_known_bad():
    tools = _tools()
    bad = json.loads(tools["lookup_ip"].invoke({"ip": "203.0.113.200"}))
    assert bad["reputation"] == "malicious"


def test_lookup_ip_distinguishes_internal_from_unknown():
    """An address with no intel must never be reported as 'clean'."""
    tools = _tools()
    internal = json.loads(tools["lookup_ip"].invoke({"ip": "10.0.0.5"}))
    assert internal["reputation"] == "internal"
    external = json.loads(tools["lookup_ip"].invoke({"ip": "8.8.8.8"}))
    assert external["reputation"] == "unknown"


def test_get_asset_and_user():
    tools = _tools()
    db = json.loads(tools["get_asset"].invoke({"host": "db-01"}))
    assert db["criticality"] == "critical"
    user = json.loads(tools["get_user"].invoke({"user": "dave"}))
    assert user["privileged"] is True


def test_get_timeline_bad_entity_type_returns_error():
    tools = _tools()
    out = json.loads(tools["get_timeline"].invoke({"entity_type": "nope", "entity_value": "x"}))
    assert "error" in out
