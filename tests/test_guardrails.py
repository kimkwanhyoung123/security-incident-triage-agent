from triage.guardrails import (
    clamp_tool_result,
    fallback_report,
    is_tool_allowed,
    validate_report,
)
from triage.models import TriageReport


def test_allowlist_rejects_unknown_tools():
    assert is_tool_allowed("search_logs")
    assert not is_tool_allowed("delete_logs")
    assert not is_tool_allowed("shutdown_host")


def test_clamp_bounds_result_size():
    big = "x" * 10_000
    out = clamp_tool_result(big)
    assert len(out) < len(big)
    assert out.endswith("[truncated]")


def test_validate_report_accepts_valid_dict():
    good = {
        "verdict": "true_positive",
        "severity": "high",
        "root_cause": "brute force",
        "attack_chain": ["a", "b"],
        "key_evidence": ["evt-1"],
        "affected_assets": ["db-01"],
        "recommended_actions": ["isolate"],
        "confidence": "high",
    }
    report, msg = validate_report(good)
    assert msg is None
    assert isinstance(report, TriageReport)
    assert report.verdict == "true_positive"


def test_validate_report_falls_back_on_garbage():
    report, msg = validate_report({"verdict": "not_a_verdict"})
    assert msg is not None
    assert report.verdict == "inconclusive"
    assert report.confidence == "low"


def test_validate_report_parses_json_string():
    report, msg = validate_report(
        '{"verdict":"false_positive","severity":"low","root_cause":"deploy",'
        '"attack_chain":[],"key_evidence":[],"affected_assets":[],'
        '"recommended_actions":[],"confidence":"medium"}'
    )
    assert msg is None
    assert report.verdict == "false_positive"


def test_fallback_is_always_valid():
    assert fallback_report("x").verdict == "inconclusive"
