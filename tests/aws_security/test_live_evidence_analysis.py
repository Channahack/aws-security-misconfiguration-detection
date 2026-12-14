"""Independent recount of the archived live evidence. No test contacts AWS."""

import hashlib
import json
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MULTISERVICE = ROOT / "research_results" / "aws_multiservice"
EVIDENCE = MULTISERVICE / "live_validation_evidence.json"
SUMMARY = MULTISERVICE / "live_validation_summary.json"
RECORD = MULTISERVICE / "archive" / "ARCHIVE_RECORD.json"


def _evidence():
    return json.loads(EVIDENCE.read_text(encoding="utf-8"), parse_float=Decimal)


def test_archive_matches_the_original_evidence_bytes():
    record = json.loads(RECORD.read_text(encoding="utf-8"))
    original = EVIDENCE.read_bytes()
    archived = (MULTISERVICE / "archive" / record["archive_file"]).read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    assert archived == original
    assert digest == record["sha256"]
    assert len(original) == record["bytes"]
    assert json.loads(SUMMARY.read_text(encoding="utf-8"))["sha256"] == digest


def test_summary_counts_match_an_independent_reading():
    evidence = _evidence()
    summary = json.loads(SUMMARY.read_text(encoding="utf-8"))
    calls = evidence["api_calls"]
    successful = sum(1 for call in calls if call["outcome"] == "success")
    not_found = sum(1 for call in calls if call["outcome"] == "error" and call["error_class"] == "not_found")
    permission = sum(1 for call in calls if call["error_class"] == "access_denied")
    unexpected = len(calls) - successful - not_found - permission
    durations = sorted(call["elapsed_ms"] for call in calls)
    median = (durations[7] + durations[8]) / Decimal(2)
    assert summary["evidence_label"] == "ACTUAL LIVE AWS VALIDATION EVIDENCE"
    assert summary["end_to_end_execution_time_ms"] is None
    assert summary["detection_accuracy"] is None
    assert summary["api_calls"]["total"] == len(calls) == 16
    assert summary["api_calls"]["successful"] == successful == 15
    assert summary["api_calls"]["expected_not_found"] == not_found == 1
    assert summary["api_calls"]["permission_errors"] == permission == 0
    assert summary["api_calls"]["unexpected_errors"] == unexpected == 0
    assert Decimal(summary["api_calls"]["duration_ms"]["minimum"]) == min(durations)
    assert Decimal(summary["api_calls"]["duration_ms"]["maximum"]) == max(durations)
    assert Decimal(summary["api_calls"]["duration_ms"]["sum"]) == sum(durations)
    assert Decimal(summary["api_calls"]["duration_ms"]["mean"]) == sum(durations) / Decimal(16)
    assert Decimal(summary["api_calls"]["duration_ms"]["median"]) == median
    assert summary["not_evaluated_absent_resources"] == [
        "S3-001",
        "S3-002",
        "S3-003",
        "EC2-001",
        "EC2-002",
        "EC2-003",
    ]
    assert summary["not_applicable_rules"] == ["IAM-001", "CT-003"]
    assert summary["rule_outcome_counts"]["PASS"] == 5
    assert summary["rule_outcome_counts"]["FAIL"] == 2
    assert "event history is disabled" not in json.dumps(summary).lower()
    for name in (
        "fig_live_api_response_times.png",
        "fig_live_rule_outcomes.png",
        "fig_live_rule_coverage_by_service.png",
    ):
        figure = MULTISERVICE / "figures" / name
        assert figure.stat().st_size > 1000
