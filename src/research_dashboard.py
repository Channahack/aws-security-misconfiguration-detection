"""Read-only loaders for the dissertation dashboard.

This module reads saved research files. It does not call AWS, does not
retrain a model, does not change a risk weight, and does not pool live
and offline accuracy.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pandas as pd

from src.aws_security.risk_prioritisation import (
    CLASS_SCORE_CAPS,
    DEFAULT_THRESHOLDS,
    DEFAULT_WEIGHTS,
    IMPACT_BY_RULE,
    METHODOLOGY_NOTE,
    RESOURCE_BY_RULE,
)
from src.aws_security.rule_engine import RULES
from src.explanations import security_summary
from src.risk_engine import LEVELS, calculate_iam_risk
from src.schema import ALL_PROFILES_SCOPE, DEFAULT_THRESHOLD, HELD_OUT_SCOPE

ROOT = Path(__file__).resolve().parents[1]
CONTROLLED = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
COMBINED = ROOT / "research_results" / "combined_evaluation"
COMBINED_V2 = ROOT / "research_results" / "combined_evaluation_v2"
IAM_EVALUATION = CONTROLLED / "iam_final_evaluation"
FINAL = ROOT / "research_results" / "final_evaluation"
ACCOUNT_ID = re.compile(r"\b\d{12}\b")
HISTORICAL_MODE = True
SERVICE_FROM_PREFIX = {"IAM": "IAM", "S3": "S3", "EC2": "EC2", "VPC": "VPC", "CT": "CloudTrail"}


def require_file(path: Path) -> Path:
    if not path.is_file():
        raise FileNotFoundError(f"Saved research file is missing: {path.relative_to(ROOT).as_posix()}")
    return path


def read_table(path: Path) -> pd.DataFrame:
    frame = pd.read_csv(require_file(path))
    if frame.empty:
        raise RuntimeError(f"Saved table is empty and is not reported as a zero-finding result: {path.relative_to(ROOT).as_posix()}")
    return frame


def require_columns(frame: pd.DataFrame, columns: tuple[str, ...], source: str) -> pd.DataFrame:
    missing = [column for column in columns if column not in frame.columns]
    if missing:
        raise RuntimeError(f"{source} is missing columns {missing}. No substitute values were inserted.")
    return frame


def read_json(path: Path) -> dict:
    try:
        payload = json.loads(require_file(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Saved JSON could not be read: {path.relative_to(ROOT).as_posix()}") from exc
    if not isinstance(payload, dict):
        raise RuntimeError(f"Saved JSON is not an object: {path.name}")
    return payload


def redact(value: object) -> str:
    text = "" if value is None or (isinstance(value, float) and pd.isna(value)) else str(value)
    if ACCOUNT_ID.search(text):
        return "[account identifier removed]"
    return text


def service_for_rule(rule_id: str) -> str:
    prefix = str(rule_id).split("-", 1)[0]
    if prefix not in SERVICE_FROM_PREFIX:
        raise ValueError(f"Unknown rule identifier: {rule_id}")
    return SERVICE_FROM_PREFIX[prefix]


def display_metric(value: object) -> str:
    text = "" if value is None or (isinstance(value, float) and pd.isna(value)) else str(value).strip()
    if text in {"", "undefined", "not applicable", "None"}:
        return "Undefined" if text == "undefined" else "N/A"
    return text


def _coverage_phrase(row: pd.Series, label: str) -> str:
    return (
        f"{label}: TP {row['tp']}, TN {row['tn']}, FP {row['fp']}, FN {row['fn']}; "
        f"precision {row['precision']}; recall {row['recall']}; specificity {row['specificity']}."
    )


def rule_catalogue() -> pd.DataFrame:
    """Current evidence comes from Combined Evaluation V2. Version 1 notes stay historical."""
    current = require_columns(
        read_table(COMBINED_V2 / "combined_per_rule_metrics.csv"),
        ("cohort", "service", "rule_id", "tp", "tn", "fp", "fn", "precision", "recall", "specificity"),
        "combined_per_rule_metrics.csv",
    )
    historical = read_table(COMBINED / "SERVICE_RULE_COVERAGE.csv").set_index("rule_id")
    rows = []
    for spec in RULES:
        impact = IMPACT_BY_RULE[spec.rule_id]
        resource = RESOURCE_BY_RULE[spec.rule_id]
        live = current[(current["rule_id"] == spec.rule_id) & (current["cohort"].isin(["live_aws", "live_baseline"]))]
        offline = current[(current["rule_id"] == spec.rule_id) & (current["cohort"].isin(["offline_fixture", "offline_fixtures"]))]
        notes = []
        if live.empty:
            notes.append("Combined Evaluation V2 has no live row for this rule.")
        else:
            notes.append(_coverage_phrase(live.iloc[0], "Live"))
        if offline.empty:
            notes.append("No offline fixture cohort is recorded for this rule.")
        else:
            notes.append(_coverage_phrase(offline.iloc[0], "Offline"))
        earlier = historical.loc[spec.rule_id]
        if earlier["live_aws_evaluated"] == "no" and not live.empty:
            notes.append("Combined Evaluation V1 recorded no live evaluation. That sentence describes the earlier stage.")
        if spec.rule_id == "IAM-002":
            notes.append("IAM-002 remains an explicit administrative indicator and is not an effective-permission calculation.")
        rows.append(
            {
                "rule_id": spec.rule_id,
                "service": spec.service,
                "title": spec.title,
                "condition": spec.detection_logic,
                "required_permissions": ", ".join(spec.required_permissions),
                "finding_class": spec.default_finding_class,
                "risk_logic": (
                    f"{impact} {DEFAULT_WEIGHTS[impact]} + {resource} {DEFAULT_WEIGHTS[resource]}; "
                    f"class cap {CLASS_SCORE_CAPS[spec.default_finding_class]}"
                ),
                "remediation": spec.remediation,
                "limitations": spec.limitations,
                "live_aws_evaluated": "yes" if not live.empty else "no",
                "offline_fixture_evaluated": "yes" if not offline.empty else "no",
                "evidence_note": " ".join(notes),
                "version_1_evidence_note": str(earlier["evidence_note"]),
            }
        )
    frame = pd.DataFrame(rows)
    if len(frame) != 15 or frame["rule_id"].nunique() != 15:
        raise RuntimeError("The implemented catalogue does not contain 15 rules.")
    return frame


def iam_model_comparison() -> pd.DataFrame:
    frame = read_table(COMBINED / "IAM_MODEL_COMPARISON.csv")
    if not (frame["selected_on_training_cv_f1"] == "yes").any():
        raise RuntimeError("Random Forest selection row is missing.")
    return frame


def live_service_metrics() -> pd.DataFrame:
    frame = require_columns(
        read_table(COMBINED_V2 / "combined_live_service_metrics.csv"),
        ("service", "assessments", "binary", "excluded", "tp", "tn", "fp", "fn", "precision", "recall", "f1", "specificity", "coverage_percent"),
        "combined_live_service_metrics.csv",
    )
    if "pooled" in frame.columns:
        raise RuntimeError("A pooled accuracy column is present.")
    return frame


def historical_live_service_metrics() -> pd.DataFrame:
    """Version 1 live table. It predates the IAM live read and is not the current evaluation."""
    return read_table(COMBINED / "LIVE_AWS_SERVICE_METRICS.csv")


def offline_metrics() -> pd.DataFrame:
    frame = require_columns(
        read_table(COMBINED_V2 / "combined_offline_service_metrics.csv"),
        ("service", "fixtures", "assessments", "binary", "excluded", "tp", "tn", "fp", "fn", "pooled"),
        "combined_offline_service_metrics.csv",
    )
    if (frame["pooled"] != "no").any():
        raise RuntimeError("Offline metrics are marked as pooled.")
    return frame


def assessment_coverage() -> pd.DataFrame:
    return require_columns(
        read_table(COMBINED_V2 / "combined_assessment_coverage.csv"),
        ("category", "cohort", "assessments", "binary", "excluded", "coverage", "pooled"),
        "combined_assessment_coverage.csv",
    )


def per_rule_metrics() -> pd.DataFrame:
    return read_table(COMBINED_V2 / "combined_per_rule_metrics.csv")


def live_timing_metrics() -> pd.DataFrame:
    return require_columns(
        read_table(COMBINED_V2 / "combined_live_timing_metrics.csv"),
        ("experiment", "workload", "authentication_ms", "collection_ms", "verification_ms", "rule_evaluation_ms", "risk_scoring_ms", "residual_or_overhead_ms", "end_to_end_ms", "individual_sts_ms", "comparable_across_services"),
        "combined_live_timing_metrics.csv",
    )


def iam_live_stage_timings() -> pd.DataFrame:
    return require_columns(
        read_table(IAM_EVALUATION / "iam_live_stage_timings.csv"),
        ("stage", "duration_ms", "percent_of_end_to_end"),
        "iam_live_stage_timings.csv",
    )


def iam_live_api_timings() -> pd.DataFrame:
    frame = require_columns(
        read_table(IAM_EVALUATION / "iam_live_api_performance.csv"),
        ("sequence", "operation", "duration_ms", "individual_sts_duration"),
        "iam_live_api_performance.csv",
    )
    operations = frame[frame["sequence"].notna()].copy()
    recorded_total = frame[frame["operation"] == "recorded_iam_total"]
    if len(operations) != 9 or recorded_total.empty:
        raise RuntimeError("The IAM live export does not contain nine operation rows and their recorded total.")
    measured = round(float(operations["duration_ms"].sum()), 3)
    published = round(float(recorded_total.iloc[0]["duration_ms"]), 3)
    if measured != published:
        raise RuntimeError("The nine IAM operation durations do not add up to the recorded total.")
    return operations.reset_index(drop=True)


def iam_local_fixture_timings() -> pd.DataFrame:
    return require_columns(
        read_table(CONTROLLED / "iam_preparation" / "iam_local_processing_times.csv"),
        ("case_id", "mean_ms", "sample_sd_ms"),
        "iam_local_processing_times.csv",
    )


def iam_exclusion_counts() -> pd.DataFrame:
    frame = require_columns(
        read_table(CONTROLLED / "iam_preparation" / "iam_exclusion_reasons.csv"),
        ("exclusion_reason", "count"),
        "iam_exclusion_reasons.csv",
    )
    labels = frame["exclusion_reason"].astype(str).str.split(" ").str[0]
    return pd.DataFrame({"exclusion": labels, "count": frame["count"].astype(int)})


def risk_evidence() -> pd.DataFrame:
    frame = require_columns(
        read_table(COMBINED_V2 / "combined_risk_evidence.csv"),
        ("scale", "item", "value", "evidence", "combined_with_other_scale"),
        "combined_risk_evidence.csv",
    )
    ec2 = frame[frame["item"] == "EC2-002 offline"]
    if ec2.empty or not str(ec2.iloc[0]["value"]).startswith("30"):
        raise RuntimeError("EC2-002 score 30 Medium is missing from Combined Evaluation V2. Integration stopped.")
    if (frame["combined_with_other_scale"] != "no").any():
        raise RuntimeError("Risk evidence is marked as combined across scales.")
    return frame


def evaluation_facts() -> dict:
    return read_json(COMBINED_V2 / "combined_evaluation_facts_v2.json")


def evidence_inventory() -> pd.DataFrame:
    return read_table(COMBINED_V2 / "combined_research_evidence_inventory.csv")


def methodology_figure() -> Path:
    return COMBINED_V2 / "figures" / "fig_v2_methodology.png"


def combined_report_pdf() -> Path:
    return COMBINED_V2 / "Combined_Evaluation_V2.pdf"


def detection_times() -> pd.DataFrame:
    return read_table(COMBINED / "DETECTION_TIME_COMPARISON.csv")


def risk_comparison() -> pd.DataFrame:
    return read_table(COMBINED / "RISK_PRIORITISATION_COMPARISON.csv")


def objective_traceability() -> pd.DataFrame:
    frame = require_columns(
        read_table(COMBINED_V2 / "OBJECTIVE_TRACEABILITY_V2.csv"),
        ("identifier", "original_wording", "achievement", "unachieved_scope", "evidence"),
        "OBJECTIVE_TRACEABILITY_V2.csv",
    )
    if set(frame["achievement"]) != {"Partially achieved"} or len(frame) != 4:
        raise RuntimeError("Objective classifications are not the four partial results recorded in version 2.")
    return frame


def historical_objective_traceability() -> pd.DataFrame:
    return read_table(COMBINED / "RESEARCH_OBJECTIVE_TRACEABILITY.csv")


def research_counts() -> dict[str, int]:
    """Counts taken from saved tables. They are not a pooled accuracy."""
    catalogue = rule_catalogue()
    models = iam_model_comparison()
    coverage = assessment_coverage()
    offline = offline_metrics()
    timings = live_timing_metrics()
    objectives = objective_traceability()
    dataset = read_table(ROOT / "02_iam_dataset.csv")
    held_out = coverage[(coverage["category"] == "machine_learning") & (coverage["cohort"] == "held_out_profiles")]
    fixture_values = [int(value) for value in offline["fixtures"] if str(value).isdigit()]
    s3_runs = int(timings["experiment"].astype(str).str.startswith("EXP-S3").sum())
    counts = {
        "services": int(catalogue["service"].nunique()),
        "rules": int(len(catalogue)),
        "classifiers": int((models["model"] != "Feature-flag rule baseline").sum()),
        "profiles": int(len(dataset)),
        "held_out_profiles": int(held_out.iloc[0]["assessments"]) if not held_out.empty else 0,
        "offline_fixtures": int(sum(fixture_values)),
        "live_executions": int(len(timings)),
        "s3_repeated_executions": s3_runs,
        "partial_objectives": int((objectives["achievement"] == "Partially achieved").sum()),
    }
    expected = {
        "services": 5,
        "rules": 15,
        "classifiers": 4,
        "profiles": 1000,
        "held_out_profiles": 200,
        "offline_fixtures": 71,
        "live_executions": 7,
        "s3_repeated_executions": 3,
        "partial_objectives": 4,
    }
    if counts != expected:
        raise RuntimeError(f"Saved evidence counts {counts} do not match the version 2 research record {expected}.")
    return counts


def iam_held_out_bands() -> pd.DataFrame:
    frame = read_table(FINAL / "risk_prioritisation_results.csv")
    selected = frame[frame["model"] == "Random Forest"][["risk_level", "n_profiles"]].copy()
    return selected


def _blank_score() -> dict[str, str]:
    return {"finding_class": "", "priority_score": "", "priority_band": "not scored", "exposure": ""}


def _score_index() -> dict[tuple[str, str, str, str], dict[str, str]]:
    index: dict[tuple[str, str, str, str], dict[str, str]] = {}

    def add(
        evidence: str,
        experiment: str,
        rule_id: str,
        resource: object,
        finding_class: object,
        score: object,
        band: object,
        exposure: object = "",
    ) -> None:
        index[(evidence, experiment, rule_id, redact(resource))] = {
            "finding_class": redact(finding_class),
            "priority_score": "" if score is None or (isinstance(score, float) and pd.isna(score)) or str(score) in {"", "nan"} else str(score),
            "priority_band": "not scored" if band is None or str(band) in {"", "nan"} else str(band),
            "exposure": redact(exposure),
        }

    for path in CONTROLLED.rglob("risk_findings.csv"):
        text = path.as_posix()
        if "offline" in text:
            evidence = "offline_fixture"
        elif any(token in text for token in ("/runs/", "/vpc_runs/", "/ec2_runs/", "/cloudtrail_runs/")):
            evidence = "live_aws"
        else:
            continue
        table = pd.read_csv(path)
        experiment_column = "experiment_id" if "experiment_id" in table.columns else "case_id"
        for row in table.itertuples(index=False):
            record = row._asdict()
            add(
                evidence,
                str(record[experiment_column]),
                str(record["rule_id"]),
                record.get("resource_id", ""),
                record.get("finding_class", ""),
                record.get("priority_score", ""),
                record.get("priority_band", ""),
                record.get("exposure", ""),
            )
    for folder, evidence in (
        (CONTROLLED / "ec2_offline_fixtures", "offline_fixture"),
        (CONTROLLED / "cloudtrail_preparation" / "offline_fixtures", "offline_fixture"),
    ):
        for path in folder.glob("*/actual_outcomes.json"):
            payload = json.loads(path.read_text(encoding="utf-8"))
            for item in payload["outcomes"]:
                add(
                    evidence,
                    item["case_id"],
                    item["rule_id"],
                    item.get("resource_id", ""),
                    item.get("finding_class", ""),
                    item.get("priority_score", ""),
                    item.get("priority_band", ""),
                    item.get("exposure", ""),
                )
    iam_scores = read_table(CONTROLLED / "iam_preparation" / "iam_risk_findings.csv")
    published = read_table(IAM_EVALUATION / "iam_offline_risk_findings.csv")
    score_columns = ["case_id", "rule_id", "resource_id", "priority_score", "priority_band"]
    left = iam_scores[score_columns].sort_values(score_columns).reset_index(drop=True)
    right = published[score_columns].sort_values(score_columns).reset_index(drop=True)
    if not left.equals(right):
        raise RuntimeError("The IAM offline risk tables disagree. No score was chosen silently.")
    for row in iam_scores.itertuples(index=False):
        record = row._asdict()
        add(
            "offline_fixture",
            str(record["case_id"]),
            str(record["rule_id"]),
            record.get("resource_id", ""),
            record.get("finding_class", ""),
            record.get("priority_score", ""),
            record.get("priority_band", ""),
            record.get("exposure", ""),
        )
    return index


def _append_comparison(rows: list[dict], table: pd.DataFrame, evidence: str, source: Path, experiment_column: str) -> None:
    scores = _score_index()
    for record in table.to_dict(orient="records"):
        experiment = str(record[experiment_column])
        rule_id = str(record["rule_id"])
        status = str(record["actual_status"])
        if status not in {"PASS", "FAIL", "UNKNOWN", "ERROR", "NOT_APPLICABLE"}:
            raise RuntimeError(f"Unexpected assessment status {status}")
        classification = "" if pd.isna(record.get("classification", "")) else str(record.get("classification", ""))
        resource = redact(record.get("resource_id", ""))
        score = scores.get((evidence, experiment, rule_id, resource), _blank_score())
        if status != "FAIL":
            score = {**score, "priority_score": "", "priority_band": "not scored"}
        if "versioning_observed" in record and not pd.isna(record.get("versioning_observed")):
            observed = f"Observed bucket versioning: {record['versioning_observed']}"
        elif "inbound_state_observed" in record and not pd.isna(record.get("inbound_state_observed")):
            observed = f"Observed inbound state: {record['inbound_state_observed']}"
        else:
            observed = status
        rows.append(
            {
                "source_id": f"{evidence}::{experiment}::{rule_id}::{resource or 'scope'}",
                "evidence_class": evidence,
                "service": service_for_rule(rule_id),
                "experiment": experiment,
                "rule_id": rule_id,
                "expected_status": "" if pd.isna(record.get("expected_status", "")) else str(record.get("expected_status", "")),
                "assessment_status": status,
                "assessment_inclusion": "binary" if classification in {"TP", "TN", "FP", "FN"} else "excluded",
                "classification": classification,
                "finding_class": score["finding_class"] or ("none" if status == "PASS" else ""),
                "priority_score": score["priority_score"],
                "priority_band": score["priority_band"],
                "configuration_evidence": redact(observed),
                "resource_id": resource,
                "observation_timestamp": redact(record.get("observation_timestamp", "not a live observation" if evidence != "live_aws" else "")),
                "evidence_source": source.relative_to(ROOT).as_posix(),
                "exclusion_reason": "" if pd.isna(record.get("exclusion_reason", "")) else str(record.get("exclusion_reason", "")),
            }
        )


def load_findings() -> pd.DataFrame:
    rows: list[dict] = []
    s3_path = CONTROLLED / "final_evaluation" / "combined_expected_vs_actual.csv"
    s3 = read_table(s3_path)
    s3["observation_timestamp"] = s3["run_stamp"].map(_stamp_to_utc)
    _append_comparison(rows, s3, "live_aws", s3_path, "experiment_id")
    vpc_path = CONTROLLED / "vpc_final_evaluation" / "combined_expected_vs_actual.csv"
    vpc = read_table(vpc_path)
    vpc["observation_timestamp"] = vpc["evidence_class"].map(lambda value: "2026-12-07T23:12:09Z" if value == "live_baseline" else "not a live observation")
    for evidence_name, evidence_key in (("live_baseline", "live_aws"), ("offline_fixtures", "offline_fixture")):
        subset = vpc[vpc["evidence_class"] == evidence_name]
        _append_comparison(rows, subset, evidence_key, vpc_path, "experiment_id")
    ec2_offline_path = CONTROLLED / "ec2_preparation" / "ec2_expected_vs_actual.csv"
    ec2_offline = read_table(ec2_offline_path)
    ec2_offline["observation_timestamp"] = "not a live observation"
    _append_comparison(rows, ec2_offline, "offline_fixture", ec2_offline_path, "case_id")
    ec2_live_path = CONTROLLED / "ec2_runs" / "EXP-EC2-A" / "20261208T203209Z" / "expected_vs_actual.csv"
    ec2_live = read_table(ec2_live_path)
    ec2_live["observation_timestamp"] = "2026-12-08T20:32:09Z"
    _append_comparison(rows, ec2_live, "live_aws", ec2_live_path, "case_id")
    ct_offline_path = CONTROLLED / "cloudtrail_preparation" / "cloudtrail_expected_vs_actual.csv"
    ct_offline = read_table(ct_offline_path)
    ct_offline["observation_timestamp"] = "not a live observation"
    _append_comparison(rows, ct_offline, "offline_fixture", ct_offline_path, "case_id")
    ct_live_path = CONTROLLED / "cloudtrail_runs" / "EXP-CT-LIVE" / "20261210T034819Z" / "expected_vs_actual.csv"
    ct_live = read_table(ct_live_path)
    ct_live["observation_timestamp"] = "2026-12-10T03:48:19Z"
    _append_comparison(rows, ct_live, "live_aws", ct_live_path, "case_id")
    iam_offline_path = CONTROLLED / "iam_preparation" / "iam_expected_vs_actual.csv"
    iam_offline = read_table(iam_offline_path)
    iam_offline["observation_timestamp"] = "not a live observation"
    _append_comparison(rows, iam_offline, "offline_fixture", iam_offline_path, "case_id")
    iam_live_path = IAM_EVALUATION / "iam_live_expected_vs_actual.csv"
    iam_live = read_table(iam_live_path)
    cell_to_class = {"true_positive": "TP", "true_negative": "TN", "false_positive": "FP", "false_negative": "FN"}
    iam_live["classification"] = [
        cell_to_class.get(str(reason), "") if metric == "binary" else ""
        for metric, reason in zip(iam_live["metric_class"], iam_live["cell_or_reason"], strict=True)
    ]
    iam_live["exclusion_reason"] = [
        "" if metric == "binary" else str(reason)
        for metric, reason in zip(iam_live["metric_class"], iam_live["cell_or_reason"], strict=True)
    ]
    iam_live["experiment_id"] = "EXP-IAM-LIVE"
    iam_live["observation_timestamp"] = "historical controlled observation"
    live_document = read_json(CONTROLLED / "iam_runs" / "iam_live_result.json")
    if "risk_findings" in live_document or live_document.get("experiment_id") != "EXP-IAM-LIVE":
        raise RuntimeError("The IAM live result does not match the preserved experiment record.")
    _append_comparison(rows, iam_live, "live_aws", iam_live_path, "experiment_id")
    frame = pd.DataFrame(rows)
    if frame["source_id"].duplicated().any():
        raise RuntimeError("Source-qualified finding identifiers collide.")
    if frame["assessment_status"].isin(["UNKNOWN", "ERROR"]).eq(False).all() and (frame["assessment_status"] == "PASS").any():
        pass
    unknown = frame[frame["assessment_status"].isin(["UNKNOWN", "ERROR"])]
    if not unknown.empty and (unknown["classification"] == "TN").any():
        raise RuntimeError("UNKNOWN or ERROR was stored as a true negative.")
    iam_offline_counts = cohort_confusion(frame, "offline_fixture", "IAM")
    iam_live_counts = cohort_confusion(frame, "live_aws", "IAM")
    offline_iam = offline_metrics()
    offline_iam = offline_iam[offline_iam["service"] == "IAM"].iloc[0]
    live_iam = live_service_metrics()
    live_iam = live_iam[live_iam["service"] == "IAM"].iloc[0]
    if iam_offline_counts["TP"] != int(offline_iam["tp"]) or iam_offline_counts["TN"] != int(offline_iam["tn"]) or iam_offline_counts["excluded"] != int(offline_iam["excluded"]):
        raise RuntimeError("IAM offline findings do not reconcile with Combined Evaluation V2.")
    if iam_live_counts["TP"] != int(live_iam["tp"]) or iam_live_counts["TN"] != int(live_iam["tn"]) or iam_live_counts["excluded"] != int(live_iam["excluded"]):
        raise RuntimeError("IAM live findings do not reconcile with Combined Evaluation V2.")
    live_iam_rows = frame[(frame["evidence_class"] == "live_aws") & (frame["service"] == "IAM")]
    if live_iam_rows.empty or (live_iam_rows["priority_score"] != "").any():
        raise RuntimeError("A live IAM risk score was inserted although the live result exported none.")
    return frame


def _stamp_to_utc(stamp: str) -> str:
    text = str(stamp)
    return f"{text[0:4]}-{text[4:6]}-{text[6:8]}T{text[9:11]}:{text[11:13]}:{text[13:15]}Z"


def filter_findings(
    frame: pd.DataFrame,
    *,
    service: str = "All",
    evidence: str = "All",
    experiment: str = "All",
    status: str = "All",
    expected: str = "All",
    inclusion: str = "All",
    finding_class: str = "All",
    severity: str = "All",
    rule_id: str = "All",
) -> pd.DataFrame:
    selected = frame
    for column, choice in (
        ("service", service),
        ("evidence_class", evidence),
        ("experiment", experiment),
        ("assessment_status", status),
        ("expected_status", expected),
        ("assessment_inclusion", inclusion),
        ("finding_class", finding_class),
        ("priority_band", severity),
        ("rule_id", rule_id),
    ):
        if choice != "All":
            selected = selected[selected[column] == choice]
    return selected.copy()


def cohort_confusion(frame: pd.DataFrame, evidence: str, service: str) -> dict[str, int]:
    subset = frame[(frame["evidence_class"] == evidence) & (frame["service"] == service)]
    binary = subset[subset["classification"].isin(["TP", "TN", "FP", "FN"])]
    return {
        "TP": int((binary["classification"] == "TP").sum()),
        "TN": int((binary["classification"] == "TN").sum()),
        "FP": int((binary["classification"] == "FP").sum()),
        "FN": int((binary["classification"] == "FN").sum()),
        "excluded": int((~subset["classification"].isin(["TP", "TN", "FP", "FN"])).sum()),
    }


def iam_weight_rows() -> pd.DataFrame:
    """Weights used by calculate_iam_risk. The cap is 100."""
    return pd.DataFrame(
        [
            {"factor": "Full administrator access", "weight": 30},
            {"factor": "Public principal", "weight": 25},
            {"factor": "PassRole wildcard", "weight": 20},
            {"factor": "Privilege-escalation action present", "weight": 20},
            {"factor": "Wildcard resource", "weight": 10},
            {"factor": "Wildcard action", "weight": 10},
            {"factor": "MFA disabled", "weight": 10},
            {"factor": "Production environment", "weight": 5},
        ]
    )


def multiservice_weight_rows() -> pd.DataFrame:
    return pd.DataFrame([{"component": key, "weight": value} for key, value in DEFAULT_WEIGHTS.items()])


def iam_bands() -> pd.DataFrame:
    return pd.DataFrame([{"band": name, "minimum": low, "maximum": high} for name, low, high in LEVELS])


def multiservice_bands() -> pd.DataFrame:
    return pd.DataFrame([{"band": name, "minimum": low, "maximum": high} for name, low, high in DEFAULT_THRESHOLDS])


def approval_flags_are_false() -> bool:
    folder = CONTROLLED
    for name in ("s3_experiment_scope.json", "vpc_experiment_scope.json", "ec2_experiment_scope.json", "cloudtrail_experiment_scope.json", "iam_experiment_scope.json"):
        payload = json.loads((folder / name).read_text(encoding="utf-8"))
        if payload.get("operator_approved") is not False:
            return False
        if "live_execution_authorised" in payload and payload["live_execution_authorised"] is not False:
            return False
    for path in (
        ROOT / "research_results" / "aws_multiservice" / "proposed_live_scope.json",
        ROOT / "research_results" / "aws_multiservice" / "timing_benchmark_scope.json",
    ):
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("operator_approved") is not False:
            return False
    return True


HELD_OUT_SCOPE_SENTENCE = (
    "This view uses the 200 held-out profiles. Those profiles were excluded from model training."
)
ALL_LABELLED_SCOPE_SENTENCE = (
    "This view uses all 1,000 labelled profiles, including the 800 training profiles and the 200 held-out profiles. "
    "These figures are not independent held-out performance."
)
_TRAINING_SCOPE_SENTENCE = (
    "This view includes training profiles, so those figures are not the dissertation benchmark."
)


def present_security_summary(
    *,
    model_name: str,
    assessed: int,
    flagged: int,
    high_or_critical: int,
    metrics: dict | None,
    scope: str,
    threshold: float,
) -> str:
    """State the selected dataset scope without treating a threshold change as a scope change.

    ``security_summary`` remains unchanged. Its benchmark flag is used only to
    suppress the training-profile sentence on the held-out scope. The threshold
    sentence stays separate.
    """
    if scope not in {HELD_OUT_SCOPE, ALL_PROFILES_SCOPE}:
        raise ValueError(f"Unknown assessment scope: {scope}")
    held_out = scope == HELD_OUT_SCOPE
    text = security_summary(
        model_name=model_name,
        assessed=assessed,
        flagged=flagged,
        high_or_critical=high_or_critical,
        metrics=metrics,
        scope_is_benchmark=held_out,
        threshold_adjusted=abs(float(threshold) - DEFAULT_THRESHOLD) >= 1e-9,
    )
    scope_sentence = HELD_OUT_SCOPE_SENTENCE if held_out else ALL_LABELLED_SCOPE_SENTENCE
    if _TRAINING_SCOPE_SENTENCE in text:
        text = text.replace(_TRAINING_SCOPE_SENTENCE, scope_sentence)
    else:
        marker = "The risk band is a separate heuristic."
        text = text.replace(marker, f"{scope_sentence} {marker}")
    return text


def research_calculation_unchanged() -> bool:
    """Confirm the notebook score still uses the published weights."""
    sample = pd.DataFrame(
        [
            {
                "has_full_admin": 1,
                "has_public_principal": 0,
                "has_passrole_wildcard": 0,
                "priv_esc_action_count": 0,
                "has_wildcard_resource": 0,
                "has_wildcard_action": 0,
                "mfa_enabled": 1,
                "is_prod": 0,
            }
        ]
    )
    return float(calculate_iam_risk(sample).iloc[0]) == 30.0 and METHODOLOGY_NOTE.startswith("These weights")
