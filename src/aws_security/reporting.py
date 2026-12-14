"""Markdown and JSON reports for multi-service findings.

Reports from fixtures and stubs are labelled as synthetic. This module does
not contact AWS and does not write into the IAM evaluation result tables.
"""

from __future__ import annotations

import json
from pathlib import Path

from src.aws_security.risk_prioritisation import (
    CLASS_SCORE_CAPS,
    DEFAULT_THRESHOLDS,
    DEFAULT_WEIGHTS,
    METHODOLOGY_NOTE,
    PrioritisedFinding,
)
from src.aws_security.schemas import FORBIDDEN_OPERATIONS, READ_ONLY_OPERATIONS, RuleSpec, SYNTHETIC_BANNER

_DOC_FIELDS = (
    ("Security rationale", "security_rationale"),
    ("Applicability", "applicability"),
    ("Detection logic", "detection_logic"),
    ("Expected compliant configuration", "compliant_configuration"),
    ("Expected non-compliant configuration", "non_compliant_configuration"),
    ("Limitations", "limitations"),
    ("Remediation", "remediation"),
)


def evidence_banner(ranked: list[PrioritisedFinding]) -> str:
    sources = {item.finding.evidence_source for item in ranked}
    local = {"synthetic_fixture", "botocore_stub"}
    if not sources or sources <= local:
        return SYNTHETIC_BANNER
    return (
        "This report is not a completed live AWS experiment. "
        "A non-fixture evidence source is present. Treat the rows as operational output only "
        "after the operator has approved the named research scope."
    )


def render_markdown(ranked: list[PrioritisedFinding], *, title: str = "Multi-service AWS assessment") -> str:
    lines = [f"# {title}", "", evidence_banner(ranked), "", METHODOLOGY_NOTE, ""]
    lines.append("## Counts")
    lines.append("")
    counts: dict[str, int] = {}
    for item in ranked:
        counts[item.finding.assessment_status] = counts.get(item.finding.assessment_status, 0) + 1
    for status in ("FAIL", "PASS", "NOT_APPLICABLE", "UNKNOWN", "ERROR"):
        lines.append(f"- {status}: {counts.get(status, 0)}")
    lines.append("")
    lines.append("## Prioritised FAIL findings")
    lines.append("")
    fails = [item for item in ranked if item.finding.assessment_status == "FAIL"]
    if not fails:
        lines.append("No FAIL findings in this run.")
    for item in fails:
        finding = item.finding
        lines.extend(
            [
                f"### {finding.rule_id} {finding.resource_identifier}",
                "",
                f"- Class: {finding.finding_class}",
                f"- Status: {finding.assessment_status}",
                f"- Proposed severity: {item.band} ({item.score})",
                f"- Cap: {item.cap_applied or 'none'}",
                f"- Exposure: {finding.exposure_indicator}",
                f"- Permission: {finding.permission_indicator}",
                f"- Impact: {finding.potential_security_impact}",
                f"- Components: {json.dumps(item.components, sort_keys=True)}",
                "",
            ]
        )
    lines.append("## Not scored")
    lines.append("")
    lines.append("UNKNOWN and ERROR are not given a low score. They were not shown to be compliant.")
    lines.append("")
    for item in ranked:
        if item.score is None and item.finding.assessment_status in {"UNKNOWN", "ERROR"}:
            finding = item.finding
            lines.append(
                f"- {finding.rule_id} {finding.resource_identifier}: {finding.assessment_status}"
            )
    lines.append("")
    return "\n".join(lines)


def write_report(directory: Path, ranked: list[PrioritisedFinding], *, title: str = "Multi-service AWS assessment") -> dict[str, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "findings.json"
    markdown_path = directory / "summary.md"
    payload = {
        "banner": evidence_banner(ranked),
        "methodology_note": METHODOLOGY_NOTE,
        "findings": [item.to_dict() for item in ranked],
    }
    json_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    markdown_path.write_text(render_markdown(ranked, title=title), encoding="utf-8")
    return {"json": json_path, "markdown": markdown_path}


def render_catalogue(specs: tuple[RuleSpec, ...]) -> str:
    lines = [
        "# AWS rule catalogue",
        "",
        "These 15 checks are a separate research component from the completed IAM machine-learning study.",
        "They do not retrain models and they do not use the notebook risk engine.",
        "A public IP address, disabled or suspended versioning, and unrestricted outbound traffic are not classified as exploitable vulnerabilities.",
        "IAM-002 is an explicit permission indicator, not an effective-permission analysis.",
        "A missing CloudTrail trail is not described as missing CloudTrail event history.",
        "Since 5 January 2023, a bucket with no stored encryption configuration is treated as SSE-S3 for new uploads.",
        "",
    ]
    for spec in specs:
        lines.extend(
            [
                f"## {spec.rule_id} — {spec.title}",
                "",
                f"- Service: {spec.service}",
                f"- Resource type: {spec.resource_type}",
                f"- Default finding class: {spec.default_finding_class}",
                "",
                "### Security rationale",
                "",
                spec.security_rationale,
                "",
                "### Applicability",
                "",
                spec.applicability,
                "",
                "### Required AWS API permissions",
                "",
            ]
        )
        for permission in spec.required_permissions:
            lines.append(f"- `{permission}`")
        lines.extend(["", "### Detection logic", "", spec.detection_logic, ""])
        lines.extend(["### Expected compliant configuration", "", spec.compliant_configuration, ""])
        lines.extend(["### Expected non-compliant configuration", "", spec.non_compliant_configuration, ""])
        lines.extend(["### Limitations", "", spec.limitations, ""])
        lines.extend(["### Remediation", "", spec.remediation, ""])
        lines.extend(["### Potential security impact", "", spec.potential_security_impact, ""])
    return "\n".join(lines)


def render_permissions() -> str:
    lines = [
        "# AWS permission requirements",
        "",
        "The scanner is read-only. This phase did not read or change the deployed `DissertationSecurityReadOnly` policy.",
        "The actions below are the ones the new collector and the STS identity check are written to call.",
        "If the deployed policy does not grant one of them, the corresponding check returns ERROR or UNKNOWN. It does not return PASS.",
        "",
        "Authentication uses the standard Boto3 credential provider chain through `boto3.Session`.",
        "Temporary MFA credentials may arrive from the process environment, or from an explicitly selected profile.",
        "If both `AWS_ACCESS_KEY_ID` and a profile name are set, the scanner refuses to choose.",
        "Root and any principal other than the expected IAM user (default `dissertation-scanner`) are refused.",
        "The expected region is `eu-west-2` unless a test injects a different expectation.",
        "No account id is hard-coded. The library identity check accepts an optional expected account id.",
        "The live validation script requires a 12-digit account id from the operator and refuses a mismatch.",
        "Boto3 is a dependency of this scanner. It is recorded in `requirements-aws-security.txt`.",
        "The protected research `requirements.txt` was not modified.",
        "",
        "## Read-only operations the code is allowed to call",
        "",
    ]
    for name in sorted(READ_ONLY_OPERATIONS):
        lines.append(f"- `{name}`")
    lines.extend(["", "## Operations the collector guard rejects", ""])
    for name in sorted(FORBIDDEN_OPERATIONS):
        lines.append(f"- `{name}`")
    lines.extend(
        [
            "",
            "## Service actions by check",
            "",
            "IAM checks need `iam:GetUser`, `iam:GetLoginProfile`, `iam:ListMFADevices`, `iam:ListAccessKeys`,",
            "the attached and inline policy reads, and the group policy reads listed on IAM-002.",
            "`iam:GetLoginProfile` is required for IAM-001. `GetUser.PasswordLastUsed` is not a substitute,",
            "because a console password that has never been used has no `PasswordLastUsed` timestamp.",
            "The collector does not call `iam:ListUsers`, so Bedrock or other users outside the named scope are not enumerated.",
            "",
            "S3 configuration checks need bucket-level reads: location, public access block, policy status,",
            "bucket policy, bucket ACL, encryption configuration and versioning.",
            "Account-level Block Public Access uses the S3 Control API method `get_public_access_block` with the caller-supplied account id.",
            "The IAM action for that call is `s3:GetAccountPublicAccessBlock`, not an `s3control:` action.",
            "The collector does not call `s3:ListAllMyBuckets`. The live empty-inventory probe is a separate allowlist and returns only a count.",
            "`s3:GetObject`, `s3:ListBucket` and object ACL reads are not used.",
            "",
            "EC2 and VPC checks use `ec2:DescribeInstances`, `ec2:DescribeVolumes`, `ec2:DescribeSecurityGroups`, `ec2:DescribeVpcs` and `ec2:DescribeNetworkInterfaces`.",
            "Describe calls are filtered by the authorised ids. The collector does not start or stop instances.",
            "`ec2:DescribeNetworkInterfaces` is allowed only for the filtered isolation check on the named experimental security group.",
            "A denial, an API error, or an incomplete page does not count as proof that the group is isolated.",
            "",
            "CloudTrail account inventory uses `cloudtrail:ListTrails` through the eu-west-2 endpoint and follows every pagination token.",
            "Configuration uses `cloudtrail:DescribeTrails`, including shadow trails. `cloudtrail:GetTrail` remains the named-trail path.",
            "`cloudtrail:GetTrailStatus` is used only for a trail homed in an authorised region.",
            "The deployed policy was not changed. If it does not already allow `cloudtrail:ListTrails`, that call returns an error and the account list is not treated as complete.",
            "Account-complete absence detection requires the finished ListTrails inventory. An empty DescribeTrails response is not that inventory.",
            "Log objects in the trail bucket are not read.",
            "",
            "STS uses `sts:GetCallerIdentity` only.",
            "",
            "No call creates, modifies or deletes a resource, disables a control, or generates a credential.",
            "",
        ]
    )
    return "\n".join(lines)


def render_weight_table() -> str:
    lines = [
        "| Weight | Points |",
        "| --- | ---: |",
    ]
    for key in sorted(DEFAULT_WEIGHTS):
        lines.append(f"| {key} | {DEFAULT_WEIGHTS[key]} |")
    lines.extend(["", "| Band | Inclusive range |", "| --- | --- |"])
    for name, low, high in DEFAULT_THRESHOLDS:
        lines.append(f"| {name} | {low}–{high} |")
    lines.extend(["", "| Finding class | Score cap |", "| --- | ---: |"])
    for key in sorted(CLASS_SCORE_CAPS):
        lines.append(f"| {key} | {CLASS_SCORE_CAPS[key]} |")
    return "\n".join(lines)


def catalogue_headings_present(text: str, specs: tuple[RuleSpec, ...]) -> list[str]:
    """Return missing documentation headings. Used by tests."""
    missing = []
    for spec in specs:
        if f"## {spec.rule_id} — " not in text:
            missing.append(spec.rule_id)
        for heading, _attribute in _DOC_FIELDS:
            if f"### {heading}" not in text:
                missing.append(heading)
                break
    return missing
