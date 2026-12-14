"""CT-001, CT-002 and CT-003.

A missing trail is not treated as missing CloudTrail event history. Event
history can still show recent management events when no trail is configured.
These checks do not read log objects.
"""

from __future__ import annotations

from typing import Any, Mapping

from src.aws_security.schemas import (
    API_FAILURE_CLASSES,
    EvaluationConfig,
    Finding,
    RuleSpec,
    make_finding,
    resource_error_finding,
    scope_findings,
)

_EVENT_HISTORY = (
    "A missing trail is not the same as missing CloudTrail event history. "
    "The CloudTrail console can still show recent management events when no trail is delivering logs to a bucket."
)

CT_001 = RuleSpec(
    rule_id="CT-001",
    service="CloudTrail",
    resource_type="AWS::CloudTrail::Trail",
    title="Required trail absent or logging disabled",
    security_rationale=(
        "A trail that is logging gives a durable copy of API activity. "
        "With no trail, or with logging turned off, that copy is not being written. "
        + _EVENT_HISTORY
    ),
    applicability=(
        "Absence is assessed only when the trail list is account-complete. "
        "A named subset that contains no trails is UNKNOWN, because other trails may exist outside the subset. "
        "Logging status is assessed per collected trail."
    ),
    required_permissions=("cloudtrail:ListTrails", "cloudtrail:DescribeTrails", "cloudtrail:GetTrail", "cloudtrail:GetTrailStatus"),
    detection_logic=(
        "When the account list is complete and empty, FAIL once for the account. "
        "When a trail has IsLogging false, FAIL for that trail. "
        "PASS for a trail whose status was read and IsLogging is true. "
        "ERROR when the status call fails. "
        "UNKNOWN when the list is partial or logging was not returned. "
        "Do not describe the account as having no event history."
    ),
    compliant_configuration="At least the assessed trail exists and GetTrailStatus reports IsLogging true.",
    non_compliant_configuration="An account-complete list contains no trails, or a trail reports IsLogging false.",
    limitations=_EVENT_HISTORY
    + " Log file contents and S3 object ACLs were not read. Organisation trails are recorded and not required.",
    remediation=(
        "Create a multi-region trail in a reviewed log bucket, or re-enable logging on the existing trail. "
        "Do not disable event history while investigating a missing trail; they are different controls."
    ),
    potential_security_impact=(
        "Without a logging trail, an investigator may have only the retained event-history window. "
        "This finding does not say that event history is empty."
    ),
    default_finding_class="control_gap",
)

CT_002 = RuleSpec(
    rule_id="CT-002",
    service="CloudTrail",
    resource_type="AWS::CloudTrail::Trail",
    title="Required multi-region trail coverage absent",
    security_rationale=(
        "A single-region trail does not record management events from the other enabled regions. "
        "IsMultiRegionTrail marks the configuration AWS uses for that coverage. "
        "Coverage is counted only when that trail is also logging."
    ),
    applicability=(
        "Assessed once per collection. A FAIL for absence requires an account-complete trail list. "
        "A partial name list cannot prove that coverage is absent."
    ),
    required_permissions=("cloudtrail:ListTrails", "cloudtrail:DescribeTrails", "cloudtrail:GetTrail", "cloudtrail:GetTrailStatus"),
    detection_logic=(
        "PASS when any collected trail has IsMultiRegionTrail true and IsLogging true. "
        "FAIL when the account list is complete and no trail meets both conditions, and every status was read. "
        "UNKNOWN when a relevant status failed, a field is missing, or the list is not account-complete and no logging multi-region trail was seen. "
        "The check trusts IsMultiRegionTrail. It does not query every region."
    ),
    compliant_configuration="One trail is multi-region and logging.",
    non_compliant_configuration="The complete trail list has no multi-region trail that is logging.",
    limitations=(
        "IsMultiRegionTrail is not verified by calling each region. "
        "IncludeGlobalServiceEvents is recorded and is not a separate failure. "
        "A single-region logging trail still passes CT-001 and fails CT-002."
    ),
    remediation="Enable multi-region logging on a trail that is already logging, or create one trail that is both multi-region and logging.",
    potential_security_impact="API calls in regions outside a single-region trail are missing from that trail. Event history in those regions is a separate control.",
    default_finding_class="control_gap",
)

CT_003 = RuleSpec(
    rule_id="CT-003",
    service="CloudTrail",
    resource_type="AWS::CloudTrail::Trail",
    title="Log file validation disabled",
    security_rationale=(
        "Log file validation stores digest files so a later reader can detect modification or deletion of delivered logs. "
        "The setting is about integrity of delivered files, not about whether logging is on."
    ),
    applicability=(
        "Applies to each collected trail. When the account list is complete and there are no trails, the rule is not applicable "
        "because there is no trail on which to enable validation. Absence is CT-001."
    ),
    required_permissions=("cloudtrail:ListTrails", "cloudtrail:DescribeTrails", "cloudtrail:GetTrail"),
    detection_logic=(
        "PASS when LogFileValidationEnabled is true. "
        "FAIL when it is false. "
        "UNKNOWN when the field was not returned. "
        "NOT_APPLICABLE when a complete list contains no trails. "
        "A trail can fail CT-001 and still pass CT-003 when validation is enabled while logging is off."
    ),
    compliant_configuration="LogFileValidationEnabled is true on the assessed trail.",
    non_compliant_configuration="LogFileValidationEnabled is false on the assessed trail.",
    limitations=(
        "The check does not download digest files or recompute hashes. "
        "Validation enabled with logging disabled does not make the trail a useful evidence store; CT-001 covers logging."
    ),
    remediation="Enable log file validation on each trail that delivers evidence, and keep the digest files with the logs.",
    potential_security_impact="Without validation, deletion or edits of delivered log files are harder to detect from the trail configuration alone.",
    default_finding_class="control_gap",
)

CT_RULES = (CT_001, CT_002, CT_003)


def evaluate_cloudtrail(service_section: Mapping[str, Any], config: EvaluationConfig) -> list[Finding]:
    blocked = scope_findings(
        service_section,
        CT_RULES,
        config,
        allow_account_scope=True,
        region=config.session_region,
        empty_named_status="UNKNOWN",
    )
    if blocked is not None:
        return blocked
    resources = list(service_section.get("resources") or [])
    if service_section.get("account_level_complete") and not resources:
        return [
            _absent(CT_001, config, "FAIL"),
            _coverage(service_section, config),
            _absent(CT_003, config, "NOT_APPLICABLE"),
        ]
    findings = []
    for trail in resources:
        findings.append(_logging(trail, config))
        findings.append(_validation(trail, config))
    findings.append(_coverage(service_section, config))
    return findings


def _absent(spec: RuleSpec, config: EvaluationConfig, status: str) -> Finding:
    observed = {
        "trail_count": 0,
        "account_level_complete": True,
        "note": (
            "No trail was returned by a complete account list. "
            "CloudTrail event history can still exist without a trail."
        ),
    }
    if status == "FAIL":
        return make_finding(
            spec,
            config,
            resource_identifier="account",
            region=config.session_region,
            status="FAIL",
            observed=observed,
            expected={"logging_trail": True},
            exposure="none",
            permission="none",
            finding_class="control_gap",
            impact_key="impact_trail_absent",
        )
    return make_finding(
        spec,
        config,
        resource_identifier="account",
        region=config.session_region,
        status=status,
        observed=observed,
    )


def _logging(trail: Mapping[str, Any], config: EvaluationConfig) -> Finding:
    name = str(trail.get("name") or "unknown-trail")
    region = str(trail.get("home_region") or config.session_region)
    identity = resource_error_finding(CT_001, config, trail, resource_identifier=name, region=region)
    if identity is not None:
        return identity
    error = trail.get("status_error")
    if error:
        status = "ERROR" if error.get("class") in API_FAILURE_CLASSES else "UNKNOWN"
        return make_finding(
            CT_001,
            config,
            resource_identifier=name,
            region=region,
            status=status,
            observed={"status_error": dict(error), "note": "An API failure is not a compliant result."},
        )
    logging = trail.get("is_logging")
    observed = {"name": name, "is_logging": logging, "is_multi_region": trail.get("is_multi_region")}
    if logging is True:
        return make_finding(CT_001, config, resource_identifier=name, region=region, status="PASS", observed=observed)
    if logging is False:
        return make_finding(
            CT_001,
            config,
            resource_identifier=name,
            region=region,
            status="FAIL",
            observed=observed,
            expected={"is_logging": True},
            exposure="none",
            permission="none",
            finding_class="control_gap",
            impact_key="impact_trail_absent",
        )
    return make_finding(
        CT_001,
        config,
        resource_identifier=name,
        region=region,
        status="UNKNOWN",
        observed=observed,
    )


def _validation(trail: Mapping[str, Any], config: EvaluationConfig) -> Finding:
    name = str(trail.get("name") or "unknown-trail")
    region = str(trail.get("home_region") or config.session_region)
    identity = resource_error_finding(CT_003, config, trail, resource_identifier=name, region=region)
    if identity is not None:
        return identity
    enabled = trail.get("log_file_validation_enabled")
    observed = {"name": name, "log_file_validation_enabled": enabled}
    if enabled is True:
        return make_finding(CT_003, config, resource_identifier=name, region=region, status="PASS", observed=observed)
    if enabled is False:
        return make_finding(
            CT_003,
            config,
            resource_identifier=name,
            region=region,
            status="FAIL",
            observed=observed,
            expected={"log_file_validation_enabled": True},
            exposure="none",
            permission="none",
            finding_class="control_gap",
            impact_key="impact_trail_validation",
        )
    return make_finding(
        CT_003,
        config,
        resource_identifier=name,
        region=region,
        status="UNKNOWN",
        observed={"note": "Log file validation was not collected.", **observed},
    )


def _coverage(service_section: Mapping[str, Any], config: EvaluationConfig) -> Finding:
    resources = list(service_section.get("resources") or [])
    complete = bool(service_section.get("account_level_complete"))
    confirmed = []
    unresolved = []
    for trail in resources:
        if trail.get("identity_error"):
            unresolved.append(trail.get("name"))
            continue
        multi = trail.get("is_multi_region")
        logging = trail.get("is_logging")
        if trail.get("status_error") or multi is None or logging is None:
            unresolved.append(trail.get("name"))
            continue
        if multi is True and logging is True:
            confirmed.append(trail.get("name"))
    observed = {
        "account_level_complete": complete,
        "logging_multi_region_trails": confirmed,
        "unresolved_trails": unresolved,
        "trail_names": [trail.get("name") for trail in resources],
    }
    if confirmed:
        return make_finding(
            CT_002,
            config,
            resource_identifier="account",
            region=config.session_region,
            status="PASS",
            observed=observed,
        )
    if unresolved or not complete:
        return make_finding(
            CT_002,
            config,
            resource_identifier="account",
            region=config.session_region,
            status="UNKNOWN",
            observed={
                **observed,
                "note": (
                    "Multi-region coverage was not confirmed. A partial trail list is not evidence that coverage is absent."
                ),
            },
        )
    return make_finding(
        CT_002,
        config,
        resource_identifier="account",
        region=config.session_region,
        status="FAIL",
        observed=observed,
        expected={"logging_multi_region_trail": True},
        exposure="none",
        permission="none",
        finding_class="control_gap",
        impact_key="impact_trail_region",
    )
