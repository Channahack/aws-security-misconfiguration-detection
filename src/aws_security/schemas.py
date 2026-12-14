"""Finding schema and shared types for the multi-service rule assessment.

This module does not load the dissertation models and it does not import
the IAM notebook risk engine. Scores for these findings are applied later
by ``risk_prioritisation``, using a separate and explicitly unvalidated scale.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Mapping

ASSESSMENT_STATUSES = ("PASS", "FAIL", "NOT_APPLICABLE", "UNKNOWN", "ERROR")

API_FAILURE_CLASSES = frozenset(
    {
        "access_denied",
        "expired_credentials",
        "missing_credentials",
        "rejected_credentials",
        "throttling",
        "api_error",
        "connection_error",
    }
)

# Collector calls may use every name except get_caller_identity.
# Authentication may use get_caller_identity only.
READ_ONLY_OPERATIONS = frozenset(
    {
        "get_caller_identity",
        "get_user",
        "get_login_profile",
        "list_mfa_devices",
        "list_access_keys",
        "list_attached_user_policies",
        "list_user_policies",
        "get_user_policy",
        "list_groups_for_user",
        "list_attached_group_policies",
        "list_group_policies",
        "get_group_policy",
        "get_policy",
        "get_policy_version",
        "get_bucket_location",
        "get_public_access_block",
        "get_bucket_policy_status",
        "get_bucket_acl",
        "get_bucket_encryption",
        "get_bucket_versioning",
        "get_bucket_policy",
        "describe_instances",
        "describe_volumes",
        "describe_security_groups",
        "describe_network_interfaces",
        "describe_vpcs",
        "describe_trails",
        "get_trail",
        "get_trail_status",
        "list_trails",
    }
)

COLLECTOR_OPERATIONS = READ_ONLY_OPERATIONS - {"get_caller_identity"}

FORBIDDEN_OPERATIONS = frozenset(
    {
        "get_object",
        "list_objects",
        "list_objects_v2",
        "select_object_content",
        "get_secret_value",
        "get_parameter",
        "create_access_key",
        "create_user",
        "put_bucket_policy",
        "put_object",
        "delete_bucket",
        "authorize_security_group_ingress",
        "stop_logging",
        "update_trail",
        "delete_trail",
        "run_instances",
        "terminate_instances",
        "list_users",
        "list_buckets",
    }
)

DEFAULT_ACCESS_KEY_MAX_AGE_DAYS = 90.0
EXPECTED_SCANNER_USER = "dissertation-scanner"
EXPECTED_REGION = "eu-west-2"

SYNTHETIC_BANNER = (
    "SYNTHETIC LOCAL FIXTURE RESULT — NOT LIVE AWS EXPERIMENTAL EVIDENCE. "
    "These rows were produced from labelled fixtures or stubbed API responses."
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def parse_time(value: str | datetime) -> datetime:
    """Parse an ISO-8601 timestamp. Naive values are treated as UTC."""
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class EvaluationConfig:
    """Knobs for a rule run. Defaults match the documented research checks."""

    as_of: datetime | None = None
    access_key_max_age_days: float = DEFAULT_ACCESS_KEY_MAX_AGE_DAYS
    evidence_source: str = "synthetic_fixture"
    session_region: str = EXPECTED_REGION
    s3_require_kms: bool = False
    s3_require_encryption_policy: bool = False

    def __post_init__(self) -> None:
        if self.access_key_max_age_days <= 0:
            raise ValueError("access_key_max_age_days must be greater than zero")
        if self.as_of is not None and self.as_of.tzinfo is None:
            object.__setattr__(self, "as_of", self.as_of.replace(tzinfo=timezone.utc))

    def assessed_at(self) -> datetime:
        return self.as_of if self.as_of is not None else utc_now()


@dataclass(frozen=True)
class RuleSpec:
    """Documented behaviour of one representative check."""

    rule_id: str
    service: str
    resource_type: str
    title: str
    security_rationale: str
    applicability: str
    required_permissions: tuple[str, ...]
    detection_logic: str
    compliant_configuration: str
    non_compliant_configuration: str
    limitations: str
    remediation: str
    potential_security_impact: str
    default_finding_class: str


@dataclass(frozen=True)
class Finding:
    """One assessed rule against one resource or one authorised scope."""

    finding_id: str
    rule_id: str
    service: str
    resource_type: str
    resource_identifier: str
    region: str
    assessment_status: str
    observed_configuration: dict[str, Any]
    expected_configuration: dict[str, Any]
    security_rationale: str
    exposure_indicator: str
    permission_indicator: str
    potential_security_impact: str
    proposed_severity: str
    remediation_guidance: str
    assessment_timestamp: str
    evidence_source: str
    finding_class: str
    limitations: str
    impact_key: str | None = None
    resource_context: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.assessment_status not in ASSESSMENT_STATUSES:
            raise ValueError(f"Unsupported assessment status: {self.assessment_status}")

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        return payload

    def with_severity(self, proposed_severity: str) -> "Finding":
        return replace(self, proposed_severity=proposed_severity)


def _indicator_defaults(status: str, exposure: str | None, permission: str | None) -> tuple[str, str]:
    if status == "FAIL":
        if not exposure or not permission:
            raise ValueError("FAIL findings require exposure and permission indicators")
        return exposure, permission
    if status == "PASS":
        return exposure or "none", permission or "none"
    if status == "NOT_APPLICABLE":
        return exposure or "none", permission or "not_applicable"
    return exposure or "unknown", permission or "unknown"


def make_finding(
    spec: RuleSpec,
    config: EvaluationConfig,
    *,
    resource_identifier: str,
    region: str,
    status: str,
    observed: Mapping[str, Any],
    expected: Mapping[str, Any] | None = None,
    exposure: str | None = None,
    permission: str | None = None,
    finding_class: str | None = None,
    impact_key: str | None = None,
    resource_context: Mapping[str, Any] | None = None,
    resource_type: str | None = None,
) -> Finding:
    exposure_value, permission_value = _indicator_defaults(status, exposure, permission)
    if status == "FAIL":
        chosen_class = finding_class or spec.default_finding_class
        severity = "not_prioritised"
    elif status in {"ERROR", "UNKNOWN"}:
        chosen_class = "none"
        severity = "not_assessed"
    else:
        chosen_class = "none"
        severity = "none"
    identifier = str(resource_identifier)
    return Finding(
        finding_id=f"{spec.rule_id}:{identifier}",
        rule_id=spec.rule_id,
        service=spec.service,
        resource_type=resource_type or spec.resource_type,
        resource_identifier=identifier,
        region=region,
        assessment_status=status,
        observed_configuration=dict(observed),
        expected_configuration=dict(expected or {"summary": spec.compliant_configuration}),
        security_rationale=spec.security_rationale,
        exposure_indicator=exposure_value,
        permission_indicator=permission_value,
        potential_security_impact=spec.potential_security_impact,
        proposed_severity=severity,
        remediation_guidance=spec.remediation,
        assessment_timestamp=config.assessed_at().isoformat(),
        evidence_source=config.evidence_source,
        finding_class=chosen_class,
        limitations=spec.limitations,
        impact_key=impact_key,
        resource_context=dict(resource_context or {}),
    )


def section(
    scope_mode: str,
    resources: list[dict[str, Any]] | None = None,
    *,
    account_level_complete: bool = False,
    errors: list[dict[str, Any]] | None = None,
    scope_description: str = "",
) -> dict[str, Any]:
    if scope_mode not in {"none", "named", "account"}:
        raise ValueError(f"Unsupported scope mode: {scope_mode}")
    return {
        "scope_mode": scope_mode,
        "account_level_complete": account_level_complete,
        "resources": list(resources or []),
        "errors": list(errors or []),
        "scope_description": scope_description,
    }


def empty_service_sections() -> dict[str, dict[str, Any]]:
    description = "Service was not part of this fixture."
    return {
        "iam": section("none", scope_description=description),
        "s3": section("none", scope_description=description),
        "ec2": section("none", scope_description=description),
        "network": section("none", scope_description=description),
        "cloudtrail": section("none", scope_description=description),
    }


def fatal_section_error(service_section: Mapping[str, Any]) -> dict[str, Any] | None:
    for item in service_section.get("errors") or []:
        if item.get("class") in API_FAILURE_CLASSES:
            return dict(item)
    return None


def scope_findings(
    service_section: Mapping[str, Any],
    specs: tuple[RuleSpec, ...],
    config: EvaluationConfig,
    *,
    allow_account_scope: bool,
    region: str,
    empty_named_status: str = "NOT_APPLICABLE",
) -> list[Finding] | None:
    """Return a full set of findings when the section cannot reach resources.

    ``None`` means each resource should be assessed. An empty authorised
    list is not a compliant result. An API failure is not a pass.
    """
    mode = service_section.get("scope_mode")
    fatal = fatal_section_error(service_section)
    if fatal is not None:
        observed = {
            "collection_error": fatal,
            "note": (
                f"The collection failed ({fatal.get('class')}). "
                "The failure is not a compliant result."
            ),
        }
        return [
            make_finding(
                spec,
                config,
                resource_identifier="authorised-scope",
                region=region,
                status="ERROR",
                observed=observed,
            )
            for spec in specs
        ]
    if mode == "none" or (mode == "account" and not allow_account_scope):
        observed = {
            "scope_mode": mode,
            "note": (
                "This service was not authorised for collection. "
                "The rule was not treated as compliant."
            ),
        }
        return [
            make_finding(
                spec,
                config,
                resource_identifier="authorised-scope",
                region=region,
                status="UNKNOWN",
                observed=observed,
            )
            for spec in specs
        ]
    resources = list(service_section.get("resources") or [])
    if not resources:
        if service_section.get("account_level_complete") and allow_account_scope:
            return None
        note = (
            "No resources were included in the authorised scope. "
            "The rule was not applied and the account was not marked compliant."
        )
        if empty_named_status == "UNKNOWN":
            note = (
                "The authorised scope did not include a complete result for this control. "
                "Missing data was not treated as compliant and was not treated as a confirmed absence."
            )
        return [
            make_finding(
                spec,
                config,
                resource_identifier="authorised-scope",
                region=region,
                status=empty_named_status,
                observed={"scope_mode": mode, "note": note},
            )
            for spec in specs
        ]
    return None


def resource_error_finding(
    spec: RuleSpec,
    config: EvaluationConfig,
    resource: Mapping[str, Any],
    *,
    resource_identifier: str,
    region: str,
) -> Finding | None:
    error = resource.get("identity_error")
    if not error:
        return None
    status = "ERROR" if error.get("class") in API_FAILURE_CLASSES else "UNKNOWN"
    return make_finding(
        spec,
        config,
        resource_identifier=resource_identifier,
        region=region,
        status=status,
        observed={"identity_error": dict(error), "resource": resource_identifier},
    )


def error_record(
    *,
    code: str,
    error_class: str,
    operation: str,
    message: str,
    resource: str | None = None,
) -> dict[str, Any]:
    return {
        "code": code,
        "class": error_class,
        "operation": operation,
        "message": message[:500],
        "resource": resource,
    }
