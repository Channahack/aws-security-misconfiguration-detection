"""IAM-001, IAM-002 and IAM-003.

IAM-002 reports explicit broad-admin indicators only. It does not expand
permission boundaries, service-control policies or session policies, and it
does not call the IAM policy simulator. A result is not an effective-permission
decision.
"""

from __future__ import annotations

from typing import Any, Mapping

from src.aws_security.schemas import (
    API_FAILURE_CLASSES,
    EvaluationConfig,
    Finding,
    RuleSpec,
    make_finding,
    parse_time,
    resource_error_finding,
    scope_findings,
)

IAM_001 = RuleSpec(
    rule_id="IAM-001",
    service="IAM",
    resource_type="AWS::IAM::User",
    title="Console-enabled IAM user without MFA",
    security_rationale=(
        "An IAM user with a console password and no MFA device can be used with a single factor. "
        "The check is limited to console access. It does not decide whether access keys are protected by an MFA condition."
    ),
    applicability=(
        "Applies to an authorised IAM user whose login profile was collected. "
        "A user with no console password is out of scope for this rule."
    ),
    required_permissions=("iam:GetUser", "iam:GetLoginProfile", "iam:ListMFADevices"),
    detection_logic=(
        "Console access is decided by iam:GetLoginProfile, not by GetUser.PasswordLastUsed. "
        "A console password that has never been used has no PasswordLastUsed value, so that timestamp cannot prove or exclude a login profile. "
        "FAIL when console access is present and the MFA device list is empty. "
        "PASS when console access is present and at least one MFA device is listed. "
        "NOT_APPLICABLE when GetLoginProfile reports that no login profile exists. "
        "ERROR when the login-profile or MFA call fails for any reason other than NoSuchEntity. "
        "UNKNOWN when either value was not collected."
    ),
    compliant_configuration="The user has a console password and at least one MFA device.",
    non_compliant_configuration="The user has a console password and the MFA device list is empty.",
    limitations=(
        "iam:GetLoginProfile is required. NoSuchEntity is the only login-profile response treated as no console access. "
        "AccessDenied or any other GetLoginProfile error is ERROR, not a silent NOT_APPLICABLE. "
        "Access keys are not covered here; key age is IAM-003. "
        "Hardware versus virtual MFA is not distinguished. "
        "An MFA condition inside a policy is not read by this rule."
    ),
    remediation=(
        "Enable an MFA device for the console user and require MFA before privileged console actions. "
        "Prefer a role with temporary credentials where a long-lived IAM user is not required."
    ),
    potential_security_impact=(
        "A stolen or guessed console password can be used without a second factor. "
        "The check does not show which permissions that user holds."
    ),
    default_finding_class="misconfiguration",
)

IAM_002 = RuleSpec(
    rule_id="IAM-002",
    service="IAM",
    resource_type="AWS::IAM::User",
    title="Explicit broad administrative permission indicator",
    security_rationale=(
        "AdministratorAccess, Allow on action * and resource *, or Allow on iam:* and resource * "
        "are explicit indicators of broad administrative permission. "
        "This is not an effective-permission analysis."
    ),
    applicability=(
        "Applies to attached and inline policies on the authorised user and on groups collected for that user. "
        "It does not apply to users whose policy documents could not be read, unless a policy name or ARN is already AdministratorAccess."
    ),
    required_permissions=(
        "iam:ListAttachedUserPolicies",
        "iam:ListUserPolicies",
        "iam:GetUserPolicy",
        "iam:ListGroupsForUser",
        "iam:ListAttachedGroupPolicies",
        "iam:ListGroupPolicies",
        "iam:GetGroupPolicy",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
    ),
    detection_logic=(
        "FAIL when a collected policy is named AdministratorAccess, its ARN ends with /AdministratorAccess, "
        "or an Allow statement sets Action * or iam:* together with Resource *. "
        "Deny statements are ignored. NotAction is ignored. "
        "PASS only when every collected policy was interpretable and none of those indicators was present. "
        "ERROR when a required policy read fails and no indicator was already confirmed. "
        "UNKNOWN when a document cannot be interpreted and no indicator was confirmed."
    ),
    compliant_configuration=(
        "Collected user and group policies contain no AdministratorAccess attachment and no Allow of "
        "Action * or iam:* on Resource *."
    ),
    non_compliant_configuration=(
        "AdministratorAccess is attached, or an Allow statement grants Action * or iam:* on Resource *."
    ),
    limitations=(
        "This is not an effective-permission analysis. IAM Access Analyzer and the policy simulator were not used. "
        "Permission boundaries, service-control policies, session policies and conditions are not evaluated. "
        "A restrictive condition on an Allow * statement is still reported as an indicator. "
        "Service wildcards other than iam:* , such as s3:*, are outside this rule. "
        "NotAction allows are outside this rule."
    ),
    remediation=(
        "Remove AdministratorAccess from routine users. Replace Action * and iam:* on Resource * "
        "with the API calls and resource ARNs the identity needs. Confirm the result with a policy simulator "
        "before treating the identity as least privilege; this check cannot do that."
    ),
    potential_security_impact=(
        "The collected documents contain an explicit broad-admin indicator. "
        "Effective access may be narrower or wider once boundaries, denies and organisational policies are included."
    ),
    default_finding_class="permission_indicator",
)

IAM_003 = RuleSpec(
    rule_id="IAM-003",
    service="IAM",
    resource_type="AWS::IAM::AccessKey",
    title="Active access key older than the configured age threshold",
    security_rationale=(
        "Long-lived active access keys are harder to rotate and remain useful after a laptop or pipeline is lost. "
        "The default threshold is 90 days and is configurable. A key is non-compliant only when its age is strictly greater than the threshold."
    ),
    applicability=(
        "Applies to access keys on an authorised IAM user whose key metadata was collected. "
        "Inactive keys are not failed by this rule. Users with no keys are not applicable."
    ),
    required_permissions=("iam:ListAccessKeys",),
    detection_logic=(
        "Age is (as_of - CreateDate) in days, using exact seconds divided by 86400. "
        "FAIL when Status is Active and age is greater than access_key_max_age_days. "
        "PASS when Status is Active and age is less than or equal to the threshold, including exactly 90 days at the default. "
        "NOT_APPLICABLE when Status is Inactive, or when the user has no keys. "
        "UNKNOWN when CreateDate or status is missing. ERROR when the list call fails."
    ),
    compliant_configuration="Each active access key is younger than or exactly at the configured age threshold.",
    non_compliant_configuration="An access key is Active and older than the configured threshold.",
    limitations=(
        "Last-used time is recorded when present but it does not change the age decision. "
        "The check does not see whether the key is unused, scoped by a condition, or stored in a secret manager. "
        "Inactive keys are not described as compliant active keys; they are out of scope."
    ),
    remediation=(
        "Deactivate and delete active keys older than the threshold after a replacement key or a role is in use. "
        "Prefer IAM roles for workloads so that long-lived keys are unnecessary."
    ),
    potential_security_impact=(
        "An active key older than the threshold remains a durable credential. "
        "Age alone does not show that the key has been disclosed."
    ),
    default_finding_class="misconfiguration",
)

IAM_RULES = (IAM_001, IAM_002, IAM_003)


def evaluate_iam(service_section: Mapping[str, Any], config: EvaluationConfig) -> list[Finding]:
    blocked = scope_findings(service_section, IAM_RULES, config, allow_account_scope=False, region="global")
    if blocked is not None:
        return blocked
    findings: list[Finding] = []
    for user in service_section.get("resources") or []:
        findings.extend(_user_findings(user, config))
    return findings


def _user_findings(user: Mapping[str, Any], config: EvaluationConfig) -> list[Finding]:
    name = str(user.get("user_name") or "unknown-user")
    context = {"environment": user.get("environment")} if user.get("environment") else {}
    blocked = [
        resource_error_finding(spec, config, user, resource_identifier=name, region="global")
        for spec in IAM_RULES
    ]
    if blocked[0] is not None:
        return [item for item in blocked if item is not None]
    return [
        _console_mfa(user, config, name, context),
        _broad_admin(user, config, name, context),
        *_access_keys(user, config, name, context),
    ]


def _console_mfa(user: Mapping[str, Any], config: EvaluationConfig, name: str, context: dict) -> Finding:
    if user.get("console_error"):
        return _field_error(IAM_001, config, name, user["console_error"], context)
    if user.get("console_access") is None:
        return make_finding(
            IAM_001,
            config,
            resource_identifier=name,
            region="global",
            status="UNKNOWN",
            observed={"console_access": None, "note": "Console access was not collected."},
            resource_context=context,
        )
    if user.get("console_access") is False:
        return make_finding(
            IAM_001,
            config,
            resource_identifier=name,
            region="global",
            status="NOT_APPLICABLE",
            observed={"console_access": False, "note": "No console login profile was present."},
            resource_context=context,
        )
    if user.get("mfa_error"):
        return _field_error(IAM_001, config, name, user["mfa_error"], context)
    devices = user.get("mfa_devices")
    if not isinstance(devices, list):
        return make_finding(
            IAM_001,
            config,
            resource_identifier=name,
            region="global",
            status="UNKNOWN",
            observed={"console_access": True, "mfa_devices": None, "note": "MFA configuration was not collected."},
            resource_context=context,
        )
    if len(devices) == 0:
        return make_finding(
            IAM_001,
            config,
            resource_identifier=name,
            region="global",
            status="FAIL",
            observed={"console_access": True, "mfa_device_count": 0},
            expected={"console_access": True, "mfa_device_count_at_least": 1},
            exposure="none",
            permission="console_without_mfa",
            resource_context=context,
        )
    return make_finding(
        IAM_001,
        config,
        resource_identifier=name,
        region="global",
        status="PASS",
        observed={"console_access": True, "mfa_device_count": len(devices)},
        resource_context=context,
    )


def _broad_admin(user: Mapping[str, Any], config: EvaluationConfig, name: str, context: dict) -> Finding:
    if user.get("policies_error") and not user.get("policies"):
        return _field_error(IAM_002, config, name, user["policies_error"], context)
    policies = user.get("policies")
    if policies is None:
        return make_finding(
            IAM_002,
            config,
            resource_identifier=name,
            region="global",
            status="UNKNOWN",
            observed={"note": "Policy configuration was not collected."},
            resource_context=context,
        )
    indicators: list[dict[str, Any]] = []
    problems: list[dict[str, Any]] = []
    for policy in policies:
        indicator = _policy_indicator(policy)
        if indicator == "uninterpretable":
            problems.append({"policy_name": policy.get("policy_name"), "class": "uninterpretable"})
        elif indicator == "error":
            problems.append({"policy_name": policy.get("policy_name"), "error": policy.get("document_error")})
        elif indicator:
            indicators.append(indicator)
    if indicators:
        return make_finding(
            IAM_002,
            config,
            resource_identifier=name,
            region="global",
            status="FAIL",
            observed={"indicators": indicators, "unresolved_policies": problems},
            expected={"explicit_broad_admin_indicators": []},
            exposure="none",
            permission="explicit_broad_admin_indicator",
            finding_class="permission_indicator",
            resource_context=context,
        )
    if any(item.get("error", {}).get("class") in API_FAILURE_CLASSES for item in problems if isinstance(item.get("error"), dict)):
        return make_finding(
            IAM_002,
            config,
            resource_identifier=name,
            region="global",
            status="ERROR",
            observed={"unresolved_policies": problems, "note": "A policy read failed. This is not a compliant result."},
            resource_context=context,
        )
    if user.get("policies_error"):
        return _field_error(IAM_002, config, name, user["policies_error"], context)
    if problems:
        return make_finding(
            IAM_002,
            config,
            resource_identifier=name,
            region="global",
            status="UNKNOWN",
            observed={"unresolved_policies": problems, "note": "A policy document could not be interpreted."},
            resource_context=context,
        )
    return make_finding(
        IAM_002,
        config,
        resource_identifier=name,
        region="global",
        status="PASS",
        observed={"policy_count": len(policies), "explicit_broad_admin_indicators": []},
        resource_context=context,
    )


def _policy_indicator(policy: Mapping[str, Any]) -> dict[str, Any] | str | None:
    if _names_administrator_access(policy):
        return {
            "kind": "administrator_access_policy",
            "policy_name": policy.get("policy_name"),
            "policy_arn": policy.get("policy_arn"),
            "source": policy.get("source"),
            "group_name": policy.get("group_name"),
        }
    error = policy.get("document_error")
    document = policy.get("document")
    if error and document is None:
        if error.get("class") in API_FAILURE_CLASSES:
            return "error"
        return "uninterpretable"
    if document is None:
        return None
    statements = _statements(document)
    if statements is None:
        return "uninterpretable"
    for statement in statements:
        kind = _statement_kind(statement)
        if kind == "uninterpretable":
            return "uninterpretable"
        if kind:
            return {
                "kind": kind,
                "policy_name": policy.get("policy_name"),
                "policy_arn": policy.get("policy_arn"),
                "source": policy.get("source"),
                "group_name": policy.get("group_name"),
                "condition_present": bool(statement.get("Condition")),
            }
    return None


def _names_administrator_access(policy: Mapping[str, Any]) -> bool:
    name = str(policy.get("policy_name") or "")
    arn = str(policy.get("policy_arn") or "")
    return name == "AdministratorAccess" or arn.endswith("/AdministratorAccess")


def _statements(document: Any) -> list[Mapping[str, Any]] | None:
    if not isinstance(document, Mapping):
        return None
    statement = document.get("Statement")
    if isinstance(statement, Mapping):
        return [statement]
    if isinstance(statement, list) and all(isinstance(item, Mapping) for item in statement):
        return list(statement)
    return None


def _values(value: Any) -> list[str] | None:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    if value is None:
        return []
    return None


def _statement_kind(statement: Mapping[str, Any]) -> str | None:
    if statement.get("Effect") != "Allow":
        return None
    if "NotAction" in statement or "NotResource" in statement:
        return None
    actions = _values(statement.get("Action"))
    resources = _values(statement.get("Resource"))
    if actions is None or resources is None:
        return "uninterpretable"
    resource_star = "*" in resources
    if "*" in actions and resource_star:
        return "allow_action_star_resource_star"
    if "iam:*" in actions and resource_star:
        return "allow_iam_star_resource_star"
    return None


def _access_keys(user: Mapping[str, Any], config: EvaluationConfig, name: str, context: dict) -> list[Finding]:
    if user.get("access_keys_error"):
        return [_field_error(IAM_003, config, name, user["access_keys_error"], context)]
    keys = user.get("access_keys")
    if keys is None:
        return [
            make_finding(
                IAM_003,
                config,
                resource_identifier=name,
                region="global",
                status="UNKNOWN",
                observed={"note": "Access-key metadata was not collected."},
                resource_context=context,
            )
        ]
    if len(keys) == 0:
        return [
            make_finding(
                IAM_003,
                config,
                resource_identifier=name,
                region="global",
                status="NOT_APPLICABLE",
                observed={"access_key_count": 0},
                resource_context=context,
            )
        ]
    findings = []
    for key in keys:
        key_id = str(key.get("access_key_id") or "unknown-key")
        findings.append(_one_key(key, config, f"{name}/{key_id}", context))
    return findings


def _one_key(key: Mapping[str, Any], config: EvaluationConfig, identifier: str, context: dict) -> Finding:
    status = key.get("status")
    if not isinstance(status, str):
        return make_finding(
            IAM_003,
            config,
            resource_identifier=identifier,
            region="global",
            status="UNKNOWN",
            observed={"status": status, "note": "Access-key status was missing."},
            resource_context=context,
        )
    if status.lower() == "inactive":
        return make_finding(
            IAM_003,
            config,
            resource_identifier=identifier,
            region="global",
            status="NOT_APPLICABLE",
            observed={"status": status, "note": "Inactive keys are outside IAM-003."},
            resource_context=context,
        )
    if status.lower() != "active":
        return make_finding(
            IAM_003,
            config,
            resource_identifier=identifier,
            region="global",
            status="UNKNOWN",
            observed={"status": status},
            resource_context=context,
        )
    created = key.get("create_date")
    if not created:
        return make_finding(
            IAM_003,
            config,
            resource_identifier=identifier,
            region="global",
            status="UNKNOWN",
            observed={"status": status, "create_date": None},
            resource_context=context,
        )
    age_days = (config.assessed_at() - parse_time(created)).total_seconds() / 86400
    observed = {
        "status": "Active",
        "create_date": parse_time(created).isoformat(),
        "age_days": age_days,
        "threshold_days": config.access_key_max_age_days,
        "last_used": key.get("last_used"),
    }
    if age_days > config.access_key_max_age_days:
        return make_finding(
            IAM_003,
            config,
            resource_identifier=identifier,
            region="global",
            status="FAIL",
            observed=observed,
            expected={"status": "Active", "age_days_at_most": config.access_key_max_age_days},
            exposure="none",
            permission="stale_active_access_key",
            resource_context=context,
        )
    return make_finding(
        IAM_003,
        config,
        resource_identifier=identifier,
        region="global",
        status="PASS",
        observed=observed,
        resource_context=context,
    )


def _field_error(spec: RuleSpec, config: EvaluationConfig, identifier: str, error: Mapping[str, Any], context: dict) -> Finding:
    status = "ERROR" if error.get("class") in API_FAILURE_CLASSES else "UNKNOWN"
    return make_finding(
        spec,
        config,
        resource_identifier=identifier,
        region="global",
        status=status,
        observed={"error": dict(error), "note": "An API failure is not a compliant result."},
        resource_context=context,
    )
