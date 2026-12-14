"""S3-001, S3-002 and S3-003.

Default encryption follows the Amazon S3 behaviour in place since
5 January 2023: a bucket with no stored encryption configuration still
receives SSE-S3 for new uploads. That absence is not reported as a missing
encryption control. Object bodies are never read.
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

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTHENTICATED_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
PUBLIC_URIS = frozenset({ALL_USERS, AUTHENTICATED_USERS})
BPA_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)
SSE_ALGORITHMS = frozenset({"AES256", "aws:kms", "aws:kms:dsse"})

S3_001 = RuleSpec(
    rule_id="S3-001",
    service="S3",
    resource_type="AWS::S3::Bucket",
    title="Public access configuration and exposure indicators",
    security_rationale=(
        "A bucket policy or ACL that grants AllUsers or AuthenticatedUsers exposes object access "
        "beyond the account. Block Public Access reduces that exposure, but a public policy that remains "
        "in place is still a weakened configuration when the block is the only thing stopping it."
    ),
    applicability=(
        "Applies to an authorised bucket whose public-access block, policy status and ACL were collected, "
        "or to a bucket where a public grant is already confirmed."
    ),
    required_permissions=(
        "s3:GetBucketPublicAccessBlock",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketAcl",
        "s3:GetBucketPolicy",
        "s3:GetBucketLocation",
    ),
    detection_logic=(
        "Effective public exposure (public_bucket, misconfiguration) requires a public policy or a public ACL "
        "and a confirmed open path: the matching bucket Block Public Access settings are off and the account "
        "Block Public Access settings are known and do not block that path. "
        "FAIL as a control gap with public_policy_latent or public_acl_latent when the grant exists but the bucket block or the account block covers it. "
        "FAIL as a control gap with exposure bucket_configuration_weakness when a public grant exists but the account block was not collected or the bucket block could not be read, so effective exposure is not claimed. "
        "FAIL as a control gap with exposure not_confirmed when no public grant was seen and any of the four bucket-level settings is off or the bucket configuration is absent. "
        "PASS when all four bucket settings are true, the policy is not public, and the ACL has no AllUsers or AuthenticatedUsers grant. Account Block Public Access may be unknown on that pass. "
        "ERROR or UNKNOWN when public-access evidence is missing and no public grant was confirmed."
    ),
    compliant_configuration=(
        "All four bucket Block Public Access settings are true, GetBucketPolicyStatus is not public, "
        "and the ACL does not grant AllUsers or AuthenticatedUsers."
    ),
    non_compliant_configuration=(
        "A public policy or public ACL is effective because neither the bucket block nor a known account block covers it, "
        "or the grant exists but effective exposure cannot be confirmed, "
        "or bucket-level Block Public Access is incomplete."
    ),
    limitations=(
        "Account Block Public Access is used only when the section carries account_public_access_block from an S3 Control get_public_access_block call for a caller-supplied account id. "
        "The IAM action is s3:GetAccountPublicAccessBlock. If that value is missing or the call failed, a public policy or ACL is a bucket-configuration weakness, not confirmed internet exposure. "
        "Object ACLs and object bodies were not read. A public grant is not proof that a specific object is sensitive. "
        "GetBucketPolicyStatus can report a public policy even when Block Public Access later denies anonymous requests; that result stays latent when a block covers it."
    ),
    remediation=(
        "Enable all four bucket Block Public Access settings unless a reviewed public website requires otherwise. "
        "Remove Principal * and AllUsers or AuthenticatedUsers grants. Keep a public website in a separate reviewed bucket."
    ),
    potential_security_impact=(
        "A public_bucket result is the only S3-001 outcome scored as confirmed internet exposure. "
        "A latent grant is scored separately because bucket or account Block Public Access covers it. "
        "bucket_configuration_weakness means a public grant was seen but effective exposure was not confirmed. "
        "An incomplete block without a public grant is a control gap, not confirmed exposure."
    ),
    default_finding_class="misconfiguration",
)

S3_002 = RuleSpec(
    rule_id="S3-002",
    service="S3",
    resource_type="AWS::S3::Bucket",
    title="Default encryption configuration",
    security_rationale=(
        "Encryption at rest reduces the impact of a copied disk or a misplaced snapshot. "
        "Since 5 January 2023 Amazon S3 applies SSE-S3 (AES256) to new uploads when a bucket has no stored encryption configuration. "
        "That default is treated as encryption, not as a missing control."
    ),
    applicability=(
        "Applies to an authorised bucket whose encryption configuration was collected or was confirmed absent. "
        "Optional KMS and bucket-policy enforcement apply only when the evaluation config turns them on."
    ),
    required_permissions=("s3:GetEncryptionConfiguration", "s3:GetBucketPolicy", "s3:GetBucketLocation"),
    detection_logic=(
        "PASS when the algorithm is AES256, aws:kms or aws:kms:dsse. "
        "PASS when the configuration is absent, because SSE-S3 applies to new uploads, unless s3_require_kms or s3_require_encryption_policy is set. "
        "FAIL when an explicit algorithm is outside that set. "
        "FAIL as a control gap when an optional KMS or encryption-policy requirement is enabled and not met. "
        "ERROR when GetEncryptionConfiguration fails. UNKNOWN when encryption was not collected. "
        "Object contents are not listed or read, so existing unencrypted objects are not proven."
    ),
    compliant_configuration=(
        "The bucket uses AES256, aws:kms or aws:kms:dsse, or it has no stored encryption configuration and therefore uses the SSE-S3 default for new uploads."
    ),
    non_compliant_configuration=(
        "The stored algorithm is not one of the SSE algorithms above, or an explicitly enabled KMS or policy requirement is not met."
    ),
    limitations=(
        "The January 2023 default does not prove that objects uploaded earlier are encrypted. "
        "A customer-managed KMS key is not required unless s3_require_kms is set. "
        "The optional policy check only looks for a Deny that mentions s3:x-amz-server-side-encryption. It is not a full policy simulation."
    ),
    remediation=(
        "Keep the SSE-S3 default or set SSE-KMS where key control is required. "
        "Do not treat a missing bucket encryption element, by itself, as disabled encryption. "
        "Add a Deny for unencrypted uploads only when the research configuration asks for that extra policy."
    ),
    potential_security_impact=(
        "New uploads are encrypted under the default or the stored configuration when this rule passes. "
        "A pass does not inventory older objects and does not read them."
    ),
    default_finding_class="control_gap",
)

S3_003 = RuleSpec(
    rule_id="S3-003",
    service="S3",
    resource_type="AWS::S3::Bucket",
    title="Bucket versioning disabled or suspended",
    security_rationale=(
        "Versioning keeps prior object versions so that an overwrite or deletion can be recovered. "
        "Disabled or suspended versioning is a recovery gap. It is not an exploitable vulnerability by itself."
    ),
    applicability="Applies to an authorised bucket whose versioning status was collected.",
    required_permissions=("s3:GetBucketVersioning", "s3:GetBucketLocation"),
    detection_logic=(
        "PASS when status is Enabled. "
        "FAIL as a control gap when status is Disabled or Suspended. "
        "Disabled includes a bucket whose GetBucketVersioning response has no status, which AWS uses for versioning that was never enabled. "
        "ERROR when the call fails. UNKNOWN when versioning was not collected."
    ),
    compliant_configuration="Versioning status is Enabled.",
    non_compliant_configuration="Versioning status is Disabled or Suspended.",
    limitations=(
        "Disabled versioning is not an exploitable vulnerability. "
        "The check does not read object versions, replication, or MFA Delete. "
        "A bucket can be private and encrypted and still fail this recovery control."
    ),
    remediation=(
        "Enable versioning when the bucket must survive overwrite or deletion. "
        "Combine it with a lifecycle rule so retained versions have a cost bound. "
        "Do not describe a versioning failure as proof that the bucket is publicly exploitable."
    ),
    potential_security_impact=(
        "Overwrite and deletion are harder to reverse when versioning is off. "
        "This does not by itself expose the bucket to the internet."
    ),
    default_finding_class="control_gap",
)

S3_RULES = (S3_001, S3_002, S3_003)


def evaluate_s3(service_section: Mapping[str, Any], config: EvaluationConfig) -> list[Finding]:
    blocked = scope_findings(service_section, S3_RULES, config, allow_account_scope=False, region=config.session_region)
    if blocked is not None:
        return blocked
    findings: list[Finding] = []
    account_block = service_section.get("account_public_access_block")
    for bucket in service_section.get("resources") or []:
        prepared = bucket
        if (
            isinstance(bucket, Mapping)
            and account_block is not None
            and "account_public_access_block" not in bucket
        ):
            prepared = dict(bucket)
            prepared["account_public_access_block"] = account_block
        findings.extend(_bucket_findings(prepared, config))
    return findings


def _bucket_findings(bucket: Mapping[str, Any], config: EvaluationConfig) -> list[Finding]:
    name = str(bucket.get("name") or "unknown-bucket")
    region = str(bucket.get("region") or "unresolved")
    context = {"environment": bucket.get("environment")} if bucket.get("environment") else {}
    identity = resource_error_finding(S3_001, config, bucket, resource_identifier=name, region=region)
    if identity is not None:
        return [
            resource_error_finding(spec, config, bucket, resource_identifier=name, region=region)
            for spec in S3_RULES
            if resource_error_finding(spec, config, bucket, resource_identifier=name, region=region) is not None
        ]
    return [
        _public_access(bucket, config, name, region, context),
        _encryption(bucket, config, name, region, context),
        _versioning(bucket, config, name, region, context),
    ]


def _public_access(bucket: Mapping[str, Any], config: EvaluationConfig, name: str, region: str, context: dict) -> Finding:
    policy_state = _policy_public(bucket)
    acl_state = _acl_public(bucket)
    block = _block_state(bucket)
    grant = _grant_effect(bucket, policy_state, acl_state, block)
    if grant is not None:
        exposure, finding_class, impact_key, effective = grant
        return _fail_public(
            config, name, region, context, bucket, exposure, finding_class, impact_key, effective
        )
    if policy_state == "error" or acl_state == "error" or block == "error":
        return _collection_problem(S3_001, config, name, region, bucket, context, "public-access evidence")
    if policy_state == "unknown" or acl_state == "unknown" or block == "unknown":
        return make_finding(
            S3_001,
            config,
            resource_identifier=name,
            region=region,
            status="UNKNOWN",
            observed=_public_observed(bucket),
            resource_context=context,
        )
    if block is not True:
        return _fail_public(
            config, name, region, context, bucket, "not_confirmed", "control_gap", "impact_s3_bpa_gap", "none"
        )
    return make_finding(
        S3_001,
        config,
        resource_identifier=name,
        region=region,
        status="PASS",
        observed=_public_observed(bucket),
        resource_context=context,
    )


def _grant_effect(bucket, policy_state, acl_state, block) -> tuple[str, str, str, str] | None:
    """Classify a confirmed public grant. None when no public grant was confirmed."""
    account = _account_blocks(bucket)
    effects: list[tuple[str, str]] = []
    if policy_state is True:
        effects.append(("policy", _path_effect(_bucket_path_blocked(bucket, block, "policy"), account["policy"])))
    if acl_state is True:
        effects.append(("acl", _path_effect(_bucket_path_blocked(bucket, block, "acl"), account["acl"])))
    if not effects:
        return None
    kinds = {kind for kind, _effect in effects}
    effect_set = {effect for _kind, effect in effects}
    if "open" in effect_set:
        return "public_bucket", "misconfiguration", "impact_s3_public", "confirmed"
    if "unknown" in effect_set:
        return "bucket_configuration_weakness", "control_gap", "impact_s3_bpa_gap", "unknown"
    if "policy" in kinds:
        return "public_policy_latent", "control_gap", "impact_s3_latent", "blocked"
    return "public_acl_latent", "control_gap", "impact_s3_latent", "blocked"


def _bucket_path_blocked(bucket: Mapping[str, Any], block_state, kind: str) -> bool | None:
    if block_state in {"error", "unknown"}:
        return None
    if kind == "policy":
        return _policy_blocked(bucket)
    return _acl_blocked(bucket)


def _account_blocks(bucket: Mapping[str, Any]) -> dict[str, bool | None]:
    """True when that path is blocked, False when known not to block, None when unknown."""
    raw = bucket.get("account_public_access_block")
    unknown = {"policy": None, "acl": None}
    if not isinstance(raw, Mapping) or raw.get("error") or raw.get("collected") is not True:
        return unknown
    if raw.get("absent") is True:
        return {"policy": False, "acl": False}
    config = raw.get("configuration")
    return {
        "policy": _flag_pair_blocks(config, "BlockPublicPolicy", "RestrictPublicBuckets"),
        "acl": _flag_pair_blocks(config, "BlockPublicAcls", "IgnorePublicAcls"),
    }


def _flag_pair_blocks(config: Any, left: str, right: str) -> bool | None:
    if not isinstance(config, Mapping):
        return None
    first, second = config.get(left), config.get(right)
    if not isinstance(first, bool) or not isinstance(second, bool):
        return None
    return first is True and second is True


def _path_effect(bucket_blocked: bool | None, account_blocked: bool | None) -> str:
    if bucket_blocked is True or account_blocked is True:
        return "blocked"
    if bucket_blocked is False and account_blocked is False:
        return "open"
    return "unknown"


def _policy_public(bucket: Mapping[str, Any]) -> bool | str:
    if bucket.get("policy_error"):
        return "error"
    if bucket.get("policy_absent") is True:
        return False
    if bucket.get("policy_collected") is not True:
        return "unknown"
    value = bucket.get("policy_is_public")
    if isinstance(value, bool):
        return value
    return "unknown"


def _acl_public(bucket: Mapping[str, Any]) -> bool | str:
    if bucket.get("acl_error"):
        return "error"
    if bucket.get("acl_collected") is not True:
        return "unknown"
    grants = bucket.get("acl_grants")
    if not isinstance(grants, list):
        return "unknown"
    return any(str(item.get("grantee_uri")) in PUBLIC_URIS for item in grants if isinstance(item, Mapping))


def _block_state(bucket: Mapping[str, Any]) -> bool | str:
    if bucket.get("public_access_block_error"):
        return "error"
    if bucket.get("public_access_block_collected") is not True and bucket.get("public_access_block_absent") is not True:
        return "unknown"
    if bucket.get("public_access_block_absent") is True:
        return False
    block = bucket.get("public_access_block")
    if not isinstance(block, Mapping):
        return "unknown"
    return all(block.get(flag) is True for flag in BPA_FLAGS)


def _policy_blocked(bucket: Mapping[str, Any]) -> bool:
    block = bucket.get("public_access_block") or {}
    return bool(block.get("BlockPublicPolicy") is True and block.get("RestrictPublicBuckets") is True)


def _acl_blocked(bucket: Mapping[str, Any]) -> bool:
    block = bucket.get("public_access_block") or {}
    return bool(block.get("BlockPublicAcls") is True and block.get("IgnorePublicAcls") is True)


def _fail_public(config, name, region, context, bucket, exposure, finding_class, impact_key, effective) -> Finding:
    observed = _public_observed(bucket)
    observed["effective_public_exposure"] = effective
    return make_finding(
        S3_001,
        config,
        resource_identifier=name,
        region=region,
        status="FAIL",
        observed=observed,
        expected={"block_public_access": "all_four_true", "policy_is_public": False, "public_acl_grant": False},
        exposure=exposure,
        permission="none",
        finding_class=finding_class,
        impact_key=impact_key,
        resource_context=context,
    )


def _public_observed(bucket: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "public_access_block": bucket.get("public_access_block"),
        "public_access_block_absent": bucket.get("public_access_block_absent"),
        "policy_is_public": bucket.get("policy_is_public"),
        "policy_absent": bucket.get("policy_absent"),
        "acl_grants": bucket.get("acl_grants"),
        "account_public_access_block_known": _account_blocks(bucket)["policy"] is not None
        or _account_blocks(bucket)["acl"] is not None,
        "errors": {
            "block": bucket.get("public_access_block_error"),
            "policy": bucket.get("policy_error"),
            "acl": bucket.get("acl_error"),
        },
    }


def _encryption(bucket: Mapping[str, Any], config: EvaluationConfig, name: str, region: str, context: dict) -> Finding:
    if bucket.get("encryption_error"):
        return _collection_problem(S3_002, config, name, region, bucket, context, "encryption configuration")
    if bucket.get("encryption_collected") is not True and bucket.get("encryption_absent") is not True:
        return make_finding(
            S3_002,
            config,
            resource_identifier=name,
            region=region,
            status="UNKNOWN",
            observed={"note": "Encryption configuration was not collected."},
            resource_context=context,
        )
    algorithm = bucket.get("encryption_algorithm")
    if bucket.get("encryption_absent") is True and not algorithm:
        base_ok = True
        observed = {
            "encryption_configuration": "absent",
            "applied_default": "SSE-S3 (AES256) for new uploads since 5 January 2023",
        }
    elif algorithm in SSE_ALGORITHMS:
        base_ok = True
        observed = {"encryption_algorithm": algorithm}
    elif algorithm:
        return make_finding(
            S3_002,
            config,
            resource_identifier=name,
            region=region,
            status="FAIL",
            observed={"encryption_algorithm": algorithm},
            expected={"encryption_algorithm_one_of": sorted(SSE_ALGORITHMS)},
            exposure="none",
            permission="none",
            finding_class="misconfiguration",
            impact_key="impact_s3_encryption",
            resource_context=context,
        )
    else:
        return make_finding(
            S3_002,
            config,
            resource_identifier=name,
            region=region,
            status="UNKNOWN",
            observed={"encryption_algorithm": None},
            resource_context=context,
        )
    if config.s3_require_kms and algorithm != "aws:kms" and algorithm != "aws:kms:dsse":
        observed["optional_requirement"] = "kms"
        return make_finding(
            S3_002,
            config,
            resource_identifier=name,
            region=region,
            status="FAIL",
            observed=observed,
            expected={"encryption_algorithm_one_of": ["aws:kms", "aws:kms:dsse"]},
            exposure="none",
            permission="none",
            finding_class="control_gap",
            impact_key="impact_s3_encryption",
            resource_context=context,
        )
    if config.s3_require_encryption_policy and not _has_encryption_deny(bucket.get("policy_document")):
        observed["optional_requirement"] = "encryption_policy"
        document_failed = bucket.get("policy_error") or bucket.get("policy_document_error")
        if document_failed or (bucket.get("policy_collected") is not True and bucket.get("policy_absent") is not True):
            return make_finding(
                S3_002,
                config,
                resource_identifier=name,
                region=region,
                status="ERROR" if document_failed else "UNKNOWN",
                observed=observed,
                resource_context=context,
            )
        return make_finding(
            S3_002,
            config,
            resource_identifier=name,
            region=region,
            status="FAIL",
            observed=observed,
            expected={"deny_mentions": "s3:x-amz-server-side-encryption"},
            exposure="none",
            permission="none",
            finding_class="control_gap",
            impact_key="impact_s3_encryption",
            resource_context=context,
        )
    if base_ok:
        return make_finding(
            S3_002,
            config,
            resource_identifier=name,
            region=region,
            status="PASS",
            observed=observed,
            resource_context=context,
        )
    return make_finding(
        S3_002,
        config,
        resource_identifier=name,
        region=region,
        status="UNKNOWN",
        observed=observed,
        resource_context=context,
    )


def _has_encryption_deny(document: Any) -> bool:
    if not isinstance(document, Mapping):
        return False
    statement = document.get("Statement")
    statements = [statement] if isinstance(statement, Mapping) else statement if isinstance(statement, list) else []
    for item in statements:
        if not isinstance(item, Mapping) or item.get("Effect") != "Deny":
            continue
        if "s3:x-amz-server-side-encryption" in _walk_text(item.get("Condition")):
            return True
    return False


def _walk_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        return " ".join(_walk_text(item) for item in value.items())
    if isinstance(value, list):
        return " ".join(_walk_text(item) for item in value)
    return ""


def _versioning(bucket: Mapping[str, Any], config: EvaluationConfig, name: str, region: str, context: dict) -> Finding:
    if bucket.get("versioning_error"):
        return _collection_problem(S3_003, config, name, region, bucket, context, "versioning")
    if bucket.get("versioning_collected") is not True:
        return make_finding(
            S3_003,
            config,
            resource_identifier=name,
            region=region,
            status="UNKNOWN",
            observed={"note": "Versioning was not collected."},
            resource_context=context,
        )
    status = bucket.get("versioning") or "Disabled"
    if status == "Enabled":
        return make_finding(
            S3_003,
            config,
            resource_identifier=name,
            region=region,
            status="PASS",
            observed={"versioning": status},
            resource_context=context,
        )
    if status in {"Disabled", "Suspended"}:
        return make_finding(
            S3_003,
            config,
            resource_identifier=name,
            region=region,
            status="FAIL",
            observed={
                "versioning": status,
                "note": "Versioning is off. This is a recovery gap, not an exploitable vulnerability by itself.",
            },
            expected={"versioning": "Enabled"},
            exposure="none",
            permission="none",
            finding_class="control_gap",
            impact_key="impact_s3_versioning",
            resource_context=context,
        )
    return make_finding(
        S3_003,
        config,
        resource_identifier=name,
        region=region,
        status="UNKNOWN",
        observed={"versioning": status},
        resource_context=context,
    )


def _collection_problem(spec, config, name, region, bucket, context, label) -> Finding:
    errors = [
        bucket.get("public_access_block_error"),
        bucket.get("policy_error"),
        bucket.get("acl_error"),
        bucket.get("encryption_error"),
        bucket.get("versioning_error"),
    ]
    relevant = next((item for item in errors if isinstance(item, Mapping) and item.get("class") in API_FAILURE_CLASSES), None)
    status = "ERROR" if relevant or any(isinstance(item, Mapping) and item.get("class") in API_FAILURE_CLASSES for item in errors) else "UNKNOWN"
    return make_finding(
        spec,
        config,
        resource_identifier=name,
        region=region,
        status=status,
        observed={"note": f"The {label} call failed. An API failure is not a compliant result.", "bucket": name},
        resource_context=context,
    )
