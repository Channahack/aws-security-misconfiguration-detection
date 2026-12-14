"""EC2-001, EC2-002 and EC2-003.

A public IP address is a contextual exposure indicator. It is not recorded
as an exploitable vulnerability. IMDSv2 and EBS encryption are separate
configuration checks.
"""

from __future__ import annotations

from typing import Any, Mapping

from src.aws_security.schemas import (
    EvaluationConfig,
    Finding,
    RuleSpec,
    make_finding,
    resource_error_finding,
    scope_findings,
)

EC2_001 = RuleSpec(
    rule_id="EC2-001",
    service="EC2",
    resource_type="AWS::EC2::Instance",
    title="IMDSv2 not enforced",
    security_rationale=(
        "Instance metadata contains temporary credentials for the instance role. "
        "When HttpTokens is optional, IMDSv1 can still answer those requests. "
        "Requiring tokens, or disabling the metadata endpoint, closes that path."
    ),
    applicability="Applies to an authorised instance whose metadata options were collected.",
    required_permissions=("ec2:DescribeInstances",),
    detection_logic=(
        "PASS when HttpEndpoint is disabled, or when HttpTokens is required. "
        "FAIL when the endpoint is enabled and HttpTokens is optional. "
        "UNKNOWN when metadata options were not collected. ERROR when the instance description fails. "
        "HttpPutResponseHopLimit is recorded and is not a failure by itself."
    ),
    compliant_configuration="Metadata HttpTokens is required, or the metadata endpoint is disabled.",
    non_compliant_configuration="The metadata endpoint is enabled and HttpTokens is optional.",
    limitations=(
        "Hop limit is not scored. A hop limit above 1 can weaken IMDSv2 inside a container or NAT path and is only noted. "
        "The check does not prove that an instance role exists or that metadata is reachable from an application."
    ),
    remediation=(
        "Set the instance metadata options to HttpTokens required and keep the hop limit at 1 unless a reviewed workload needs more. "
        "Disable the metadata endpoint when the instance does not need it."
    ),
    potential_security_impact=(
        "If a process on the instance can be induced to read metadata, IMDSv1 makes that read easier. "
        "This does not by itself show internet exposure."
    ),
    default_finding_class="misconfiguration",
)

EC2_002 = RuleSpec(
    rule_id="EC2-002",
    service="EC2",
    resource_type="AWS::EC2::Volume",
    title="Unencrypted EBS volume",
    security_rationale=(
        "An unencrypted EBS volume stores data at rest without volume encryption. "
        "Snapshots of that volume inherit the same gap unless a separate copy encrypts them."
    ),
    applicability=(
        "Applies to EBS volumes collected for an authorised instance. "
        "An instance with no EBS volumes is not applicable. Instance-store disks are not assessed."
    ),
    required_permissions=("ec2:DescribeInstances", "ec2:DescribeVolumes"),
    detection_logic=(
        "PASS when Encrypted is true. FAIL when Encrypted is false. "
        "UNKNOWN when the volume was seen but encryption was not returned. "
        "NOT_APPLICABLE when the instance has no collected EBS volumes. "
        "Encryption reported on the instance block-device mapping is not trusted; DescribeVolumes is the source."
    ),
    compliant_configuration="Each collected EBS volume has Encrypted true.",
    non_compliant_configuration="A collected EBS volume has Encrypted false.",
    limitations=(
        "Instance store is out of scope. The check does not read volume contents and does not show which KMS key is used beyond the API field when it is present. "
        "A volume that was not returned by DescribeVolumes stays UNKNOWN rather than passing."
    ),
    remediation="Create an encrypted volume or encrypted snapshot copy and move the workload onto it. New volumes can use the account EBS encryption default.",
    potential_security_impact="A snapshot or a stolen disk image of an unencrypted volume can be read without the volume key.",
    default_finding_class="misconfiguration",
)

EC2_003 = RuleSpec(
    rule_id="EC2-003",
    service="EC2",
    resource_type="AWS::EC2::Instance",
    title="Public IP address as a contextual exposure indicator",
    security_rationale=(
        "A public IPv4 address or a global IPv6 address means the instance has an internet-routable address in the collected configuration. "
        "That is a contextual exposure indicator, not an exploitable vulnerability by itself."
    ),
    applicability="Applies to an authorised instance whose network addresses were collected.",
    required_permissions=("ec2:DescribeInstances",),
    detection_logic=(
        "FAIL as a contextual indicator when PublicIpAddress is present or a collected IPv6 address is not link-local and not unique-local. "
        "PASS when no such address is present. "
        "The pass means the address was not in the description. It does not mean the instance is unreachable through a load balancer, VPN or later address change. "
        "Unique-local addresses starting with fc or fd, and link-local fe80, are not treated as public."
    ),
    compliant_configuration="The instance description has no public IPv4 address and no global IPv6 address.",
    non_compliant_configuration="The description includes a public IPv4 address or a global IPv6 address. The word non-compliant here means the indicator is present, not that an exploit was shown.",
    limitations=(
        "A public IP is not an exploitable vulnerability. "
        "Security-group filtering, NACLs and host firewalls are not combined into an attack path. "
        "Unique-local IPv6 detection is a prefix heuristic. No reachability probe is performed."
    ),
    remediation=(
        "Remove the public address when inbound administration should arrive through a private path or a managed endpoint. "
        "Keep the address only when a reviewed listener needs it, and pair it with the security-group checks."
    ),
    potential_security_impact=(
        "This is a contextual exposure indicator, not an exploitable vulnerability by itself. "
        "Impact depends on listeners and security groups, which this rule does not judge."
    ),
    default_finding_class="contextual_indicator",
)

EC2_RULES = (EC2_001, EC2_002, EC2_003)


def evaluate_ec2(service_section: Mapping[str, Any], config: EvaluationConfig) -> list[Finding]:
    blocked = scope_findings(service_section, EC2_RULES, config, allow_account_scope=False, region=config.session_region)
    if blocked is not None:
        return blocked
    findings: list[Finding] = []
    for instance in service_section.get("resources") or []:
        findings.extend(_instance_findings(instance, config))
    return findings


def _instance_findings(instance: Mapping[str, Any], config: EvaluationConfig) -> list[Finding]:
    instance_id = str(instance.get("instance_id") or "unknown-instance")
    region = str(instance.get("region") or config.session_region)
    context = {"environment": instance.get("environment")} if instance.get("environment") else {}
    if instance.get("identity_error"):
        return [
            item
            for spec in EC2_RULES
            if (item := resource_error_finding(spec, config, instance, resource_identifier=instance_id, region=region))
            is not None
        ]
    volumes = instance.get("volumes")
    volume_findings = _volumes(instance, config, instance_id, region, context, volumes)
    return [
        _imds(instance, config, instance_id, region, context),
        *volume_findings,
        _public_address(instance, config, instance_id, region, context),
    ]


def _imds(instance: Mapping[str, Any], config: EvaluationConfig, instance_id: str, region: str, context: dict) -> Finding:
    if instance.get("metadata_error"):
        return _error(EC2_001, config, instance_id, region, instance.get("metadata_error"), context)
    if instance.get("metadata_collected") is not True:
        return make_finding(
            EC2_001,
            config,
            resource_identifier=instance_id,
            region=region,
            status="UNKNOWN",
            observed={"note": "Instance metadata options were not collected."},
            resource_context=context,
        )
    endpoint = str(instance.get("metadata_http_endpoint") or "").lower()
    tokens = str(instance.get("metadata_http_tokens") or "").lower()
    observed = {
        "http_endpoint": instance.get("metadata_http_endpoint"),
        "http_tokens": instance.get("metadata_http_tokens"),
        "http_put_response_hop_limit": instance.get("metadata_hop_limit"),
    }
    if endpoint == "disabled" or tokens == "required":
        return make_finding(
            EC2_001,
            config,
            resource_identifier=instance_id,
            region=region,
            status="PASS",
            observed=observed,
            resource_context=context,
        )
    if tokens == "optional":
        return make_finding(
            EC2_001,
            config,
            resource_identifier=instance_id,
            region=region,
            status="FAIL",
            observed=observed,
            expected={"http_tokens": "required"},
            exposure="none",
            permission="none",
            resource_context=context,
        )
    return make_finding(
        EC2_001,
        config,
        resource_identifier=instance_id,
        region=region,
        status="UNKNOWN",
        observed=observed,
        resource_context=context,
    )


def _volumes(instance, config, instance_id, region, context, volumes) -> list[Finding]:
    if instance.get("volumes_error"):
        return [_error(EC2_002, config, instance_id, region, instance.get("volumes_error"), context)]
    if volumes is None:
        return [
            make_finding(
                EC2_002,
                config,
                resource_identifier=instance_id,
                region=region,
                status="UNKNOWN",
                observed={"note": "EBS volume encryption was not collected."},
                resource_context=context,
            )
        ]
    if len(volumes) == 0:
        return [
            make_finding(
                EC2_002,
                config,
                resource_identifier=instance_id,
                region=region,
                status="NOT_APPLICABLE",
                observed={"note": "No EBS volumes were collected for this instance.", "instance_id": instance_id},
                resource_context=context,
            )
        ]
    findings = []
    for volume in volumes:
        volume_id = str(volume.get("volume_id") or instance_id)
        if volume.get("encryption_error"):
            findings.append(_error(EC2_002, config, volume_id, region, volume.get("encryption_error"), context))
            continue
        if volume.get("encryption_collected") is not True or not isinstance(volume.get("encrypted"), bool):
            findings.append(
                make_finding(
                    EC2_002,
                    config,
                    resource_identifier=volume_id,
                    region=region,
                    status="UNKNOWN",
                    observed={"volume_id": volume_id, "instance_id": instance_id, "encrypted": volume.get("encrypted")},
                    resource_context=context,
                )
            )
            continue
        if volume.get("encrypted") is True:
            findings.append(
                make_finding(
                    EC2_002,
                    config,
                    resource_identifier=volume_id,
                    region=region,
                    status="PASS",
                    observed={"volume_id": volume_id, "instance_id": instance_id, "encrypted": True},
                    resource_context=context,
                )
            )
        else:
            findings.append(
                make_finding(
                    EC2_002,
                    config,
                    resource_identifier=volume_id,
                    region=region,
                    status="FAIL",
                    observed={"volume_id": volume_id, "instance_id": instance_id, "encrypted": False},
                    expected={"encrypted": True},
                    exposure="none",
                    permission="none",
                    resource_context=context,
                )
            )
    return findings


def _public_address(instance, config, instance_id, region, context) -> Finding:
    if instance.get("network_error"):
        return _error(EC2_003, config, instance_id, region, instance.get("network_error"), context)
    if instance.get("network_collected") is not True:
        return make_finding(
            EC2_003,
            config,
            resource_identifier=instance_id,
            region=region,
            status="UNKNOWN",
            observed={"note": "Network addresses were not collected."},
            resource_context=context,
        )
    public_ipv4 = instance.get("public_ipv4")
    ipv6 = [str(item) for item in instance.get("ipv6_addresses") or []]
    global_ipv6 = [item for item in ipv6 if _is_contextual_ipv6(item)]
    observed = {"public_ipv4": public_ipv4, "ipv6_addresses": ipv6, "contextual_ipv6": global_ipv6}
    if public_ipv4:
        return make_finding(
            EC2_003,
            config,
            resource_identifier=instance_id,
            region=region,
            status="FAIL",
            observed=observed,
            expected={"public_ipv4": None, "contextual_ipv6": []},
            exposure="contextual_public_ip",
            permission="none",
            finding_class="contextual_indicator",
            resource_context=context,
        )
    if global_ipv6:
        return make_finding(
            EC2_003,
            config,
            resource_identifier=instance_id,
            region=region,
            status="FAIL",
            observed=observed,
            expected={"public_ipv4": None, "contextual_ipv6": []},
            exposure="contextual_public_ipv6",
            permission="none",
            finding_class="contextual_indicator",
            resource_context=context,
        )
    return make_finding(
        EC2_003,
        config,
        resource_identifier=instance_id,
        region=region,
        status="PASS",
        observed=observed,
        resource_context=context,
    )


def _is_contextual_ipv6(address: str) -> bool:
    text = address.strip().lower()
    if text.startswith("fe80:") or text.startswith("fc") or text.startswith("fd"):
        return False
    return bool(text)


def _error(spec: RuleSpec, config: EvaluationConfig, identifier: str, region: str, error: Mapping[str, Any], context: dict) -> Finding:
    from src.aws_security.schemas import API_FAILURE_CLASSES

    status = "ERROR" if error.get("class") in API_FAILURE_CLASSES else "UNKNOWN"
    return make_finding(
        spec,
        config,
        resource_identifier=identifier,
        region=region,
        status=status,
        observed={"error": dict(error), "note": "An API failure is not a compliant result."},
        resource_context=context,
    )
