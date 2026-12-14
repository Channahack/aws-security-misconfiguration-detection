"""VPC-001, VPC-002 and VPC-003.

Only inbound rules are assessed. Unrestricted outbound traffic is collected
as a count and is not classified as a vulnerability. World access means an
exact 0.0.0.0/0 or ::/0 CIDR. Prefix lists are not expanded.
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

WORLD_V4 = "0.0.0.0/0"
WORLD_V6 = "::/0"

_COMMON_LIMITATION = (
    "Unrestricted outbound traffic is not classified as a vulnerability by these rules. "
    "Prefix lists are not expanded, so a prefix-list source on a sensitive port stays UNKNOWN. "
    "CIDRs other than the exact world routes 0.0.0.0/0 and ::/0 are not treated as internet-wide, "
    "including pairs of ranges that together cover all addresses. "
    "Security-group references and RFC 1918 ranges are not internet exposure."
)

VPC_001 = RuleSpec(
    rule_id="VPC-001",
    service="VPC",
    resource_type="AWS::EC2::SecurityGroup",
    title="Unrestricted inbound SSH",
    security_rationale=(
        "Inbound TCP 22 from 0.0.0.0/0 or ::/0 allows SSH attempts from any internet address that can reach the instance. "
        "Protocol -1 from a world CIDR includes SSH as well."
    ),
    applicability="Applies to inbound rules on an authorised security group. UDP 22 is not treated as SSH.",
    required_permissions=("ec2:DescribeSecurityGroups", "ec2:DescribeVpcs"),
    detection_logic=(
        "FAIL when an interpretable inbound rule uses TCP, protocol 6, or protocol -1, includes port 22, "
        "and lists 0.0.0.0/0 or ::/0. "
        "PASS when no inbound rule matches and no rule on port 22 is uninterpretable. "
        "UNKNOWN when a prefix list or an unreadable rule could still be SSH from the internet and no definite match exists. "
        "A wide range such as 0-65535 also matches because it includes port 22."
    ),
    compliant_configuration="No inbound rule allows TCP 22, or all protocols, from 0.0.0.0/0 or ::/0.",
    non_compliant_configuration="An inbound rule allows TCP 22 or all protocols from 0.0.0.0/0 or ::/0.",
    limitations=_COMMON_LIMITATION,
    remediation="Limit SSH to a bastion, an identity-aware proxy, or a named management prefix. Remove 0.0.0.0/0 and ::/0 from port 22.",
    potential_security_impact="Internet hosts can attempt SSH authentication against instances that use this security group.",
    default_finding_class="misconfiguration",
)

VPC_002 = RuleSpec(
    rule_id="VPC-002",
    service="VPC",
    resource_type="AWS::EC2::SecurityGroup",
    title="Unrestricted inbound RDP",
    security_rationale=(
        "Inbound TCP 3389 from 0.0.0.0/0 or ::/0 allows RDP attempts from any internet address that can reach the instance."
    ),
    applicability="Applies to inbound rules on an authorised security group. UDP 3389 is not treated as RDP.",
    required_permissions=("ec2:DescribeSecurityGroups", "ec2:DescribeVpcs"),
    detection_logic=(
        "FAIL when an interpretable inbound rule uses TCP, protocol 6, or protocol -1, includes port 3389, "
        "and lists 0.0.0.0/0 or ::/0. PASS and UNKNOWN follow the same evidence rule as VPC-001."
    ),
    compliant_configuration="No inbound rule allows TCP 3389, or all protocols, from 0.0.0.0/0 or ::/0.",
    non_compliant_configuration="An inbound rule allows TCP 3389 or all protocols from 0.0.0.0/0 or ::/0.",
    limitations=_COMMON_LIMITATION,
    remediation="Limit RDP to a private management path. Remove 0.0.0.0/0 and ::/0 from port 3389.",
    potential_security_impact="Internet hosts can attempt RDP authentication against instances that use this security group.",
    default_finding_class="misconfiguration",
)

VPC_003 = RuleSpec(
    rule_id="VPC-003",
    service="VPC",
    resource_type="AWS::EC2::SecurityGroup",
    title="Unrestricted inbound traffic across all ports",
    security_rationale=(
        "An inbound rule for every protocol, or for TCP or UDP ports 0 through 65535, from a world CIDR "
        "removes port filtering at the security group."
    ),
    applicability=(
        "Applies to inbound rules on an authorised security group. "
        "A range that merely includes SSH and RDP, such as 22-3389, is not all ports."
    ),
    required_permissions=("ec2:DescribeSecurityGroups", "ec2:DescribeVpcs"),
    detection_logic=(
        "FAIL when an inbound rule has protocol -1, or TCP/UDP ports 0-65535, and a world CIDR. "
        "PASS when no such rule exists and nothing on an all-port shape is uninterpretable. "
        "UNKNOWN when a prefix list is attached to an all-protocol or all-port rule without a world CIDR. "
        "Port 80 alone does not match."
    ),
    compliant_configuration="No inbound world rule uses protocol -1 or ports 0-65535.",
    non_compliant_configuration="An inbound world rule uses protocol -1 or TCP/UDP 0-65535.",
    limitations=_COMMON_LIMITATION + " Partial ranges such as 1-65535 or 0-65534 are not classified as all ports.",
    remediation="Replace all-protocol and all-port world rules with the specific ports the workload serves.",
    potential_security_impact="Any listener on an instance using this group can receive internet traffic, subject to host and network firewalls that this rule does not see.",
    default_finding_class="misconfiguration",
)

VPC_RULES = (VPC_001, VPC_002, VPC_003)


def evaluate_network(service_section: Mapping[str, Any], config: EvaluationConfig) -> list[Finding]:
    blocked = scope_findings(
        service_section,
        VPC_RULES,
        config,
        allow_account_scope=False,
        region=config.session_region,
    )
    if blocked is not None:
        return blocked
    findings: list[Finding] = []
    for group in service_section.get("resources") or []:
        findings.extend(_group_findings(group, config))
    return findings


def _group_findings(group: Mapping[str, Any], config: EvaluationConfig) -> list[Finding]:
    group_id = str(group.get("group_id") or "unknown-sg")
    region = str(group.get("region") or config.session_region)
    context = {"environment": group.get("environment")} if group.get("environment") else {}
    if group.get("identity_error"):
        return [
            item
            for spec in VPC_RULES
            if (
                item := resource_error_finding(
                    spec,
                    config,
                    group,
                    resource_identifier=group_id,
                    region=region,
                )
            )
            is not None
        ]
    rules = list(group.get("inbound_rules") or [])
    return [
        _assess(VPC_001, config, group, group_id, region, context, rules, _ssh),
        _assess(VPC_002, config, group, group_id, region, context, rules, _rdp),
        _assess(VPC_003, config, group, group_id, region, context, rules, _all_ports),
    ]


def _assess(spec, config, group, group_id, region, context, rules, predicate) -> Finding:
    saw_unknown = False
    matched = None
    for rule in rules:
        decision = predicate(rule)
        if decision is True:
            matched = rule
            break
        if decision is None:
            saw_unknown = True
    observed = {
        "group_id": group_id,
        "vpc_id": group.get("vpc_id"),
        "vpc_cidr": group.get("vpc_cidr"),
        "vpc_error": group.get("vpc_error"),
        "outbound_rule_count": group.get("outbound_rule_count", 0),
        "matched_rule": matched,
        "inbound_rule_count": len(rules),
    }
    if matched is not None:
        exposure = {
            "VPC-001": "internet_ssh",
            "VPC-002": "internet_rdp",
            "VPC-003": "internet_all_ports",
        }[spec.rule_id]
        return make_finding(
            spec,
            config,
            resource_identifier=group_id,
            region=region,
            status="FAIL",
            observed=observed,
            expected={"world_inbound": False},
            exposure=exposure,
            permission="none",
            resource_context=context,
        )
    if saw_unknown:
        return make_finding(
            spec,
            config,
            resource_identifier=group_id,
            region=region,
            status="UNKNOWN",
            observed=observed,
            resource_context=context,
        )
    return make_finding(
        spec,
        config,
        resource_identifier=group_id,
        region=region,
        status="PASS",
        observed=observed,
        resource_context=context,
    )


def _ssh(rule: Mapping[str, Any]) -> bool | None:
    return _port_world(rule, 22, tcp_only=True)


def _rdp(rule: Mapping[str, Any]) -> bool | None:
    return _port_world(rule, 3389, tcp_only=True)


def _all_ports(rule: Mapping[str, Any]) -> bool | None:
    if rule.get("interpretable") is False:
        return None
    protocol = str(rule.get("ip_protocol", "")).lower()
    if protocol in {"-1", "all"}:
        return _world_or_unresolved(rule)
    if protocol not in {"tcp", "6", "udp", "17"}:
        return False
    if rule.get("from_port") == 0 and rule.get("to_port") == 65535:
        return _world_or_unresolved(rule)
    return False


def _port_world(rule: Mapping[str, Any], port: int, *, tcp_only: bool) -> bool | None:
    if rule.get("interpretable") is False:
        return None
    protocol = str(rule.get("ip_protocol", "")).lower()
    if protocol in {"-1", "all"}:
        included: bool | None = True
    elif tcp_only and protocol in {"tcp", "6"}:
        included = _includes(rule, port)
    else:
        return False
    if included is None:
        return None
    if not included:
        return False
    return _world_or_unresolved(rule)


def _includes(rule: Mapping[str, Any], port: int) -> bool | None:
    start = rule.get("from_port")
    end = rule.get("to_port")
    if start is None or end is None:
        return None
    return int(start) <= port <= int(end)


def _world_or_unresolved(rule: Mapping[str, Any]) -> bool | None:
    if _has_world(rule):
        return True
    if rule.get("prefix_list_ids"):
        return None
    if rule.get("unresolved_cidr") is True:
        return None
    return False


def _has_world(rule: Mapping[str, Any]) -> bool:
    v4 = {str(item).strip() for item in rule.get("ipv4_cidrs") or []}
    v6 = {str(item).strip().lower() for item in rule.get("ipv6_cidrs") or []}
    return WORLD_V4 in v4 or WORLD_V6 in v6
