"""Write the hand-specified EC2 fixture catalogue and expected outcomes.

This module does not import the detector or the risk scorer. Statuses are
taken from the written rule specifications. Scores are the published weights:
EC2-001 FAIL is 25 + 8 = 33, EC2-002 FAIL is 20 + 10 = 30, and EC2-003 FAIL
is 10 + 5 + 8 = 23. Running this file refreshes the JSON and CSV. It does
not call AWS and it does not call evaluate_ec2.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASELINE = {
    "metadata_collected": True,
    "metadata_http_endpoint": "enabled",
    "metadata_http_tokens": "required",
    "metadata_hop_limit": 1,
    "metadata_error": None,
    "network_collected": True,
    "public_ipv4": None,
    "ipv6_addresses": [],
    "network_error": None,
    "volumes": [
        {
            "volume_id": "vol-ec2labbaseline",
            "encrypted": True,
            "encryption_collected": True,
            "encryption_error": None,
        }
    ],
    "volumes_error": None,
    "identity_error": None,
}

PASS = {"status": "PASS", "finding_class": "none", "priority_score": None, "priority_band": "not_scored", "exposure": None, "metrics": "binary"}
FAIL_IMDS = {
    "status": "FAIL",
    "finding_class": "misconfiguration",
    "priority_score": 33,
    "priority_band": "Medium",
    "exposure": "none",
    "metrics": "binary",
    "score_arithmetic": "impact_ec2_imds 25 + resource_compute 8 = 33. No exposure component. Misconfiguration cap 100 does not bind. Band Medium is 25-49.",
}
FAIL_VOLUME = {
    "status": "FAIL",
    "finding_class": "misconfiguration",
    "priority_score": 30,
    "priority_band": "Medium",
    "exposure": "none",
    "metrics": "binary",
    "score_arithmetic": "impact_ec2_ebs 20 + resource_data 10 = 30. No exposure component. Misconfiguration cap 100 does not bind. Band Medium is 25-49.",
}
FAIL_IPV4 = {
    "status": "FAIL",
    "finding_class": "contextual_indicator",
    "priority_score": 23,
    "priority_band": "Low",
    "exposure": "contextual_public_ip",
    "metrics": "binary",
    "score_arithmetic": "internet_exposure_contextual 10 + impact_ec2_public_ip 5 + resource_compute 8 = 23. Contextual cap 24 does not bind. Band Low is 10-24.",
}
FAIL_IPV6 = {
    "status": "FAIL",
    "finding_class": "contextual_indicator",
    "priority_score": 23,
    "priority_band": "Low",
    "exposure": "contextual_public_ipv6",
    "metrics": "binary",
    "score_arithmetic": "internet_exposure_contextual 10 + impact_ec2_public_ip 5 + resource_compute 8 = 23. The IPv6 exposure uses the same contextual weight as IPv4.",
}


def row(rule_id: str, resource: str, outcome: dict, rationale: str) -> dict:
    stored = dict(outcome)
    stored.update({"rule_id": rule_id, "resource": resource, "rationale": rationale})
    return stored


def case(case_id: str, title: str, rationale_group: str, *, section_mode: str = "named", section_errors: list | None = None, overrides: dict | None = None, instance: bool = True, expected: list | None = None, live_candidate: bool = False) -> dict:
    return {
        "case_id": case_id,
        "title": title,
        "group": rationale_group,
        "live_candidate": live_candidate,
        "section_mode": section_mode,
        "section_errors": section_errors or [],
        "instance_id": f"i-{case_id.lower().replace('-', '')}",
        "include_instance": instance,
        "overrides": overrides or {},
        "expected": expected or [],
    }


DENIED = {"class": "access_denied", "code": "UnauthorizedOperation", "operation": "DescribeInstances"}
VOLUME_DENIED = {"class": "access_denied", "code": "UnauthorizedOperation", "operation": "DescribeVolumes"}
NOT_FOUND = {"class": "not_found", "code": "InvalidInstanceID.NotFound", "operation": "DescribeInstances"}

CASES = [
    case(
        "EXP-EC2-A",
        "Secure baseline",
        "secure_baseline",
        live_candidate=True,
        expected=[
            row("EC2-001", "instance", PASS, "The specification passes when HttpTokens is required. The endpoint is enabled and the hop limit is only recorded."),
            row("EC2-002", "volume:0", PASS, "The specification passes when Encrypted is true on the collected EBS volume."),
            row("EC2-003", "instance", PASS, "The specification passes when no public IPv4 address and no global IPv6 address are present."),
        ],
    ),
    case(
        "EXP-EC2-B",
        "IMDSv2 optional",
        "imds",
        overrides={"metadata_http_tokens": "optional"},
        expected=[
            row("EC2-001", "instance", FAIL_IMDS, "The specification fails when the endpoint is enabled and HttpTokens is optional."),
            row("EC2-002", "volume:0", PASS, "Encryption remains true. The IMDS state does not decide EC2-002."),
            row("EC2-003", "instance", PASS, "No public address is present. IMDSv1 is not by itself an internet exposure under the EC2-001 rationale."),
        ],
    ),
    case(
        "EXP-EC2-C",
        "Metadata endpoint disabled",
        "imds",
        overrides={"metadata_http_endpoint": "disabled", "metadata_http_tokens": "optional"},
        expected=[
            row("EC2-001", "instance", PASS, "The specification passes when HttpEndpoint is disabled, including when tokens remain optional."),
            row("EC2-002", "volume:0", PASS, "The volume stays encrypted."),
            row("EC2-003", "instance", PASS, "No public address is present."),
        ],
    ),
    case(
        "EXP-EC2-D",
        "Hop limit above 1 with required tokens",
        "imds",
        overrides={"metadata_hop_limit": 2},
        expected=[
            row("EC2-001", "instance", PASS, "The specification records HttpPutResponseHopLimit and says it is not a failure by itself. Tokens are required, so the assessment passes."),
            row("EC2-002", "volume:0", PASS, "The volume stays encrypted."),
            row("EC2-003", "instance", PASS, "No public address is present."),
        ],
    ),
    case(
        "EXP-EC2-E",
        "Metadata options not collected",
        "missing_evidence",
        overrides={"metadata_collected": False, "metadata_http_endpoint": None, "metadata_http_tokens": None, "metadata_hop_limit": None},
        expected=[
            row("EC2-001", "instance", {**PASS, "status": "UNKNOWN", "metrics": "excluded"}, "The specification returns UNKNOWN when metadata options were not collected. Missing data is not a pass."),
            row("EC2-002", "volume:0", PASS, "Volume evidence is present and encrypted."),
            row("EC2-003", "instance", PASS, "Network addresses were collected and none are public."),
        ],
    ),
    case(
        "EXP-EC2-E2",
        "Metadata collection denied",
        "collection_error",
        overrides={"metadata_error": {"class": "access_denied", "code": "UnauthorizedOperation", "operation": "DescribeInstances"}},
        expected=[
            row("EC2-001", "instance", {**PASS, "status": "ERROR", "metrics": "excluded"}, "An access-denied metadata error is an API failure. The specification says an instance-description failure is ERROR, and an API failure is not a compliant result."),
            row("EC2-002", "volume:0", PASS, "The volume collection is separate and succeeded in this fixture."),
            row("EC2-003", "instance", PASS, "The network collection is separate and succeeded in this fixture."),
        ],
    ),
    case(
        "EXP-EC2-F",
        "Unencrypted EBS volume",
        "encryption",
        overrides={"volumes": [{"volume_id": "vol-ec2labunencrypted", "encrypted": False, "encryption_collected": True, "encryption_error": None}]},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "volume:0", FAIL_VOLUME, "The specification fails when Encrypted is false. DescribeVolumes is the source, not the block-device mapping."),
            row("EC2-003", "instance", PASS, "No public address is present."),
        ],
    ),
    case(
        "EXP-EC2-G",
        "Mixed encrypted and unencrypted volumes",
        "encryption",
        overrides={
            "volumes": [
                {"volume_id": "vol-ec2labencrypted", "encrypted": True, "encryption_collected": True, "encryption_error": None},
                {"volume_id": "vol-ec2labcleartext", "encrypted": False, "encryption_collected": True, "encryption_error": None},
            ]
        },
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "volume:0", PASS, "The first collected volume has Encrypted true."),
            row("EC2-002", "volume:1", FAIL_VOLUME, "The second collected volume has Encrypted false. Each volume is its own assessment."),
            row("EC2-003", "instance", PASS, "No public address is present."),
        ],
    ),
    case(
        "EXP-EC2-H",
        "No collected EBS volumes",
        "encryption",
        overrides={"volumes": []},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "instance", {**PASS, "status": "NOT_APPLICABLE", "metrics": "excluded"}, "The specification says an instance with no EBS volumes is not applicable. Instance store is out of scope. Not applicable is not a pass."),
            row("EC2-003", "instance", PASS, "No public address is present."),
        ],
    ),
    case(
        "EXP-EC2-I",
        "Encryption field unavailable",
        "missing_evidence",
        overrides={"volumes": [{"volume_id": "vol-ec2labunknown", "encrypted": None, "encryption_collected": False, "encryption_error": None}]},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "volume:0", {**PASS, "status": "UNKNOWN", "metrics": "excluded"}, "The specification returns UNKNOWN when the volume was seen but encryption was not returned. Unknown is not a pass."),
            row("EC2-003", "instance", PASS, "No public address is present."),
        ],
    ),
    case(
        "EXP-EC2-J",
        "DescribeVolumes denied",
        "collection_error",
        overrides={"volumes_error": VOLUME_DENIED},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "instance", {**PASS, "status": "ERROR", "metrics": "excluded"}, "A DescribeVolumes access denial is an API failure on EC2-002. It is not evidence that the volume is encrypted."),
            row("EC2-003", "instance", PASS, "No public address is present."),
        ],
    ),
    case(
        "EXP-EC2-J2",
        "Volume encryption call denied",
        "collection_error",
        overrides={"volumes": [{"volume_id": "vol-ec2labdenied", "encrypted": None, "encryption_collected": False, "encryption_error": VOLUME_DENIED}]},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "volume:0", {**PASS, "status": "ERROR", "metrics": "excluded"}, "An encryption API failure on the volume is ERROR. It is not a compliant encrypted result."),
            row("EC2-003", "instance", PASS, "No public address is present."),
        ],
    ),
    case(
        "EXP-EC2-K",
        "Link-local and unique-local IPv6 only",
        "ipv6",
        overrides={"ipv6_addresses": ["fe80::1", "fd00::1", "fc00::1", "FE80::ABCD"]},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "volume:0", PASS, "The volume stays encrypted."),
            row("EC2-003", "instance", PASS, "The specification excludes link-local fe80 and unique-local prefixes fc and fd. Case is ignored by the written prefix rule."),
        ],
    ),
    case(
        "EXP-EC2-L",
        "Public IPv4 address",
        "public_address",
        overrides={"public_ipv4": "203.0.113.10"},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "volume:0", PASS, "The volume stays encrypted."),
            row("EC2-003", "instance", FAIL_IPV4, "The specification fails as a contextual indicator when PublicIpAddress is present. The finding class is contextual_indicator, not an exploit."),
        ],
    ),
    case(
        "EXP-EC2-L2",
        "Network collection denied",
        "collection_error",
        overrides={"network_error": {"class": "access_denied", "code": "UnauthorizedOperation", "operation": "DescribeInstances"}},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "volume:0", PASS, "The volume stays encrypted."),
            row("EC2-003", "instance", {**PASS, "status": "ERROR", "metrics": "excluded"}, "A network collection failure is not evidence that the instance has no public address."),
        ],
    ),
    case(
        "EXP-EC2-M",
        "Global IPv6 address",
        "ipv6",
        overrides={"ipv6_addresses": ["2001:db8::10"]},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "volume:0", PASS, "The volume stays encrypted."),
            row("EC2-003", "instance", FAIL_IPV6, "2001:db8::10 is neither link-local nor unique-local, so the written IPv6 predicate treats it as a contextual address."),
        ],
    ),
    case(
        "EXP-EC2-N",
        "Public IPv4 and global IPv6 together",
        "public_address",
        overrides={"public_ipv4": "203.0.113.10", "ipv6_addresses": ["2001:db8::10"]},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "volume:0", PASS, "The volume stays encrypted."),
            row("EC2-003", "instance", FAIL_IPV4, "Either address makes the indicator present. The audited implementation records the IPv4 exposure when both are present. Both exposures carry the same weight of 10, so the score stays 23."),
        ],
    ),
    case(
        "EXP-EC2-O",
        "Combined IMDS, encryption and public-address weaknesses",
        "combined",
        overrides={
            "metadata_http_tokens": "optional",
            "public_ipv4": "203.0.113.20",
            "volumes": [{"volume_id": "vol-ec2labcombined", "encrypted": False, "encryption_collected": True, "encryption_error": None}],
        },
        expected=[
            row("EC2-001", "instance", FAIL_IMDS, "The endpoint is enabled and tokens are optional."),
            row("EC2-002", "volume:0", FAIL_VOLUME, "The only collected volume is unencrypted."),
            row("EC2-003", "instance", FAIL_IPV4, "A public IPv4 address is present. The three findings stay separate. They are not one exploit path."),
        ],
    ),
    case(
        "EXP-EC2-P",
        "Instance description denied",
        "collection_error",
        overrides={"identity_error": DENIED},
        expected=[
            row("EC2-001", "instance", {**PASS, "status": "ERROR", "metrics": "excluded"}, "An access-denied identity error is ERROR for every rule on that instance. It is not a pass."),
            row("EC2-002", "instance", {**PASS, "status": "ERROR", "metrics": "excluded"}, "The instance was not described, so volume encryption cannot be treated as compliant."),
            row("EC2-003", "instance", {**PASS, "status": "ERROR", "metrics": "excluded"}, "The instance was not described, so the absence of a public address cannot be inferred."),
        ],
    ),
    case(
        "EXP-EC2-Q",
        "Authorised instance not returned",
        "collection_error",
        overrides={"identity_error": NOT_FOUND},
        expected=[
            row("EC2-001", "instance", {**PASS, "status": "UNKNOWN", "metrics": "excluded"}, "not_found is not in the API-failure set, so the shared error mapping records UNKNOWN. Unknown is not a pass."),
            row("EC2-002", "instance", {**PASS, "status": "UNKNOWN", "metrics": "excluded"}, "A missing instance is not an encrypted-volume pass."),
            row("EC2-003", "instance", {**PASS, "status": "UNKNOWN", "metrics": "excluded"}, "A missing instance is not a private-address pass."),
        ],
    ),
    case(
        "EXP-EC2-R",
        "Section collection failure",
        "collection_error",
        instance=False,
        section_errors=[{"class": "access_denied", "code": "UnauthorizedOperation", "operation": "DescribeInstances"}],
        expected=[
            row("EC2-001", "authorised-scope", {**PASS, "status": "ERROR", "metrics": "excluded"}, "A fatal section error returns ERROR for every rule. The failure is not a compliant result."),
            row("EC2-002", "authorised-scope", {**PASS, "status": "ERROR", "metrics": "excluded"}, "A fatal section error returns ERROR for every rule."),
            row("EC2-003", "authorised-scope", {**PASS, "status": "ERROR", "metrics": "excluded"}, "A fatal section error returns ERROR for every rule."),
        ],
    ),
    case(
        "EXP-EC2-S",
        "Empty authorised instance list",
        "missing_evidence",
        instance=False,
        expected=[
            row("EC2-001", "authorised-scope", {**PASS, "status": "NOT_APPLICABLE", "metrics": "excluded"}, "An empty authorised list is not a compliant result. The shared scope rule uses NOT_APPLICABLE and does not mark the account compliant."),
            row("EC2-002", "authorised-scope", {**PASS, "status": "NOT_APPLICABLE", "metrics": "excluded"}, "An empty authorised list does not prove that every volume is encrypted."),
            row("EC2-003", "authorised-scope", {**PASS, "status": "NOT_APPLICABLE", "metrics": "excluded"}, "An empty authorised list does not prove that no instance has a public address."),
        ],
    ),
    case(
        "EXP-EC2-T",
        "EC2 collection not authorised",
        "missing_evidence",
        section_mode="none",
        instance=False,
        expected=[
            row("EC2-001", "authorised-scope", {**PASS, "status": "UNKNOWN", "metrics": "excluded"}, "When collection was not authorised, the rule is not treated as compliant."),
            row("EC2-002", "authorised-scope", {**PASS, "status": "UNKNOWN", "metrics": "excluded"}, "When collection was not authorised, the rule is not treated as compliant."),
            row("EC2-003", "authorised-scope", {**PASS, "status": "UNKNOWN", "metrics": "excluded"}, "When collection was not authorised, the rule is not treated as compliant."),
        ],
    ),
    case(
        "EXP-EC2-U",
        "IPv6 loopback under the prefix heuristic",
        "ipv6",
        overrides={"ipv6_addresses": ["::1"]},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "volume:0", PASS, "The volume stays encrypted."),
            row("EC2-003", "instance", FAIL_IPV6, "The written exclusions are only fe80 and the fc/fd unique-local prefixes. ::1 is outside those exclusions, so the predicate returns the contextual IPv6 indicator. This tests the heuristic. It does not show that loopback is globally routable."),
        ],
    ),
    case(
        "EXP-EC2-V",
        "Unrecognised metadata token state",
        "missing_evidence",
        overrides={"metadata_http_tokens": "unexpected"},
        expected=[
            row("EC2-001", "instance", {**PASS, "status": "UNKNOWN", "metrics": "excluded"}, "The endpoint is enabled, but the token state is neither required nor optional nor a disabled endpoint. The specification leaves that state UNKNOWN rather than passing it."),
            row("EC2-002", "volume:0", PASS, "The volume stays encrypted."),
            row("EC2-003", "instance", PASS, "No public address is present."),
        ],
    ),
    case(
        "EXP-EC2-W",
        "Non-boolean encryption value",
        "missing_evidence",
        overrides={"volumes": [{"volume_id": "vol-ec2labstring", "encrypted": "true", "encryption_collected": True, "encryption_error": None}]},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "volume:0", {**PASS, "status": "UNKNOWN", "metrics": "excluded"}, "Encryption evidence must be a boolean from DescribeVolumes. A non-boolean value was not returned as Encrypted true or false, so it stays UNKNOWN and is not a pass."),
            row("EC2-003", "instance", PASS, "No public address is present."),
        ],
    ),
    case(
        "EXP-EC2-X",
        "Deprecated site-local IPv6 under the prefix heuristic",
        "ipv6",
        overrides={"ipv6_addresses": ["fec0::1"]},
        expected=[
            row("EC2-001", "instance", PASS, "Tokens remain required."),
            row("EC2-002", "volume:0", PASS, "The volume stays encrypted."),
            row("EC2-003", "instance", FAIL_IPV6, "fec0 is not fe80 and does not start with fc or fd. The written prefix heuristic therefore returns the contextual IPv6 indicator. Site-local addressing is not the same thing as global reachability."),
        ],
    ),
]


def materialise(item: dict) -> dict:
    if not item["include_instance"]:
        return {"instance": None, "volumes": []}
    instance = dict(BASELINE)
    instance.update(item["overrides"])
    instance["instance_id"] = item["instance_id"]
    instance["region"] = "eu-west-2"
    return {"instance": instance, "volumes": list(instance.get("volumes") or [])}


def resource_for(item: dict, token: str, materialised: dict) -> str:
    if token == "authorised-scope":
        return "authorised-scope"
    if token == "instance":
        return item["instance_id"]
    if token.startswith("volume:"):
        index = int(token.split(":", 1)[1])
        return materialised["volumes"][index]["volume_id"]
    raise ValueError(token)


def build() -> tuple[dict, dict, list[dict]]:
    specifications = {
        "label": "EC2 FIXTURE SPECIFICATIONS. Configuration only. Not expected outcomes and not scanner output.",
        "baseline_configuration": BASELINE,
        "cases": [],
    }
    expected = {
        "label": "INDEPENDENT EC2 GROUND TRUTH. Derived from the rule specifications and the published weight table. Not scanner output.",
        "positive_class": "FAIL",
        "negative_class": "PASS",
        "repeated_observation_note": "These rows are separate offline fixtures. They are not independent EC2 instances and they are not a live AWS sample.",
        "score_basis": "FAIL rows use the unchanged weights. EC2-001 adds 25 and 8. EC2-002 adds 20 and 10. EC2-003 adds 10, 5 and 8. PASS, UNKNOWN, ERROR and NOT_APPLICABLE are not scored. The production-context weight is not applied because the fixtures set no environment.",
        "cases": [],
    }
    flat = []
    for item in CASES:
        materialised = materialise(item)
        specifications["cases"].append(
            {
                "case_id": item["case_id"],
                "title": item["title"],
                "group": item["group"],
                "live_candidate": item["live_candidate"],
                "section_mode": item["section_mode"],
                "section_errors": item["section_errors"],
                "instance": materialised["instance"],
            }
        )
        rows = []
        for outcome in item["expected"]:
            stored = dict(outcome)
            stored["resource_id"] = resource_for(item, outcome["resource"], materialised)
            stored.pop("resource", None)
            rows.append(stored)
            flat.append(
                {
                    "case_id": item["case_id"],
                    "title": item["title"],
                    "group": item["group"],
                    "live_candidate": item["live_candidate"],
                    "rule_id": stored["rule_id"],
                    "resource_id": stored["resource_id"],
                    "expected_status": stored["status"],
                    "expected_finding_class": stored["finding_class"],
                    "expected_priority_score": "" if stored["priority_score"] is None else stored["priority_score"],
                    "expected_priority_band": stored["priority_band"],
                    "expected_exposure": stored["exposure"] or "",
                    "metrics_inclusion": stored["metrics"],
                    "rationale": stored["rationale"],
                }
            )
        expected["cases"].append({"case_id": item["case_id"], "title": item["title"], "live_candidate": item["live_candidate"], "expected": rows})
    return specifications, expected, flat


def main() -> None:
    specifications, expected, flat = build()
    (ROOT / "ec2_fixture_specifications.json").write_text(json.dumps(specifications, indent=2) + "\n", encoding="utf-8")
    (ROOT / "ec2_expected_outcomes.json").write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")
    scope = {
        "label": "CONTROLLED EC2 EXPERIMENT SCOPE — NOT APPROVED",
        "operator_approved": False,
        "live_execution_authorised": False,
        "region": "eu-west-2",
        "instance_ids": [],
        "authorised_live_case": "EXP-EC2-A",
        "instance_name": "dissertation-ec2-security-lab",
        "security_group_id": "sg-02abcab7b91af7dd5",
        "security_group_name": "dissertation-vpc-security-lab",
        "vpc_id": "vpc-07a1eb52264a86536",
        "offline_only_cases": [item["case_id"] for item in CASES if not item["live_candidate"]],
        "notes": [
            "This file does not authorise a live scan and does not name an instance id.",
            "operator_approved and live_execution_authorised stay false until the launched instance id is registered.",
            "The scanner identity remains dissertation-scanner and remains read-only.",
            "Do not use this scope to launch, stop, terminate, encrypt, or address an instance.",
            "EXP-EC2-A is the planned secure baseline. It is not authorised.",
            "Every other case stays an offline fixture.",
        ],
    }
    (ROOT.parent / "ec2_experiment_scope.json").write_text(json.dumps(scope, indent=2) + "\n", encoding="utf-8")
    with (ROOT / "ec2_ground_truth.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(flat[0].keys()), lineterminator="\n")
        writer.writeheader()
        writer.writerows(flat)
    print(f"cases {len(specifications['cases'])} expected_rows {len(flat)}")


if __name__ == "__main__":
    main()
