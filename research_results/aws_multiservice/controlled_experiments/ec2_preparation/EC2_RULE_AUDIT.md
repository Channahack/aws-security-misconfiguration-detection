# EC2 rule audit

This note records the detection predicates already implemented in `src/aws_security/ec2_checks.py`. The detection logic was not changed for this preparation. Scores use the unchanged weights in `src/aws_security/risk_prioritisation.py`.

Assessment statuses are PASS, FAIL, NOT_APPLICABLE, UNKNOWN and ERROR. Only FAIL is scored. An unscored row has band `not_scored` and a null score. It is not given a zero. The finding class is `none` for PASS, UNKNOWN, ERROR and NOT_APPLICABLE. Only a FAIL uses the rule class.

The multi-service bands are Informational 0–9, Low 10–24, Medium 25–49, High 50–74 and Critical 75–100. They are not the original IAM notebook scale.

## EC2-001 — IMDSv2

| Item | Recorded implementation |
| --- | --- |
| Resource | `AWS::EC2::Instance` |
| Required fields | `metadata_collected`, `metadata_http_endpoint`, `metadata_http_tokens`. `metadata_hop_limit` is recorded. `metadata_error` is read when present. |
| Required permission | `ec2:DescribeInstances` |
| PASS | `HttpEndpoint` is `disabled`, or `HttpTokens` is `required`. Both values are lower-cased before the comparison. |
| FAIL | The endpoint is enabled and `HttpTokens` is `optional`. Exposure `none`. Permission `none`. |
| UNKNOWN | Metadata options were not collected, or the endpoint is not disabled and the token state is neither `required` nor `optional`. |
| ERROR | `metadata_error.class` is an API-failure class. |
| Finding class on FAIL | `misconfiguration` |
| Score on FAIL | `impact_ec2_imds` 25 + `resource_compute` 8 = 33. No exposure component. Cap 100 does not bind. Band Medium. |
| Limitations | The hop limit is not a failure by itself. The check does not prove that an instance role exists or that metadata is reachable. |

## EC2-002 — EBS encryption

| Item | Recorded implementation |
| --- | --- |
| Resource | `AWS::EC2::Volume` |
| Required fields | `volumes`, and on each volume `volume_id`, `encrypted` and `encryption_collected`. `volumes_error` and `encryption_error` are read when present. |
| Required permissions | `ec2:DescribeInstances` and `ec2:DescribeVolumes` |
| PASS | `Encrypted` is the boolean `true`. |
| FAIL | `Encrypted` is the boolean `false`. Exposure `none`. |
| UNKNOWN | `volumes` is null, `encryption_collected` is not true, or `encrypted` is not a boolean. The string `"true"` is UNKNOWN. |
| NOT_APPLICABLE | `volumes` is an empty list. Instance-store disks are out of scope. The resource id is the instance id. |
| ERROR | `volumes_error` or a per-volume `encryption_error` has an API-failure class. A `volumes_error` short-circuits and uses the instance id. A per-volume error uses the volume id. |
| Finding class on FAIL | `misconfiguration` |
| Score on FAIL | `impact_ec2_ebs` 20 + `resource_data` 10 = 30. Cap 100 does not bind. Band Medium. |
| Limitations | Encryption on the block-device mapping is not trusted. The check does not read volume contents. A volume that was not returned stays unknown rather than passing. |

## EC2-003 — public address

| Item | Recorded implementation |
| --- | --- |
| Resource | `AWS::EC2::Instance` |
| Required fields | `network_collected`, `public_ipv4`, `ipv6_addresses`. `network_error` is read when present. |
| Required permission | `ec2:DescribeInstances` |
| FAIL | `public_ipv4` is truthy. Exposure `contextual_public_ip`. If there is no public IPv4, FAIL when any IPv6 address is treated as contextual. Exposure `contextual_public_ipv6`. |
| PASS | Network addresses were collected and neither condition is present. |
| UNKNOWN | `network_collected` is not true. |
| ERROR | `network_error.class` is an API-failure class. |
| Finding class on FAIL | `contextual_indicator`, passed explicitly |
| Score on FAIL | `internet_exposure_contextual` 10 + `impact_ec2_public_ip` 5 + `resource_compute` 8 = 23. Cap 24 does not bind. Band Low. Both IPv4 and IPv6 exposures use the same 10-point weight. |
| IPv6 heuristic | An address is not contextual when, after lower-casing, it starts with `fe80:`, `fc` or `fd`. Any other non-empty string is contextual. `::1` and `fec0::1` therefore fail the predicate. That is a prefix check, not proof that the address is globally routable. |
| Order | When both a public IPv4 address and a contextual IPv6 address are present, the implementation returns on IPv4 first. The score stays 23 either way. |
| Limitations | A public address is a contextual indicator, not an exploit. Security groups, NACLs and host firewalls are not combined into an attack path. The word non-compliant in the specification means the indicator is present. |

## Shared scope behaviour

`evaluate_ec2` calls `scope_findings` with account scope disallowed.

| Condition | Result |
| --- | --- |
| Section error whose class is an API failure | ERROR for all three rules on resource `authorised-scope` |
| Scope mode `none`, or an account-wide scope | UNKNOWN for all three rules on `authorised-scope` |
| Named scope with no resources and no fatal error | NOT_APPLICABLE. An empty list is not a compliant account. |
| `identity_error` whose class is an API failure | ERROR for all three rules on the instance id |
| `identity_error` whose class is `not_found` | UNKNOWN. `not_found` is not an API-failure class. |

API-failure classes are `access_denied`, `expired_credentials`, `missing_credentials`, `rejected_credentials`, `throttling`, `api_error` and `connection_error`.

The collector does not copy tags or an environment into the instance body. The production-context weight of 5 is therefore absent from these fixtures. If a later caller set `environment` to `prod`, EC2-003 would reach a raw 28 and then the contextual cap of 24, remaining Low. EC2-001 would become 38 and EC2-002 would become 35, both still Medium. That addition is not part of the expected scores.

PASS, UNKNOWN, ERROR and NOT_APPLICABLE rows stay out of binary metrics. An error is not interpreted as a pass.
