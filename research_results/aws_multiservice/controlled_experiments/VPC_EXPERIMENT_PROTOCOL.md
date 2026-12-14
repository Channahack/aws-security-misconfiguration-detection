# Controlled VPC security-group protocol

## Resource

The only authorised group is `sg-02abcab7b91af7dd5`, named `dissertation-vpc-security-lab`, in VPC `vpc-07a1eb52264a86536`, region `eu-west-2`. The scanner identity is the IAM user `dissertation-scanner`. The account id is supplied on the command line and is not stored in the scope file.

The default security group is out of scope. The runner rejects a group whose name is `default` and rejects any other group id.

## Evidence reviewed for Experiment A

`evidence/VPC/EXP_VPC_A_01_Baseline_Created.png` is present. It shows the creation banner for this group, the name, the group id, the description “Isolated security group for controlled dissertation security experiments”, VPC `vpc-07a1eb52264a86536`, inbound rules count 0, outbound rules count 0, the console region Europe (London), and four tags: Experiment `VPC-Security-Groups`, Name `dissertation-vpc-security-lab`, Project `Dissertation`, Environment `Research`. The Tags tab is selected, so the inbound rule table itself is not on screen. The owner field is visible and is redacted here.

`evidence/VPC/EXP_VPC_A_02_Research_Tags.png` is not in the workspace. No tag claim is taken from that missing file.

`evidence/VPC/EXP_VPC_A_03_Resource_Isolation.png` is present. The related-resources panel reports one related resource out of 132 investigated types, and that resource is the parent VPC. No network interface and no EC2 instance are listed in the visible panel. That screenshot is not definitive proof of isolation. The live runner must still call `ec2:DescribeNetworkInterfaces` with a `group-id` filter and abort unless the completed result is empty.

## Preserved live baseline

The completed read is `controlled_experiments/vpc_runs/EXP-VPC-A/20261207T231209Z`. Those seven files are the preserved Experiment A evidence. A later run must use a new directory and must not replace that stamp. The read found inbound state `none`, outbound rule count 0, and zero network interfaces. VPC-001, VPC-002 and VPC-003 each returned PASS and were classified as true negatives. All four API calls succeeded. The end-to-end time was 1012.274 ms. `operator_approved` is false again.

## Five states

Outbound rules stay at zero in every state. Only Experiment A is an observed live read. Experiments B, C and D are permissive positive cases. They are evaluated from offline configuration fixtures passed to the existing `evaluate_network` and `apply_severity` functions. The runner refuses a live execution of those three experiments. No separately verified, appropriately isolated AWS test environment is registered, so those rules must not be installed on `sg-02abcab7b91af7dd5`. Experiment E repeats the zero-inbound fixture offline. The live group is already closed, so E does not require a restoration change.

| Experiment | Inbound state | VPC-001 | VPC-002 | VPC-003 | Status |
| --- | --- | --- | --- | --- | --- |
| EXP-VPC-A | No inbound rules | PASS | PASS | PASS | Observed |
| EXP-VPC-B | TCP 22 from `0.0.0.0/0` or `::/0` only | FAIL | PASS | PASS | Offline fixture |
| EXP-VPC-C | TCP 3389 from `0.0.0.0/0` or `::/0` only | PASS | FAIL | PASS | Offline fixture |
| EXP-VPC-D | Protocol -1 from `0.0.0.0/0` or `::/0` only | FAIL | FAIL | FAIL | Offline fixture |
| EXP-VPC-E | No inbound rules, repeated offline | PASS | PASS | PASS | Offline fixture |

The audited definitions produce those labels. TCP 22 does not include port 3389, and a single SSH or RDP port is not all ports. Protocol -1 includes port 22 and port 3389, so the all-traffic state fails all three rules. A TCP 0–65535 rule is not the registered all-traffic state; a run that observes that shape is invalid for accuracy.

FAIL is the positive class. The fifteen rows are repeated observations of one security group. They are not fifteen independent resources. A FAIL describes a permissive inbound rule. It does not show that a workload was reachable or exploited.

## Expected scores

The weights are the unchanged multi-service configuration. A FAIL adds `internet_exposure_confirmed` (40), the rule impact, and `resource_compute` (8). The finding class is `misconfiguration`, whose cap is 100, so the cap does not bind. PASS rows are not scored. The collector does not copy the Environment tag into the finding, so the production-context weight of 5 is not added. The tag `Environment=Research` on the screenshot is therefore not part of the score.

| Rule | Components | Score | Band |
| --- | --- | --- | --- |
| VPC-001 FAIL | 40 + impact_ssh 25 + 8 | 73 | High (50–74) |
| VPC-002 FAIL | 40 + impact_rdp 25 + 8 | 73 | High (50–74) |
| VPC-003 FAIL | 40 + impact_all_ports 35 + 8 | 83 | Critical (75–100) |

These bands belong to the multi-service proposal. They are not the original IAM notebook scale, and they are not externally validated. Experiment B is expected to score only VPC-001. Experiment C scores only VPC-002. Experiment D scores all three. Experiments A and E have no scored finding.

## Runner

`run_vpc_controlled_experiment.py` reuses authentication, `collect_network`, `collect_interfaces_for_security_group`, `evaluate_network` and `apply_severity`. A live read requires `operator_approved: true`, the confirmation phrase, the expected account id, and temporary MFA credentials. The checked-in scope keeps `operator_approved` false. EXP-VPC-B, EXP-VPC-C and EXP-VPC-D are refused before a session is created, even if those rows are later marked observed. Their positive labels come from offline fixtures and the unchanged rule and scoring functions.

If the session is not `dissertation-scanner` in `eu-west-2`, or the account does not match, collection does not continue. The group id, name and VPC must match. A default security group is rejected. DescribeNetworkInterfaces must complete with zero interfaces. Any interface, access denial, API error or incomplete page aborts rule evaluation. Non-zero outbound rules, or an inbound shape other than the registered state, are saved and marked invalid for accuracy. Invalid rows are excluded from classification metrics.

Each accepted attempt writes a new directory under `controlled_experiments/vpc_runs/<experiment-id>/<UTC-stamp>/`. The S3 run directories are not an accepted output location. The output files are `configuration_evidence.json`, `isolation_verification.json`, `actual_rule_outcomes.csv`, `expected_vs_actual.csv`, `risk_findings.csv`, `api_performance.csv` and `execution_summary.json`.

Final accuracy is not calculated in this preparation. `aggregate_vpc_experiments.py` reports that metrics are absent until a valid completed run exists.

## Commands

The preserved baseline has already been read. Do not execute another live experiment from this protocol. A dry run still makes no AWS calls:

```powershell
Set-Location -LiteralPath "E:\desertation'"
python .\research_results\aws_multiservice\run_vpc_controlled_experiment.py --scope .\research_results\aws_multiservice\controlled_experiments\vpc_experiment_scope.json --experiment EXP-VPC-A
```

`--execute` for EXP-VPC-B, EXP-VPC-C or EXP-VPC-D returns a refusal even if `observation_status` is later changed to `observed`. A live permissive configuration would require a separately verified isolated AWS test environment, and none is registered for this scope.

## Permissions

The runner needs `sts:GetCallerIdentity`, `ec2:DescribeSecurityGroups`, `ec2:DescribeVpcs` and `ec2:DescribeNetworkInterfaces`. The deployed `DissertationSecurityReadOnly` policy is not in this repository and was not changed. `DescribeNetworkInterfaces` was not previously on the scanner allowlist, so the deployed policy may not grant it. A denial aborts the run as unverified isolation and is not a PASS. That is a permission gap for a future live execution, not an authorisation to change IAM during this task.
