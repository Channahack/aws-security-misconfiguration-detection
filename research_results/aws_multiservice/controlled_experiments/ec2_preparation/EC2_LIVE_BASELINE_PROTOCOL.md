# Live EC2 secure baseline

The instance has not been launched. The checked-in scope keeps `operator_approved` false, `live_execution_authorised` false, and `instance_ids` empty. This document prepares the read. It does not perform it.

The planned case is EXP-EC2-A. The registered expected outcomes are EC2-001 PASS, EC2-002 PASS and EC2-003 PASS. The expected-outcome file does not contain an instance id. Resource ids are taken from the read. Offline fixture rows stay in their own files and are not added to this result.

## Planned launch, performed by the operator

The scanner does not launch, modify, stop or terminate the instance.

- Region `eu-west-2`
- Name `dissertation-ec2-security-lab`
- Type `t3.micro`
- Amazon Linux 2023
- One encrypted 8 GiB gp3 volume, delete on termination enabled, KMS alias `aws/ebs` selected in the console
- Public IPv4 assignment disabled, and no public IPv6 address
- Security group `sg-02abcab7b91af7dd5`, name `dissertation-vpc-security-lab`
- That group must still have zero inbound rules and zero outbound rules
- Metadata endpoint enabled, IMDSv2 required, hop limit 1
- CPU credit specification Standard
- Detailed monitoring disabled
- No IAM instance profile, no key pair, and no user data

Operator-reported console billing, recorded here and not read from an AWS API: AWS Free Plan confirmed, available credits USD 120, recorded credit usage USD 0, monthly budget USD 1, email alert when actual cost is greater than USD 0.01, and the console displays `t3.micro` as Free Tier eligible at USD 0.0118 per hour for Linux. The 8 GiB gp3 charge and any accidental public IPv4 charge are separate and still require the operator to watch the bill. This preparation did not call the Price List API.

## Protocol deviation

The selected subnet has an internet gateway route. Public IPv4 assignment is disabled at instance launch. The scanner records that route as an operator-documented condition. It does not read the route table, and it does not treat the disabled address assignment as a description of the subnet.

EC2-003 PASS means the instance description has no public IPv4 address and no contextual IPv6 address. It does not mean the subnet lacks a route to an internet gateway.

## Security group isolation

The preserved VPC baseline is `research_results/aws_multiservice/controlled_experiments/vpc_runs/EXP-VPC-A/20261207T231209Z`. That read recorded `interface_count` 0. Those files are not modified.

Launching the instance attaches a network interface to `sg-02abcab7b91af7dd5`. A later `DescribeNetworkInterfaces` call for that group will no longer return zero interfaces. The EC2 read accepts the run only when every attached interface belongs to the named instance and the group still has zero inbound and zero outbound rules. That is a different observation from the historical VPC result. The historical result remains the VPC baseline.

## What the read verifies

After approval, the runner calls only:

- `sts:GetCallerIdentity`
- `ec2:DescribeInstances` with the one registered instance id
- `ec2:DescribeVolumes` for the volumes on that instance
- `ec2:DescribeSecurityGroups` for `sg-02abcab7b91af7dd5`
- `ec2:DescribeVpcs` for that group's VPC
- `ec2:DescribeNetworkInterfaces` filtered by that group id

The run is valid only when the identity matches `dissertation-scanner` in `eu-west-2`, the instance is `t3.micro` named `dissertation-ec2-security-lab` in `vpc-07a1eb52264a86536`, metadata is endpoint enabled with tokens required and hop limit 1, there is no public IPv4 or IPv6 address, there is one encrypted 8 GiB gp3 volume with delete on termination, there is no key pair and no instance profile, monitoring is disabled, the only security group is the research group, that group has zero inbound and zero outbound rules, and its only network interface is the named instance. EC2-001, EC2-002 and EC2-003 must each be PASS. A collection error is not a PASS. A rule PASS with a failed configuration check is not accepted.

## Permissions that are not used

These reads would be required to confirm the remaining launch settings, and they are not called:

| Gap | Missing read |
| --- | --- |
| Amazon Linux 2023 image name | `ec2:DescribeImages` |
| CPU credit specification Standard | `ec2:DescribeInstanceCreditSpecifications` |
| Absence of user data | `ec2:DescribeInstanceAttribute` |
| KMS alias `aws/ebs` | `kms:DescribeKey` or `kms:ListAliases`. `DescribeVolumes` returns a key id, which is stored and redacted. The alias is not confirmed. |
| Internet gateway route | `ec2:DescribeRouteTables`. The route remains an operator-documented condition. |

`RunInstances`, `TerminateInstances`, `CreateVolume` and `AllocateAddress` stay off the collector allowlist. The scanner does not receive them.

## Evidence

A valid or invalid read writes a new directory under `controlled_experiments/ec2_runs/EXP-EC2-A/<UTC-stamp>/`:

- `execution_summary.json`
- `actual_rule_outcomes.csv`
- `expected_vs_actual.csv`
- `risk_findings.csv`
- `api_performance.csv`
- `configuration_evidence.json`
- `isolation_verification.json`

The directory is not an S3 directory, a VPC directory, the offline fixture directory, or the preparation directory. Account numbers and access-key prefixes are redacted. The summary records that the historical VPC evidence was not modified and that the offline fixtures were not combined with the live rows.

## Commands after the instance exists

Register the instance id and both approval flags in `ec2_experiment_scope.json`. Leave every other case in `offline_only_cases`. Then:

```powershell
Set-Location -LiteralPath "E:\desertation'"
python .\research_results\aws_multiservice\run_ec2_controlled_experiment.py --scope .\research_results\aws_multiservice\controlled_experiments\ec2_experiment_scope.json --experiment EXP-EC2-A
```

The dry run makes no AWS calls. The live read, using temporary MFA credentials for `dissertation-scanner` and the account id on the command line, is:

```powershell
Set-Location -LiteralPath "E:\desertation'"
python .\research_results\aws_multiservice\run_ec2_controlled_experiment.py --scope .\research_results\aws_multiservice\controlled_experiments\ec2_experiment_scope.json --execute --experiment EXP-EC2-A --confirm "I APPROVE READ-ONLY EC2 EXPERIMENT FOR THE NAMED INSTANCE" --expected-account-id 000000000000
```

Replace the account id on the command line. Do not write it into the scope file. If a named profile is required, add `--profile` and do not also set `AWS_ACCESS_KEY_ID`. After the read, return both approval flags to false and clear `instance_ids`. Then follow `EC2_CLEANUP_CHECKLIST.md`.
