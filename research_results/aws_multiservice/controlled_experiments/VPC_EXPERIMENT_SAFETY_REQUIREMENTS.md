# VPC experiment safety requirements

This preparation does not authorise a configuration change and does not authorise a live scan. `operator_approved` remains false.

## Who may change the group

The scanner has no create, authorise, revoke, attach or delete operation. Outbound rules remain at zero. The preserved Experiment A read found an outbound count of 0.

Experiments B, C and D are positive cases. Their world-open SSH, RDP and all-traffic rules are offline configuration fixtures. They must not be added to `sg-02abcab7b91af7dd5`. This account and this security group are not a separately verified isolated AWS test environment. Until such an environment is registered, the runner refuses a live execution of those three experiments, including a read taken after someone has opened the group. Experiment E repeats the zero-inbound fixture offline. The live group is already closed, so E does not authorise a restoration change.

## Fail-closed live checks

A future live execution must stop, and must not report a PASS, when any of the following is true:

- The caller is not IAM user `dissertation-scanner`, or the account id does not match the value supplied on the command line.
- The credentials are not temporary MFA credentials. A long-lived `AKIA` key is refused.
- The session region is not `eu-west-2`.
- The scope names any security group other than `sg-02abcab7b91af7dd5`, any name other than `dissertation-vpc-security-lab`, or any VPC other than `vpc-07a1eb52264a86536`.
- The described group is the default security group, or its id, name or VPC does not match.
- `ec2:DescribeSecurityGroups` or `ec2:DescribeVpcs` fails, is denied, or does not return that one group.
- `ec2:DescribeNetworkInterfaces`, filtered by `group-id`, returns any interface.
- That interface read is denied, returns another API error, or cannot be shown to be complete because pagination stops early, repeats a token, or exceeds the page limit.
- The outbound rule count is not zero.
- The observed inbound rules are not exactly the registered state for the selected experiment.
- The selected experiment is EXP-VPC-B, EXP-VPC-C or EXP-VPC-D. Those permissive states have no registered isolated AWS test environment.

Console screenshots, including the related-resources panel, do not satisfy the interface check.

## What a finding means

VPC-001, VPC-002 and VPC-003 assess inbound rules on the group. A FAIL is a permissive configuration. With no attached network interface there is no instance using the group in the evidence collected by this runner. The finding must not be described as proof that a workload was exploited, scanned, or reached from the internet.

The fifteen assessments are repeated observations of this one group. They are not independent resources.

## Separation from completed S3 work

VPC outputs belong under `controlled_experiments/vpc_runs`. The runner refuses the completed S3 run directory, the S3 final evaluation directory, the live-validation archive, synthetic fixtures, backups and the supervisor package. Account identifiers are redacted from VPC outputs. The named group id and VPC id are retained because they identify the authorised resource.

## What remains closed

`operator_approved` stays false. The seven Experiment A evidence files under `vpc_runs/EXP-VPC-A/20261207T231209Z` stay unchanged. Detection rules, risk weights, the completed S3 evidence, the dashboard and the supervisor archive stay unchanged. This verification does not call AWS, does not open the security group, and does not calculate a final detection-accuracy figure. Three true negatives from one closed group are a baseline observation. They are not an accuracy estimate for the permissive states.
