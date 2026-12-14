# Live EC2 feasibility

This assessment did not call the AWS Price List API, did not call any other AWS API, and did not inspect the account credit balance or the account creation date. Compute, storage and public-IPv4 charges therefore require operator verification. An instance, an EBS volume and a public IPv4 address are not treated as free.

## Official pages read for this note

The EC2 free-tier page, retrieved on 7 December 2026 from `https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-free-tier-usage.html`, describes a credit plan: a USD $100 sign-up credit and up to USD $100 in additional credits, lasting six months from account creation or until the credits are used, whichever is first. The listed eligible instance types are `t3.micro`, `t3.small`, `t4g.micro`, `t4g.small`, `t8i.micro`, `t8i.small`, `t9g.micro`, `t9g.small`, `c7i-flex.large` and `m7i-flex.large`. The listed eligible EBS types are `standard`, `st1`, `sc1`, `gp2` and `gp3`. That page does not state a 750-hour always-free instance allowance.

The VPC page, retrieved the same day from `https://docs.aws.amazon.com/vpc/latest/userguide/what-is-amazon-vpc.html`, says there is no additional charge for using a VPC, and that some VPC components are charged, including NAT gateways. On public IPv4 addresses it says a free-tier customer gets 750 hours of public IPv4 address usage with the EC2 service at no charge, and that public IPv4 addresses are charged when the account is not using the EC2 free tier. It points to the Amazon VPC pricing page for the rate. The dollar rate was not read from the Price List API and is not stated here.

Those two official descriptions do not establish that this account can launch a free instance in `eu-west-2`. Eligibility depends on the account creation date and the remaining credits, neither of which is in this repository.

Third-party hourly estimates were not used. Any figure in dollars per hour for `t3.micro`, gp3 storage, or a public IPv4 address requires operator verification against the current price list and the account bill.

A stopped instance can still incur EBS storage charges. A public IPv4 address that remains allocated can still be charged. A NAT gateway and a load balancer are extra and must not be created for this experiment.

## Required resources for a later secure baseline

Only after the operator verifies billing:

- one short-lived instance, launched manually and not by the scanner, in `eu-west-2`;
- one small encrypted EBS volume, deleted with the instance;
- the existing isolated security group `sg-02abcab7b91af7dd5` in VPC `vpc-07a1eb52264a86536`;
- a subnet whose automatic public-IPv4 assignment is off.

The research VPC has no documented private subnet in this repository. `MapPublicIpOnLaunch` was not checked, because that would be an AWS read and this task makes none. A default subnet assigns a public IPv4 address. That would make EC2-003 fail and could be billable. The subnet attribute therefore requires operator verification before any launch.

No Elastic IP, no NAT gateway, no load balancer, and no second volume.

## Read-only permissions

A later read needs `sts:GetCallerIdentity`, `ec2:DescribeInstances` limited to the named instance, and `ec2:DescribeVolumes` for the volumes returned on that instance. Those operations are already on the collector allowlist. The scanner must not gain `RunInstances`, `TerminateInstances`, `CreateVolume`, `AllocateAddress`, or permission to change an account-wide EBS encryption default. Launch and termination, if they happen at all, stay a manual operator action outside the scanner.

## Isolation and secure configuration

The instance, if launched later, uses the existing research security group, which has no inbound rules and no outbound rules. It does not use the default security group. Zero outbound is acceptable for a describe-only baseline because the instance does not need to call AWS. The metadata service is link-local and is not a reason to open the security group.

The launch configuration for a secure baseline is `HttpTokens` required, `HttpPutResponseHopLimit` 1, `Encrypted` true, `AssociatePublicIpAddress` false, and delete-on-termination for the volume. No account-wide encryption setting is changed.

## Cleanup

After a read, the operator terminates the instance and confirms that the volume, any network interface, and any public address are gone. The research security group and the research VPC stay in place.

## Whether a live secure baseline is feasible

A live secure baseline is conditionally feasible. It becomes feasible only after the operator verifies the credit or free-tier position, confirms a private subnet with automatic public addressing off, launches the instance manually with the configuration above, and then approves a separate read-only describe. This preparation does not do those steps.

## Cases that stay offline

IMDSv2 optional, an unencrypted volume, a public IPv4 address, a contextual IPv6 address, combined weaknesses, and manufactured API errors stay offline. A public address would be an indicator failure and may be billable even when the security group drops traffic. An unencrypted volume and optional metadata tokens are positive cases and are not installed on the account.
