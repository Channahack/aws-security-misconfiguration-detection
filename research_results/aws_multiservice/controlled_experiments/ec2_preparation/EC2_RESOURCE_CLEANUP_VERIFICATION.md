# EC2 resource cleanup verification

**Evidence label: operator-provided AWS CLI evidence.** The operator terminated the controlled EC2 research instance and verified the cleanup with authenticated, read-only AWS CLI commands. This document records those reported results. Cursor did not run the commands, did not call AWS, and did not rewrite the seven live evidence files in `ec2_runs/EXP-EC2-A/20261208T203209Z/`.

The instance and volume identifiers below are the ones stored in that preserved run. The termination state, the volume lookup, and the network-interface count are the operator's later CLI results.

## Operator-verified results

| Check | Resource | Operator-reported result |
| --- | --- | --- |
| Instance state | `i-0e1a4f1e57494a259` (`dissertation-ec2-security-lab`) | `terminated` |
| EBS volume | `vol-088ff2cfa994d8432` | `InvalidVolume.NotFound` |
| Research security group | `sg-02abcab7b91af7dd5` (`dissertation-vpc-security-lab`) | Retained |
| Network interfaces attached to that group after termination | `sg-02abcab7b91af7dd5` | 0 |

The volume id is the 8 GiB gp3 volume recorded on the instance during EXP-EC2-A, with delete on termination enabled. The operator's volume lookup returned `InvalidVolume.NotFound`. The research security group has no attached network interface after termination. That restores the empty-attachment observation for the group. It does not replace or edit the historical VPC evidence in `vpc_runs/EXP-VPC-A/20261207T231209Z`.

Region for this research remains `eu-west-2`. The read-only scanner identity was not the principal used to terminate the instance. The scanner must not call `TerminateInstances`.

## Resources retained

The following resources stay in place for subsequent research tasks:

- Research security group `sg-02abcab7b91af7dd5`, name `dissertation-vpc-security-lab`
- Research VPC `vpc-07a1eb52264a86536`
- Research S3 bucket `dissertation-security-lab-20261207`
- Scanner IAM identity `dissertation-scanner`, which remains read-only

The checked-in EC2 scope stays closed: `operator_approved` is false, `live_execution_authorised` is false, and `instance_ids` is empty. The preserved EXP-EC2-A directory still names `i-0e1a4f1e57494a259` and `vol-088ff2cfa994d8432`. Those files are the record of the live read. They are not a statement that the instance or volume still exists.

## Outside this verification

The operator's report covers instance state, volume absence, and the security-group interface count. It does not include a billing check, and it does not include a separate confirmation that no Elastic IP address, NAT gateway, or load balancer was created for this instance. Those items remain on `EC2_CLEANUP_CHECKLIST.md` and are not recorded here as verified.
