# Post-experiment cleanup

The scanner does not terminate the instance, delete the volume, or modify the security group. The operator performs these checks after the read-only baseline.

1. Terminate `dissertation-ec2-security-lab` from the console, or from a principal other than the read-only scanner. The scanner must not call `TerminateInstances`.
2. Confirm the instance state is terminated.
3. Confirm the 8 GiB gp3 volume has been deleted. Delete on termination was part of the launch request. A remaining volume continues to incur storage charges. Confirm the volume id is gone before treating cleanup as finished.
4. Confirm `sg-02abcab7b91af7dd5` has no attached network interfaces. A `DescribeNetworkInterfaces` filter on that group id should be empty. That restores the isolation observation. It does not replace or edit the historical VPC evidence in `vpc_runs/EXP-VPC-A/20261207T231209Z`.
5. Leave the research security group and the research VPC in place. Do not delete either one.
6. Confirm that no Elastic IP address, NAT gateway, or load balancer was created for this instance.
7. Confirm the bill against the monthly budget of USD 1 and the alert for actual cost greater than USD 0.01. Instance time, the gp3 volume, and any public IPv4 address that was assigned despite the launch setting are the charges to look for.
8. Set `operator_approved` and `live_execution_authorised` back to false and clear `instance_ids` in `ec2_experiment_scope.json`.
