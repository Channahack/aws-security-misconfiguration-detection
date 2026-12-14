# EC2 experiment safety requirements

The checked-in scope keeps `operator_approved` false and `live_execution_authorised` false. It names no instance.

A later live read, and only a later live read, may call `sts:GetCallerIdentity`, `ec2:DescribeInstances` for an explicit instance id, and `ec2:DescribeVolumes` for volumes on that instance. The caller is `dissertation-scanner` in `eu-west-2`, with temporary credentials. The expected account id is supplied on the command line and is not written into the scope or the evidence.

The runner defaults to a dry run. Execution requires the confirmation phrase `I APPROVE READ-ONLY EC2 EXPERIMENT FOR THE NAMED INSTANCE`, both approval flags, a non-empty instance list, and the authorised case id. An empty instance list is not an account-wide describe. An offline case id is refused.

Missing, expired and unauthorised credentials stop the read. A collection error is stored as ERROR or UNKNOWN and is not stored as PASS. Output is redacted for 12-digit account numbers and for access-key prefixes. The output directory must be new and must not be an S3 directory, a VPC directory, the supervisor archive, or a backup.

The scanner does not launch, stop, terminate, encrypt, or address an instance. It does not change an account-wide setting. Positive IMDS, unencrypted-volume and public-address cases remain fixtures.

The preparation command-line entry point does not open a boto3 session. Tests of the read path use an injected client and a temporary directory.
