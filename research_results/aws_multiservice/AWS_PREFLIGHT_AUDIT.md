# AWS preflight audit

This audit reviewed `src/aws_security/`, the rule catalogue, the permission notes, the experiment plan, and the automated tests before any live read. It did not call AWS, did not change an IAM policy, and did not modify a protected research file. The 109 protected-file hashes still match `backups/pre_aws_multiservice_20261206/protected_hashes_before.csv`.

`python -m pytest -q --tb=line` completed with 100 passed. That run includes the protected-hash check and the new preflight tests. No live AWS measurements were produced.

## What the review checked

The review looked for wrong API assumptions, missing IAM actions, misread missing configuration, false positives, wrong PASS / FAIL / UNKNOWN / ERROR / NOT_APPLICABLE results, pagination and region limits, credential handling, and resource-scope enforcement. The expected-outcome file is still authored in `tests/aws_security/fixtures/build_synthetic_fixtures.py`. That builder does not import the detector and does not call `evaluate`. `test_expected_outcomes_are_authored_independently_of_the_detector` locks that separation. Re-running the builder rewrote 88 labelled cases and the separate oracle.

## Fixes applied

### Expected account id

No account id is hard-coded. `authenticate_session` still accepts an optional expected account id so existing unit tests can omit it. The live script requires a 12-digit value on the command line and refuses a mismatch. The proposed scope file leaves `expected_account_id` empty so the research account id is not committed.

### Console access

IAM-001 requires `iam:GetLoginProfile`. `GetUser.PasswordLastUsed` is stored when a login profile exists and is not used to decide console access. A console password that has never been used has no `PasswordLastUsed` value, so that field cannot prove that a login profile is absent. `NoSuchEntity` remains NOT_APPLICABLE. Any other `GetLoginProfile` failure, including `AccessDenied`, is ERROR. A collector test and the fixture `iam_login_profile_access_denied` lock that distinction.

### Account Block Public Access and effective exposure

`collect_account_public_access_block` calls `get_public_access_block` on an S3 Control client with the account id the caller supplies. The IAM action is `s3:GetAccountPublicAccessBlock`. `NoSuchPublicAccessBlockConfiguration` means the account configuration is absent. Any other error stays an error.

S3-001 now separates three results when a public policy or public ACL is present:

- `public_bucket` (misconfiguration) only when the matching bucket settings are off and the account settings are known and do not block that path.
- `public_policy_latent` or `public_acl_latent` when the bucket block or the account block covers the grant.
- `bucket_configuration_weakness` (control gap) when the grant exists but the account block was not collected, the call failed, or the bucket block could not be read. This indicator is not mapped to confirmed internet exposure. On the proposed scale it scores 20 (Low), not the confirmed-exposure score of 80.

A bucket that already has all four block settings on, a non-public policy, and no public ACL still passes when the account block is unknown. The cases that are meant to stay effective public exposure now carry an explicit absent account block in the fixture, so the oracle is not silently changed by the new rule.

The initial live scope has no bucket names, so the live script does not call the account Block Public Access API. The function is covered by Stubber tests and is available when a later approved scope names buckets.

### Pagination

A truncated IAM page with no marker, and a truncated token page with no continuation token, is now an `api_error` with code `IncompletePagination`. The partial page is not treated as a complete PASS. Repeated tokens and a 100-page ceiling fail the same way.

### CloudTrail region

`GetTrailStatus` is valid in the trail home region. The live path creates clients only for `eu-west-2`. When `authorised_home_regions` is set and `HomeRegion` is not in that set, status is not called, `is_logging` stays unset, and CT-001 / CT-002 become UNKNOWN rather than a cross-region call or a false "logging disabled" result. Existing tests leave `authorised_home_regions` unset, so their stubbed status calls still run.

### Boto3

Boto3 1.44.19 is the version installed in this environment. It is recorded in `requirements-aws-security.txt`. `requirements.txt` is one of the 109 protected files and was not edited.

### Severity bands

The notebook engine in `src/risk_engine.py` uses weights 30, 25, 20, 20, 10, 10, 10 and 5, with bands ending at 19, 39 and 69. The multi-service scale scores one rule finding from exposure, permission breadth, resource type and impact, then caps the total by finding class (contextual indicator 24, control gap 49, permission indicator 74, misconfiguration 100). Its bands end at 9, 24, 49, 74 and 100. The two scales were not fitted to the same rows. A score of 70 is Critical on the notebook scale and High on this scale. `WHY_BANDS_DIFFER` in `src/aws_security/risk_prioritisation.py` records that reason. `src/risk_engine.py` was not edited.

## Behaviour that was already right

The collector still refuses `ListUsers`, `GetObject`, `ListBucket`, and the write operations on its allowlist. An empty named scope is not reported as an empty account. CloudTrail absence is FAIL only for an account-complete list. API failures are not turned into PASS. `open_authorised_session` still refuses every live session. The new script is a separate gate and does not weaken that refusal.

## Residual limits

`ListBuckets` is an account-global API. The S3 client is created for `eu-west-2`, but the bucket count is not a London-only inventory. The EC2 count is limited to `eu-west-2`. A non-empty count discards names and does not open those resources.

Account Block Public Access is not queried during the initial live run because no bucket is in scope. A later bucket review has to pass the verified account id into `collect_account_public_access_block`.

The deployed `DissertationSecurityReadOnly` document is not in this repository and was not read from AWS. See `AWS_PERMISSION_GAP_ANALYSIS.md`.
