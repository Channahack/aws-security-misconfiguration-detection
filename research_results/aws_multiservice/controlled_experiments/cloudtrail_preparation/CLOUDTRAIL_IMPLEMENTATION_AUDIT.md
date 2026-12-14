# CloudTrail implementation audit

The account-list claim in this audit was the defect corrected in `CLOUDTRAIL_ACCOUNT_COMPLETENESS_CORRECTION.md`. The paragraphs below remain the record of the implementation before that correction. CT-001, CT-002 and CT-003 were not rewritten by the correction.

This audit reads the existing detector, collector, rule engine, risk scorer, authentication path and CloudTrail tests. It does not change CT-001, CT-002 or CT-003. No detection weight was changed. The conclusion is that incomplete collection, a missing field, an API error, or an unread cross-region logging status does not produce a PASS for the control that lacks the evidence.

## Rules as implemented

CT-001 concerns a configured trail and `IsLogging`. It does not concern CloudTrail event history. A complete account list that returns no trails fails once for the account. A trail with `IsLogging` false fails for that trail. A trail whose status was read and whose `IsLogging` is true passes. A status call in the API-failure classes is ERROR. A missing logging value, a partial list with no trails, or an unauthorised section is UNKNOWN. The finding text states that event history can still exist when no trail is configured.

CT-002 concerns an actively logging multi-region trail. It passes when any collected trail has `IsMultiRegionTrail` true and `IsLogging` true. It fails only when the account list is complete, no trail meets both conditions, and every relevant status was read. It is UNKNOWN when a status failed, a required field is missing, or the list is not account-complete and no logging multi-region trail was seen. The check trusts `IsMultiRegionTrail`. It does not call each region. A single-region logging trail can pass CT-001 and fail CT-002.

CT-003 concerns `LogFileValidationEnabled` on each collected trail. True passes. False fails. A missing field is UNKNOWN. A complete empty list is NOT_APPLICABLE, because there is no trail on which to enable validation; absence remains CT-001. Validation does not depend on logging. A trail can fail CT-001 and pass CT-003.

`rule_engine.py` calls `evaluate_cloudtrail` on the collected CloudTrail section. It does not contain a second implementation of the three rules.

## Collection

The account path calls `DescribeTrails` with `includeShadowTrails` true, then `GetTrailStatus` only when the trail home region is inside the authorised set. For this experiment that set is `eu-west-2` alone. A trail homed elsewhere keeps `is_logging` unset and records `status_skipped`. CT-001 and CT-002 then stay UNKNOWN unless another collected trail already confirms coverage. They do not pass on the unread status.

`DescribeTrails` is the call that returns `IsMultiRegionTrail` and `LogFileValidationEnabled`. Its published response is a single `trailList`. It has no continuation token. `ListTrails` is paginated, but it does not return the fields these rules use, so the live assessment does not call it. `GetTrail` is the named-trail path. The account live read does not call it. `GetEventSelectors` is not an input to CT-001, CT-002 or CT-003, and it is not on the collector allowlist. The runner refuses it.

`account_level_complete` means the trail list call succeeded. It does not mean every `GetTrailStatus` call succeeded. A failed status remains ERROR or UNKNOWN on CT-001 and unresolved on CT-002.

AccessDenied, expired credentials, throttling and other classes in the API-failure set become ERROR. A status error outside that set becomes UNKNOWN. Neither becomes PASS. An identity error on a trail is ERROR for CT-001 and CT-003 and leaves CT-002 unresolved.

A named empty scope is UNKNOWN for all three rules. It is not the account-absence result. A named subset that does contain a logging multi-region trail can pass CT-002, because the rule passes on a seen qualifying trail. That pass does not claim anything about trails that were not in the subset, and the subset cannot produce an absence failure.

## Calls the live assessment requires

The live account read, when later authorised, uses:

- `sts:GetCallerIdentity`, to confirm `dissertation-scanner` in `eu-west-2` for the account id supplied on the command line.
- `cloudtrail:DescribeTrails`, with shadow trails included.
- `cloudtrail:GetTrailStatus`, only for a trail whose `HomeRegion` is `eu-west-2`.

It does not use `cloudtrail:ListTrails`, `cloudtrail:GetTrail` or `cloudtrail:GetEventSelectors`. It does not create, update, delete, start or stop a trail, and it does not create an S3 bucket, a CloudWatch log group, an IAM role or a KMS key.

## Defects considered and not changed

No substantive defect was found that turns missing evidence into PASS. The detector was left unchanged for that reason.

One residual limit is recorded rather than patched. If a later `DescribeTrails` response introduced a continuation token, the current collector would not read it and could still mark the list complete. The API used by this implementation has no such token. Changing the collector in anticipation of that response would be a new collection semantic, so it was not done.

A second limit is also unchanged because it matches the written rules. `IsLogging` true does not prove which event selectors are active. Selectors are not read. A passing CT-001 result is a statement about the logging flag, not about the contents of the trail.

Organisation trails are recorded and are not a separate requirement. Log objects and digest files are not read. Event history is not read.
