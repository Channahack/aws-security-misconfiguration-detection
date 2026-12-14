# Research limitations of the CloudTrail evaluation

1. The original account-completeness defect treated a successful `DescribeTrails` response as an account-wide inventory. `DescribeTrails` returns trails associated with the current Region, plus shadow trails when requested. A single-region trail that logs only elsewhere is absent from that response. The correction uses paginated `ListTrails` as the account inventory and does not mark the inventory complete after a partial or failed page.

2. The Europe (London) console observation showed no trails. That page is regional. It was not sufficient, by itself, for an account-wide absence finding.

3. AWS CloudShell was unavailable because account verification was in progress. `aws configure list-profiles` returned only `dissertation-base`. No separate operator profile was available.

4. The manually executed CLI inventory and the automated Boto3 detector shared the same IAM identity and the same underlying `ListTrails` API. Expected labels were registered before detector execution. The comparison is not fully independent ground-truth validation.

5. One live account was assessed at one point in time. No secure live CloudTrail configuration was evaluated. No trail was created, modified or deleted.

6. Absence of configured trails does not establish absence of CloudTrail event history. The console can still show recent management events when no trail is delivering logs.

7. Event selectors, delivered log objects and digest files were not inspected. `IsLogging` was not read because no trail existed. For a trail homed outside eu-west-2, cross-region logging status remains unread and is not interpreted as disabled logging.

8. Offline fixture agreement does not establish generalisation. The fixtures were specified from the same rules the detector implements. UNKNOWN, ERROR and NOT_APPLICABLE rows are excluded rather than converted into PASS.

9. Risk scores are research-defined heuristics. They are not the IAM notebook engine, they were not fitted to incident data, and they are not an externally validated severity scale. The control-gap cap is part of that proposal.

10. Live and offline evidence are not pooled. A dry-run plan is not a measurement. No claim of statistical significance is made from one live observation. Combined multi-service evaluation and dashboard integration are outside this evaluation.
