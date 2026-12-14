# Critical analysis of the controlled S3 experiment

## What the manipulation shows

Versioning was the only control the operator changed between the three runs. The saved evidence records Disabled, then Enabled, then Suspended, and each observed value matched the pre-registered state. S3-003 followed that sequence: FAIL, PASS, FAIL. Both failures received the same control-gap score of 18 and the Low band, and the enabled state removed the scored finding. That sequence is a successful manipulation check for this bucket. It shows that the existing rule and the existing scoring function track the versioning field that the collector stored.

The result is also a narrow one. S3-003 is a deterministic function of the collected versioning status. Once the collector has stored Disabled, Enabled or Suspended, the rule has little room to disagree with a ground truth written from that same status. Perfect agreement on S3-003 therefore supports pipeline integrity for this field. It does not, by itself, show that the detector would perform as well on a bucket whose configuration was ambiguous, partial, or denied.

## What the pooled matrix conceals

Seven of the nine assessments were pre-registered negatives. S3-001 and S3-002 were never presented with a failing configuration. Their three PASS results each increase the true-negative count and the pooled accuracy. Pooling them with the two true positives produces a matrix that looks uniformly correct while saying nothing about detection of a public bucket or of weak encryption. Recall for those two rules is undefined because the denominator of recall, the number of positive ground-truth cases, is zero. Reporting that undefined rate as zero, or folding it into a headline accuracy of 1, would overstate what was tested.

The positive class that was actually tested is a versioning control gap, not a confirmed exposure. There was no public policy, no public ACL grant, and no object retrieval. A true positive in this matrix means that a missing recovery control was labelled FAIL. It does not mean that an exploitable vulnerability was found or confirmed.

## Dependence

The nine rows share one bucket, one account, one scanner identity, and the same non-versioning configuration. An error in collection would have been able to affect several rows together. The rows are not independent Bernoulli trials, and a confidence interval that assumed independence would be misleading. No such interval is reported. The sample standard deviation of the three end-to-end times describes dispersion only.

## Ground truth for the controls that were not changed

Experiment A had an operator-verified configuration for public access and encryption. Experiments B and C kept those expected PASS labels as assumptions. The versioning screenshots do not show Block Public Access, the bucket policy, ACL grants, or default encryption. The limitation is real and is stated in the ground-truth record.

There is a partial counterweight. Each live run collected those settings again. All four bucket block flags were true, the policy call returned the expected `not_found` absence, encryption was AES256, and no public ACL grant was seen. The collected evidence agrees with the carried-forward labels. That agreement is useful, but it is not a fresh console verification, and it still only covers the passing side of S3-001 and S3-002.

## Account Block Public Access and expected absence

The account-level `get_public_access_block` call returned `not_found` in every run. The collector maps `NoSuchPublicAccessBlockConfiguration` to an absent configuration with a null error. The bucket policy calls were handled in the same way. None of these responses was `access_denied`. Treating expected absence as a permission failure would have been a misclassification, and the saved evidence does not do so.

Absence of the account block is not the same as ignorance of it. The rule treats a collected absence as an account path that does not block public grants. In these runs that distinction did not decide S3-001, because no public grant existed and the bucket block was fully enabled. The experiment therefore does not show how S3-001 behaves when a public policy is present, when only the account block stands in its way, or when the account call is denied.

## Time

Local rule evaluation stayed at about 0.055 ms and risk scoring at about 0.043 ms. Almost all of the measured end-to-end time was authentication and configuration collection, and collection was dominated by the AWS call durations. Experiment C was longer because several of those recorded durations were longer, most of all `get_bucket_encryption`. The outcome class did not change. Inferring a network fault, a throttle, or a regional incident would go beyond the evidence. With three runs, the sample cannot support a claim of statistical significance or of a stable latency distribution.

The end-to-end figure must stay separate from the API sum. The difference, about 135.651 to 136.384 ms, is local work inside the runner interval. Result-file writing is outside that interval by the timer definition. Credential acquisition, console editing, and human review were not instrumented.

## Risk score

The score of 18 is the sum of two configured weights, 10 and 8, under a cap of 49 that did not bind. The transition from a finding, to no finding, and back to a finding shows that the score follows the rule. It does not show that 18 is the right priority relative to other findings, or that Low is the right operational severity. The multi-service bands are a different instrument from the IAM notebook engine. Quoting 18 as if it were an IAM-notebook score would mix two scales that the risk module itself keeps apart.

## Restoration

The later screenshot shows versioning Enabled again, together with MFA delete Disabled, ABAC Disabled, and three user-defined tags. It does not show public access or encryption, and no fourth scanner run was performed. A claim that the full secure configuration had been restored would be stronger than the image. The appropriate claim is that the console showed versioning Enabled at the time of the screenshot, and that this display was not checked through the API.
