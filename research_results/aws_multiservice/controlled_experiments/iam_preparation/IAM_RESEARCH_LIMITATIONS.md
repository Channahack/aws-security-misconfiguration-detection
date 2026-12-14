# IAM research limitations

1. The offline result is specification agreement on 19 constructed fixtures. It is not a live-account accuracy and it is not a general AWS detection rate. Accuracy 1.000 on 30 binary rows means those rows matched the specifications. It does not mean the rules are universally correct.

2. UNKNOWN, ERROR and NOT_APPLICABLE are excluded. Twenty-eight of the 58 assessments are excluded. An excluded error is not a true negative.

3. The cohort is not combined with the 1,000-profile machine-learning evaluation. Random Forest accuracy and F1 from that study are not IAM-001, IAM-002 or IAM-003 results. The notebook risk engine is not the score used here.

4. IAM-002 reports an explicit indicator. It does not evaluate permission boundaries, service-control policies, session policies, or conditions, and it does not call the policy simulator. A restrictive condition on an Allow star would still be an indicator. `s3:*` is outside the rule even when the resource is star.

5. IAM-001 does not assess access keys. IAM-003 does not treat an inactive key as a compliant active key. Last-used time does not change the age decision.

6. No live experimental run was performed. The earlier validation file remains an unlabelled observation. The current console, policy and key state of `dissertation-scanner` was not re-read. A key that was under 90 days on that earlier date may now be over 90 days. That possibility is why the old PASS is not reused.

7. The live cells that would require a new login profile, a removed MFA device, a new administrator policy, or a new access key were not created. Those cells exist only as fixtures.

8. Local timing is Python time on this machine for fixture evaluation. It is not AWS API latency. The samples are not added to the historical detection-time tables.

9. The ethics approval file was not found and was not inspected. No ethics identifier is claimed.

10. This preparation does not update the dashboard, the combined-evaluation outputs, or the supervisor package. Those surfaces still describe IAM-001, IAM-002 and IAM-003 as implemented and not live-evaluated. That description remains correct for the live account.
