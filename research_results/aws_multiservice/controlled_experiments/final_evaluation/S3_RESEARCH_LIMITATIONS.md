# Research limitations of the controlled S3 experiment

The limitations below bound the claims in the evaluation report. They are features of the design and of the saved evidence, not defects discovered by rewriting that evidence.

1. The resource sample is one AWS bucket observed in three configuration states.
2. The nine rule rows are repeated assessments of that bucket. They are not nine independent resources, and they must not be analysed as independent trials.
3. The only positive live cases were versioning control gaps. S3-003 FAIL for Disabled and Suspended is the entire positive class that the live sample contains.
4. Public-access and encryption rules were evaluated only under passing configurations. The sample contains no public bucket and no failing encryption state, so positive-class recall for S3-001 and S3-002 is undefined.
5. The expected PASS labels for public access and encryption in Experiments B and C were carried forward from Experiment A. Experiment B had already recorded those settings as assumptions rather than as a new observation. Each scan did collect the corresponding configuration, and the collected values agreed with those labels, but the versioning screenshots did not independently re-verify them.
6. Account-level Block Public Access was absent. All four bucket-level Block Public Access settings were enabled. The account absence was a collected configuration fact, not an unknown field and not an access denial.
7. A missing bucket policy and an absent account-level Block Public Access response were returned as `not_found` and stored as configuration absence, with a null error. They were not permission failures. No unexpected API error class and no `access_denied` outcome appear in the three API tables.
8. Three timing observations are not sufficient for a strong statistical generalisation. The sample standard deviation is descriptive. No significance test and no confidence interval are reported, because either would imply more stability than three dependent runs can support.
9. The risk score is a heuristic sum of proposal weights and a proposal band. The experiment checks that the saved score matches that formula. It does not externally validate the weights or the severity bands.
10. No object contents were accessed. The runs did not list object bodies and did not call GetObject.
11. No exploitation was performed. A PASS or FAIL result is a configuration assessment. It is not evidence that an attack succeeded or failed.
12. The experiment does not establish effectiveness across all AWS services. EC2, VPC, CloudTrail and any service other than the S3 checks in these three runs remain outside this evaluation.
13. The later restoration screenshot, where present, shows only the properties visible on that page. It is not an API verification of the restored bucket.
14. End-to-end time excludes result-file writing and does not include MFA acquisition, manual configuration changes, or analyst reading time.
15. The multi-service risk scale is not the original IAM risk engine. Findings from this experiment must not be entered into the published IAM results as if the scales were interchangeable.
