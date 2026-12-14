# Final technical acceptance, 10 December 2026

Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments.

This note records the acceptance run. It is stored in the research directory. The sealed supervisor archive is `supervisor_package/dissertation_final_20261210.zip`. This note was written after that archive was hashed, so it is not inside the zip. The test-scope table inside the zip matches the pytest result below.

No AWS API call was made. Credentials were not reactivated and no cloud resource was created. Protected datasets, trained models, original experimental evidence, risk scoring, historical results, the five approved interface files, `SUPERVISOR_READINESS_AUDIT.md`, and `supervisor_package/dashboard.zip` were not modified.

## Protected-file integrity

The project suite is 270 passed in 15.07 seconds. That run includes the hash locks on the approved interface, the IAM live result (`1a6367dd9871c58fada2ae8f3b3973ca6a250ef8f78b13eeb2367c98bc5bd6d2`, 5447 bytes), and `supervisor_package/dashboard.zip` (`180eea8c9116dedaa7e32577a4631b6b032285ce7baf2dd8348cdcce1cb58189`).

## Dashboard acceptance

The 16 routes returned the historical-research banner. A three-row held-out CSV uploaded in the browser was assessed as 3 rows, with 1 predicted misconfigured, and the page stated that those file metrics are not the dissertation benchmark. A CSV missing `has_full_admin` reported the missing column. An unreadable file reported that it could not be read as a CSV.

Finding filters were exercised on the saved table, including expected FAIL with actual NOT_APPLICABLE (0 rows and an explicit empty-state message), finding class, rule IAM-002, and severity High. The High IAM-002 download contained 4 rows, all score 63. IAM, S3, EC2, VPC, and CloudTrail assessment views opened on saved rows. S3 states that no offline fixture cohort exists. Combined Evaluation V2 showed the saved historical results and the methodology figure. The objective page states that all four objectives remain partially achieved and quotes the approved research question. The prediction-latency control added a Median latency (ms) column on the local held-out rows. An automated text search did not see that column header inside the data-grid widget; the column was visible after the control was selected.

## Archive

- Path: `supervisor_package/dissertation_final_20261210.zip`
- Size: 32,546,516 bytes
- SHA-256: `612c5a45e9b546038bb724c781a437341a8ee364dc9dd19faf5cd2d17260dfb5`
- Manifest: `supervisor_package/dissertation_final_20261210_manifest.csv` (901 files)
- CRC test: passed
- Fresh extract: models load, the dataset has 1,000 rows, the IAM live result hash matches, and Streamlit health on the extracted tree returned ok
- Extracted pytest: 255 passed, 15 failed, 11.77 seconds

The 15 failures are listed in `research_results/final_acceptance/PACKAGE_TEST_SCOPE.md`. They need backup manifests, the earlier `dashboard.zip`, the notebook checkpoint, the duplicate dataset folder, or the unredacted console captures. Those inputs were excluded on purpose.

The guide inside the archive is `SUPERVISOR_README.md`. `README.md` is the unchanged approved introduction.

## Cleanup evidence

Screenshot-supported billing at 07:58 is displayed service charges USD 0.00, available credits USD 140.00, estimated credits used USD 0.61, estimated remaining USD 139.39, budget USD 1.00, status Healthy. The 07:43 credit estimate was USD 0.42 used and USD 139.58 remaining. The credits page says estimates update about every 24 hours. A USD 0.00 charge display is not zero gross usage: the 07:43 dashboard showed a USD 0.30 forecast, eight active services, and four regions.

Deletion of the research bucket and the dedicated security group, deactivation of the scanner access key, clearing of temporary PowerShell credentials, and the absence of owned snapshots, VPC endpoints, and account-wide CloudTrail trails remain operator statements. The latest screenshots still show the bucket and both security groups. Details are in `research_results/aws_cleanup/AWS_CLEANUP_VERIFICATION_20261210.md`.

## Supervisor readiness

The archive is ready for supervisor review. All four objectives remain partially achieved. The omissions and the 15 archive-bound tests are packaging boundaries, not a failure of the saved research results.
