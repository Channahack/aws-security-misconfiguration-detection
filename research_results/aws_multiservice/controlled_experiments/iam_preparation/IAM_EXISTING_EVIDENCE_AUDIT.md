# IAM existing-evidence audit

This audit asks whether saved evidence can support a dedicated IAM-001, IAM-002 and IAM-003 evaluation without a new experiment. It does not call AWS and it does not treat the IAM machine-learning study as rule evidence.

## What already exists

`src/aws_security/iam_checks.py` implements the three rules. `collect_iam` in `src/aws_security/collector.py` reads named users only. It does not call `iam:ListUsers`. Console access comes from `GetLoginProfile`. `NoSuchEntity` is recorded as no console access. Any other login-profile failure, including `AccessDenied`, stays an error. `PasswordLastUsed` is not the console decision.

The regression suite in `tests/aws_security/fixtures/synthetic_cases.json` already contains 22 IAM cases, including console with MFA, console without MFA, no console, `AccessDenied`, `AdministratorAccess`, inline `Action *`, inline `iam:*`, an `s3:*` non-indicator, Deny, NotAction, an unevaluated condition, an unreadable policy, the 90-day boundary, a key just over that boundary, an inactive key, a missing create date, a custom age threshold, an identity failure, a section failure, an empty scope, and an unauthorised scope. `tests/aws_security/test_iam_checks.py` checks those cases against `expected_outcomes.json`. That file is a unit-test oracle. It does not publish a confusion matrix, a coverage table, a local timing sample, or a risk table for a controlled cohort.

`research_results/aws_multiservice/live_validation_summary.json` records one read-only observation of `dissertation-scanner`:

| Rule | Recorded status | What it is |
| --- | --- | --- |
| IAM-001 | NOT_APPLICABLE | `GetLoginProfile` returned the not-found class. The report states that no console login profile was present. |
| IAM-002 | PASS | A scanner observation of the policies collected on that run. |
| IAM-003 | PASS | A scanner observation of the key metadata collected on that run. The resource label in the summary is `access-key`. |

`AWS_LIVE_VALIDATION_REPORT.md` states that detection accuracy was not calculated and that a PASS or FAIL in that file is not a true-positive or false-positive label. `AWS_CONTROLLED_EXPERIMENT_MATRIX.md` already says the previous live PASS is not the IAM-003 label, because a key can cross 90 days between runs. The same matrix forbids creating a login profile, attaching `AdministratorAccess`, or creating a key in order to manufacture a FAIL.

The proposal objectives in `research_results/combined_evaluation/RESEARCH_OBJECTIVE_TRACEABILITY.md` record OBJ-2 and OBJ-4 as partially achieved. They state that the machine-learning models are a different detector and that IAM-001, IAM-002 and IAM-003 had not been live-evaluated as an experiment.

## What that evidence can support

The implementation, the permission list, and the regression fixtures support a statement that the three rules are implemented and that the named synthetic cells agree with the written specifications. The live file supports a statement that one historical read of `dissertation-scanner` recorded no console login profile, a policy PASS, and a key PASS. It identifies the scanner identity and the read-only API set that a later protocol can reuse.

## What it cannot support

It cannot support a dedicated classification result. The live rows have no independently registered ground truth. The unit-test oracle was not produced as a controlled-experiment cohort, and its rows are not retitled here as that cohort. The 1,000-profile machine-learning evaluation uses different features, a different decision, and a different risk engine. Those accuracy and F1 figures are not IAM-001, IAM-002 or IAM-003 results.

A new offline cohort is therefore required for the confusion matrix, coverage, excluded outcomes, local detection time, and multi-service risk scores. A live run remains a later, separate decision. This preparation does not repeat the live validation read.
