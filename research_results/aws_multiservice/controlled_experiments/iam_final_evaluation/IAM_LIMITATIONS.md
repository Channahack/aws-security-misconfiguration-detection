# Limitations of the IAM rule evaluation

- One existing IAM user was assessed live.
- The live experiment contains only negative binary cases. Live misconfiguration recall has not been demonstrated.
- Positive IAM misconfigurations were assessed with constructed offline fixtures.
- The offline fixtures are not an independent real-world dataset.
- IAM-002 identifies explicit administrative permission indicators, not effective permissions.
- The rule does not evaluate the complete IAM authorisation model.
- Manually collected CLI ground truth shares the scanner identity and AWS APIs with the detector, so the comparison is not fully independent validation.
- The original screenshots do not contain an exact observation timestamp.
- Access-key age uses the registered UTC timestamp 2026-12-10T06:38:33Z and the key creation time 2026-12-05T00:16:27Z. The age is 454926 seconds, or 5.265347222222222 days, which is not greater than 90 days.
- One live timing observation cannot establish a latency distribution, a confidence interval or repeatability.
- The risk-scoring heuristic is not independently validated against external severity labels.
- No pooled offline and live accuracy is justified.
- UNKNOWN, ERROR and NOT_APPLICABLE remain outside the binary rates. An excluded row is not a true negative.
- Undefined rates are left undefined where a denominator is zero. They are not replaced by zero or by 100 percent.
- Account identifiers, access-key identifiers, credentials and MFA codes are not published in this evaluation.
