# Research limitations of the VPC evaluation

1. The fifteen assessments refer to one security group. They are repeated observations and constructed variants of that group, not fifteen independent resources. No population accuracy is estimated.

2. The offline positive cases are in-memory fixtures. They show how the detection function labels a supplied rule list. They do not show how `DescribeSecurityGroups` would return a live permissive group, and they do not show collector parsing of an AWS response.

3. The permissive rules were not installed. There is no live true positive. Live recall, precision, F1-score and the false-negative rate remain undefined because the preserved group had no failing ground-truth case.

4. The fixtures use `0.0.0.0/0` only. The registered protocol also allows a single `::/0` source. That IPv6-only shape was not a separate fixture, so agreement on the IPv4 world route is not agreement on the IPv6 route.

5. Prefix lists, security-group references, RFC 1918 ranges, UDP 22, UDP 3389, and partial port ranges such as 1–65535 were not part of the registered states. The rule text already limits those shapes. This sample does not measure them.

6. Isolation evidence is the filtered `DescribeNetworkInterfaces` result from the live read at 2026-12-07T23:12:09Z, which found zero interfaces. The fixtures did not repeat that call. A console related-resources panel remains a different and weaker observation. Zero interfaces at one moment does not describe a later attachment.

7. Outbound rules stay at zero in every registered state. The rules do not treat unrestricted outbound traffic as a vulnerability. This evaluation does not test a non-zero outbound configuration.

8. Local times are single observations after one warm-up. The sample standard deviation across four fixtures is descriptive. It is not a confidence interval and not a benchmark under controlled repetition. A repeated run can change the millisecond figures. The classification counts are the result that the rules determine.

9. The live timing sample has size one. No live standard deviation is calculated. The gap between end-to-end time and the API sum includes local work inside the runner and is not given a network cause.

10. Risk weights are a research proposal. The evaluation checks that recorded scores equal the configured sum. It does not fit the weights to an outcome dataset and does not validate the High or Critical labels against an external severity standard.

11. The multi-service bands and the IAM notebook bands are different instruments. A score of 73 must stay on the multi-service scale when it is quoted from this evaluation.

12. No workload was placed behind the group. A permissive finding does not demonstrate exploitability, exposure of a service, or a successful intrusion.
