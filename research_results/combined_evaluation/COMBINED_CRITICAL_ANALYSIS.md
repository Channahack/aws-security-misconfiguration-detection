# Critical analysis of the combined evidence

## Separate questions

The dissertation title covers detection and prioritisation. The preserved work answers those questions in pieces. The IAM study asks how four saved models and a feature-flag baseline behave on a synthetic held-out partition. The live experiments ask whether the configuration rules reproduced a small number of pre-registered AWS observations. The fixture studies ask whether the same rules follow their written specifications, including the decision to exclude UNKNOWN, ERROR and NOT_APPLICABLE. A single accuracy computed across those pieces would answer none of the questions.

## Selection and held-out performance

Random Forest has the highest stored training mean F1, 0.893 against 0.889 for Gradient Boosting. Gradient Boosting has the higher held-out F1, 0.911 against 0.881, and the higher held-out accuracy, 0.950 against 0.930. Keeping Random Forest is the consequence of the pre-registered selection rule. Replacing it because the held-out numbers differ would spend the test partition on model choice. The difference is reported. It is not treated as a significant superiority, because that test was not part of the saved analysis.

The feature-flag baseline is precise and incomplete: precision 1.000 and recall 0.517. It shows that four coarse flags miss most of the synthetic positive class. It does not evaluate the later IAM configuration rules.

## Live samples

S3 contributes the only live positive class among the resource services, and both positive rows are S3-003 on the same bucket. VPC and EC2 contribute true negatives only, so their ability to detect a non-compliant configuration was not measured in the live account. CloudTrail contributes two true positives for absence and no true negative, so its ability to recognise a present and healthy trail was not measured. The CloudTrail comparison also shares the scanner identity and the ListTrails API with the manual inventory. That is reproduction of a saved transcript plus agreement with pre-registered labels, not a fully independent audit.

Ground-truth methods differ. S3, VPC and EC2 used registered expected labels for controlled configurations. CloudTrail used a manually saved CLI inventory collected with the same principal as the detector. The IAM labels were generated with the synthetic profiles. These methods cannot be stacked.

## Time and priority

Almost all live time sits in authentication and collection. Sub-millisecond rule evaluation does not make the scanner fast in any operational sense, because the AWS calls dominate and the calls differ by service. Local model inference is a third quantity. Placing 8.800 ms beside 2909.882 ms would compare a prediction on a row that is already in memory with a sequence of remote API calls.

The two risk scales can assign different words to similar numbers. The notebook scale calls 70 Critical. The multi-service scale calls 50 the start of High and 75 the start of Critical. VPC fixture scores of 73 and 83 therefore must not be read as IAM profile scores. Ranking quality is measured for the IAM heuristic on the held-out profiles. The multi-service scores have representative findings and published components, not a Precision@K evaluation against an independent severity ranking.

## Historical inconsistencies left in place

The EC2 offline preparation report says that no live measurement exists. The later EXP-EC2-A run exists and is cited from its own evidence directory. The preparation sentence was not edited. The VPC live summary mentions fifteen repeated assessments, while the live comparison file contains three. The offline fixtures account for the remaining design states. No historical file was changed to make those texts agree. The ethics approval document is absent, so the proposal checkbox and the later protocol sentence are both reported and neither is upgraded into a missing form. The IAM publication hash list no longer matches sixteen interface files, including the risk-engine module. The dataset, models and held-out tables in that list still match, and the later 109-file manifest matches the current risk-engine file. The lists were not edited to hide the difference.
