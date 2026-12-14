# Browser acceptance record, 10 December 2026

The automated Edge script is `browser_acceptance_20261210.py`. Its saved output is `browser_acceptance_20261210.json`. The script exited 0 because it records failures in that JSON. It did not pass every assertion.

## What the script recorded as true

- All 16 routes loaded.
- Every route showed the historical-research banner (`No live AWS scan is running` or the synthetic-IAM prototype banner).
- A CSV missing `has_full_admin` produced an error that named that column.
- An unreadable file produced the error “The file could not be read as a CSV.”
- Combined Evaluation V2 was present, historical mode was present, and the methodology was mentioned.

## Three script results that are false, and what was verified separately

1. `upload.valid_rows_assessed` and `upload.valid_text_has_rows_assessed` are false. The script looked for the exact words “Rows assessed”. The page renders the metric label as “ROWS ASSESSED”. A separate browser probe of the same three-row held-out file showed “ROWS ASSESSED”, the value 3, and “PREDICTED MISCONFIGURED” 1. The page also says those file metrics are not the dissertation benchmark.

2. `latency.error` is a 90-second timeout waiting for the text “Median latency (ms)”. The latency control was selected. The column is drawn inside the data-grid widget, which does not expose that header through the page’s inner text. The column was visible in the browser after the control was turned on. The values are local `predict()` times, not AWS API times.

3. `/objective-traceability` has `heading: false`. The script required the exact string “Objective traceability”. The page heading is “Methodology and objective traceability”. The page text contains the approved research question and the statement that all four objectives remain partially achieved.

`combined.partial_objectives` is also false. That phrase is on the objective page and in `OBJECTIVE_TRACEABILITY_V2.csv`. It is not required body text on the combined-evaluation page. The combined page still showed Combined Evaluation V2, historical mode, and the methodology.

## What this record does not claim

The script output is not a pass of every check. No AWS call was made during the browser run. An ethics approval document is not part of this record.
