# UI and UX report

The dark navy and cyan presentation is the existing stylesheet. `assets/styles.css` was not edited, so the visual identity is the one already approved. No live alert feed, simulated attack count or real-time indicator was added. Every research page carries the historical-evidence banner: saved experiments only, and no live AWS scan is running.

## What was checked

Screenshots are in `research_results/dashboard_integration_v2/screenshots/`.

- Overview at the default width and at 1366×768, 1920×1080 and 2560×1440. KPI labels and the three section headings remain readable. S3 is N/A in the offline table. Undefined live rates are the word Undefined.
- Findings filters at 1366×768 sit on two rows plus the severity control. They do not overlap. The table starts with readable column names.
- Service Assessment IAM tables, confusion matrices and the exclusion breakdown are readable. Coverage 66.6667 is visible after the live metrics grid is scrolled horizontally inside the table.
- Detection Time keeps sub-millisecond values in the table. The saved duration chart uses the axis label "End-to-end duration (ms)" and states that workloads differ.
- Risk charts use "Multi-service heuristic score" and state that the notebook scale is not on that chart.
- Model comparison bars are annotated 0.899, 0.841, 0.881 and 0.911, with an F1 axis.
- Explainable AI bars name the features and use an "importance mean" axis.
- IAM overview exploratory mode uses an amber warning that accuracy on that view is not the dissertation benchmark.

Page-level horizontal overflow was false at all three requested viewports (`scrollWidth` equalled `clientWidth`). No overlapping sidebar and main controls were observed on those overview captures.

## Limitations that remain

- Several wide dataframes scroll inside the grid. On Service Assessment the rule evidence note and the live metric columns do not all fit the content width at once. The values are present; they require horizontal movement inside the table. This is not a page-level overflow.
- Saved matplotlib figures, including the live-duration chart and the version 2 risk chart, use a white background. They were not recoloured because they are protected research outputs.
- The IAM methodology partition chart is cut by the bottom of a short viewport until the page is scrolled. The axis title is fully visible after scrolling.
- On the earlier objective-traceability view, a long unachieved-scope cell was clipped inside the grid. The selected-objective text below the grid carried the full sentence. That page was not reopened after the findings wording change.
- The Policy Explorer screenshot was not archived. The stored synthetic policy JSON in the viewport contained a 12-digit account identifier, and that image is not copied into this folder.

## Status labels

NOT_APPLICABLE now has its own exclusion sentence and is not described as UNKNOWN or ERROR. UNKNOWN and ERROR keep a separate sentence. Empty live IAM scores are "not exported" or "none exported". A missing offline cohort is an information message, not a zero confusion matrix.
