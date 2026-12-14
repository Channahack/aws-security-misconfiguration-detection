# Dashboard UI and UX report

The interface keeps the existing dark navy and charcoal theme (`#080D19` background, `#0B1220` sidebar, cyan accent `#22D3EE`). Severity colours on the preserved IAM pages are unchanged. New pages use the same type, cards, and dataframe styling. A research-mode banner is the only added chrome. There is no alert ticker, threat-feed panel, or animation.

## Layout checks

| Viewport | Observation |
| --- | --- |
| 1366×768 | The overview rendered. The main container did not overflow horizontally. KPI cards wrap to two rows. The sidebar still collapses six pages behind "View 6 more". |
| 1920×1080 | All major pages were captured at this size. Tables that remain wide scroll inside the dataframe rather than stretching the page. |
| 2560×1440 | The overview rendered at the emulated width and height. Content uses the width. The sidebar still offers "View 6 more" until it is expanded. |

Streamlit's own navigation collapses the last six pages until "View 6 more" is used. After that click, the snapshot listed IAM Scanner, IAM Risk Prioritisation, Policy Explorer, Explainable AI, IAM Methodology, and Objective Traceability, and the control became "View less". Those pages are also reachable by their URL paths.

Count tables and rate tables are separate on the overview and the combined-evaluation page so a 16-column grid is not the only view. Undefined cells remain the word Undefined. The feature-flag cross-validation cell is N/A. S3 offline cells are N/A.

The live duration chart was removed. A bar chart sorted the workloads alphabetically and encoded duration as bar length, which invited a speed ranking. The saved table, in experimental order, is the display. The IAM held-out band chart is a separate synthetic distribution, not a multi-service ranking.

## Remaining visual limits

- Dataframes virtualise rows, so a screenshot shows the visible window of a long table. The grid row count was checked for the rule catalogue (16, including the header) and the IAM weights (9, including the header).
- At 2560×1440 some dataframe columns still sit in the widget's own horizontal scroll.
- The preserved IAM pages keep their larger section headings. They were not restyled, so the new pages and the older pages are consistent in colour but not identical in density.
