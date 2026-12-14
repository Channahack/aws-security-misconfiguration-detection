"""Local Edge checks for uploads, latency and page loads. No AWS calls."""

from __future__ import annotations

import json
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "research_results" / "dashboard_integration" / "acceptance_fixtures"
OUT = Path(__file__).resolve().parent
BASE = "http://127.0.0.1:8501"
PAGES = {
    "/": "Security intelligence overview",
    "/service-assessment": "Multi-service security assessment",
    "/rule-catalogue": "Rule catalogue",
    "/experimental-findings": "Experimental findings",
    "/risk-heuristics": "Risk prioritisation",
    "/combined-evaluation": "Combined evaluation",
    "/detection-time": "Detection-time analysis",
    "/iam-overview": "AWS Cloud Security Intelligence",
    "/model-evaluation": "Model selection and evaluation",
    "/model-comparison": "Four-model comparison",
    "/iam-scanner": "IAM assessment console",
    "/iam-risk": "Risk prioritisation",
    "/policy-explorer": "IAM policy explorer",
    "/explainable-ai": "Explainable AI",
    "/methodology": "Research methodology and limitations",
    "/objective-traceability": "Objective traceability",
}


def main() -> None:
    report: dict[str, object] = {"pages": {}, "upload": {}, "latency": {}, "combined": {}}
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            headless=True,
        )
        page = browser.new_page(viewport={"width": 1600, "height": 900})
        for path, heading in PAGES.items():
            page.goto(BASE + path, wait_until="domcontentloaded", timeout=60000)
            page.get_by_text(heading, exact=False).first.wait_for(timeout=30000)
            body = page.locator("body").inner_text()
            report["pages"][path] = {
                "heading": heading in body,
                "historical_or_prototype": (
                    "No live AWS scan is running" in body
                    or "do not represent a live AWS security assessment" in body
                ),
            }

        page.goto(BASE + "/iam-scanner", wait_until="domcontentloaded", timeout=60000)
        page.get_by_role("tab", name="Batch CSV assessment").click()
        page.locator("input[type=file]").set_input_files(str(FIXTURES / "valid_heldout_sample.csv"))
        page.get_by_text("Rows assessed").wait_for(timeout=30000)
        valid_body = page.locator("body").inner_text()
        report["upload"]["valid_rows_assessed"] = "3" in valid_body and "Rows assessed" in valid_body
        report["upload"]["valid_text_has_rows_assessed"] = "Rows assessed" in valid_body

        page.locator("input[type=file]").set_input_files(str(FIXTURES / "missing_has_full_admin.csv"))
        page.get_by_text("missing columns").wait_for(timeout=20000)
        report["upload"]["missing_column"] = "has_full_admin" in page.locator("body").inner_text()

        page.locator("input[type=file]").set_input_files(str(FIXTURES / "unreadable.csv"))
        page.get_by_text("could not be read as a CSV").wait_for(timeout=20000)
        report["upload"]["unreadable"] = "could not be read as a CSV" in page.locator("body").inner_text()

        try:
            page.goto(BASE + "/model-comparison", wait_until="domcontentloaded", timeout=60000)
            page.get_by_text("Four-model comparison").wait_for(timeout=30000)
            page.get_by_text("Measure prediction latency on this computer").click(force=True)
            page.get_by_text("Median latency (ms)").wait_for(timeout=90000)
            latency_body = page.locator("body").inner_text()
            report["latency"]["column_visible"] = "Median latency (ms)" in latency_body
        except Exception as exc:
            report["latency"]["error"] = str(exc).splitlines()[0]

        try:
            page.goto(BASE + "/combined-evaluation", wait_until="domcontentloaded", timeout=60000)
            page.get_by_text("Combined evaluation").first.wait_for(timeout=30000)
            combined = page.locator("body").inner_text()
            report["combined"] = {
                "version_2": "Combined Evaluation V2" in combined or "version 2" in combined.casefold(),
                "partial_objectives": "Partially achieved" in combined,
                "historical_mode": "No live AWS scan is running" in combined,
                "methodology_mentioned": "methodology" in combined.casefold(),
            }
        except Exception as exc:
            report["combined"]["error"] = str(exc).splitlines()[0]
        browser.close()
    (OUT / "browser_acceptance_20261210.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
