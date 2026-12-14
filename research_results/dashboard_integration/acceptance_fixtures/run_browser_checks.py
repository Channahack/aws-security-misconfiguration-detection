"""Drive the local dashboard in Chrome for the acceptance checks the IDE browser cannot file-upload."""

from __future__ import annotations

import json
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = Path(__file__).resolve().parent
SHOTS = ROOT / "research_results" / "dashboard_integration" / "screenshots" / "acceptance"
SHOTS.mkdir(parents=True, exist_ok=True)
BASE = "http://127.0.0.1:8501"
PAGES = [
    "/",
    "/service-assessment",
    "/rule-catalogue",
    "/experimental-findings",
    "/risk-heuristics",
    "/combined-evaluation",
    "/detection-time",
    "/iam-overview",
    "/model-evaluation",
    "/model-comparison",
    "/iam-scanner",
    "/iam-risk",
    "/policy-explorer",
    "/explainable-ai",
    "/methodology",
    "/objective-traceability",
]


def main() -> None:
    report: dict[str, object] = {"pages": {}, "upload": {}, "download": {}}
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            headless=True,
        )
        page = browser.new_page(viewport={"width": 1920, "height": 1080})
        page.goto(BASE + "/iam-scanner", wait_until="networkidle", timeout=60000)
        page.get_by_role("tab", name="Batch CSV assessment").click()
        page.get_by_text("Choose a CSV to assess").wait_for(timeout=20000)
        page.locator("input[type=file]").set_input_files(str(FIXTURES / "valid_heldout_sample.csv"))
        page.get_by_text("Rows assessed").wait_for(timeout=30000)
        page.mouse.wheel(0, 900)
        page.wait_for_timeout(800)
        body = page.locator("body").inner_text()
        cells = " | ".join(page.locator("[role=gridcell]").all_inner_texts())
        report["upload"]["valid"] = {
            "rows": "rows assessed" in body.casefold() and "3" in body,
            "misconfigured_profile": "567b42bd-4c3b-4101-81c6-1a279def0caf" in cells and "Misconfigured" in cells,
            "compliant_profile": "2d4c44b5-a152-41de-971d-e968dacfd3e0" in cells and "Compliant" in cells,
            "score": "1.000" in body or " | 1 | " in cells,
        }
        page.screenshot(path=str(SHOTS / "valid-csv-upload.png"), full_page=True)

        page.locator("input[type=file]").set_input_files(str(FIXTURES / "missing_has_full_admin.csv"))
        page.get_by_text("missing columns").wait_for(timeout=20000)
        missing_text = page.locator("body").inner_text()
        report["upload"]["missing_column"] = "has_full_admin" in missing_text
        page.screenshot(path=str(SHOTS / "missing-column-csv.png"), full_page=True)

        page.locator("input[type=file]").set_input_files(str(FIXTURES / "unreadable.csv"))
        page.get_by_text("could not be read as a CSV").wait_for(timeout=20000)
        report["upload"]["invalid"] = "could not be read as a CSV" in page.locator("body").inner_text()
        page.screenshot(path=str(SHOTS / "invalid-csv.png"), full_page=True)

        page.goto(BASE + "/experimental-findings", wait_until="networkidle", timeout=60000)
        page.get_by_text("181 saved rows").wait_for(timeout=30000)
        page.get_by_role("combobox", name="Service").click()
        page.get_by_role("option", name="CloudTrail").click()
        page.get_by_text("saved rows").wait_for(timeout=20000)
        page.get_by_role("combobox", name="Status").click()
        page.get_by_role("option", name="FAIL").click()
        page.get_by_text("saved rows").wait_for(timeout=20000)
        with page.expect_download(timeout=20000) as download_info:
            page.get_by_role("button", name="Export filtered rows as CSV").click()
        download = download_info.value
        target = SHOTS / "filtered_experimental_findings.csv"
        download.save_as(str(target))
        report["download"]["path"] = str(target)
        report["download"]["name"] = download.suggested_filename
        page.screenshot(path=str(SHOTS / "filtered-findings-before-export.png"), full_page=False)

        for path in PAGES:
            page.goto(BASE + path, wait_until="networkidle", timeout=60000)
            page.wait_for_timeout(800)
            text = page.locator("body").inner_text()
            report["pages"][path] = {
                "traceback": "Traceback" in text or "StreamlitAPIException" in text,
                "research_mode": "Historical experimental evidence" in text or "Research prototype" in text,
            }
        browser.close()
    print(json.dumps(report, indent=2))
    (SHOTS / "browser_check_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
