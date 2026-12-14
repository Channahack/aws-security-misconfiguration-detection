"""Approved post-integration hashes for the dashboard interface files.

Historical hash manifests are not rewritten. Every other protected row must
still match the manifest that names it. These interface files must match
research_results/dashboard_integration/approved_post_integration_interface_manifest.csv
exactly. A difference from an older manifest is not, by itself, acceptance.
"""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path

INTERFACE_PATHS = frozenset(
    {
        "README.md",
        "app.py",
        "assets/styles.css",
        "src/ui.py",
        "views/overview.py",
    }
)

APPROVED_MANIFEST = (
    Path(__file__).resolve().parents[2]
    / "research_results"
    / "dashboard_integration"
    / "approved_post_integration_interface_manifest.csv"
)


def approved_interface_hashes() -> dict[str, tuple[str, int]]:
    rows: dict[str, tuple[str, int]] = {}
    with APPROVED_MANIFEST.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            rows[row["relative_path"]] = (row["sha256"], int(row["bytes"]))
    missing = INTERFACE_PATHS - rows.keys()
    if missing:
        raise AssertionError(f"Approved interface manifest is missing {sorted(missing)}")
    extra = rows.keys() - INTERFACE_PATHS
    if extra:
        raise AssertionError(f"Approved interface manifest contains unexpected paths {sorted(extra)}")
    return rows


def assert_locked_row(relative_path: str, data: bytes, expected_sha256: str, expected_bytes: str) -> None:
    key = relative_path.replace("\\", "/")
    digest = hashlib.sha256(data).hexdigest()
    size = len(data)
    if key in INTERFACE_PATHS:
        expected_digest, expected_size = approved_interface_hashes()[key]
        assert digest == expected_digest, key
        assert size == expected_size, key
        return
    assert digest == expected_sha256, relative_path
    assert size == int(expected_bytes)
