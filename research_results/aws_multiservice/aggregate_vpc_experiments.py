"""Aggregate completed VPC experiments.

This script does not call AWS. Invalid and unexecuted rows are reported
separately and are left out of the binary rates.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.aws_security.vpc_experiment import aggregate_experiments, load_json


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Summarise completed controlled VPC experiments.")
    parser.add_argument("--ground-truth", required=True)
    parser.add_argument("--runs-dir", required=True)
    parser.add_argument("--output", default="")
    args = parser.parse_args(argv)
    report = aggregate_experiments(Path(args.runs_dir), load_json(Path(args.ground_truth)))
    print(f"Metrics calculated: {report['metrics_calculated']}")
    print(report["repeated_observation_note"])
    if report["metrics_calculated"] is not True:
        print("Final classification metrics were not calculated. No valid completed experiment is available.")
    if args.output:
        destination = Path(args.output)
        destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Aggregation status written to {destination.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
