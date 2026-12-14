"""Operator entry point for the read-only EC2 experiment.

The preparation build prints a dry-run plan and refuses a live session.
It does not launch an instance and it does not call AWS.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.aws_security.ec2_experiment import main

if __name__ == "__main__":
    raise SystemExit(main())
