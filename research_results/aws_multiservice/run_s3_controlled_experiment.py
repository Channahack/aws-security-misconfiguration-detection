"""Operator entry point for one controlled S3 experiment.

Importing this file does not contact AWS. A live call requires --execute,
the confirmation phrase, and an approved scope. This preparation task does
not pass --execute.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.aws_security.s3_experiment import main

if __name__ == "__main__":
    raise SystemExit(main())
