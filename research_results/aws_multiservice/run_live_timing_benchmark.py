"""Operator entry point for the repeated read-only timing benchmark.

Importing this file does not contact AWS. Live calls require --execute and
the confirmation phrase. This preparation task does not pass --execute.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.aws_security.timing_benchmark import main

if __name__ == "__main__":
    raise SystemExit(main())
