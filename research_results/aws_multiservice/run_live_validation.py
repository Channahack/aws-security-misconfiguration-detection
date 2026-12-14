"""Operator entry point. Importing this file does not contact AWS."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.aws_security.live_validation import main

if __name__ == "__main__":
    raise SystemExit(main())
