"""Entry point for the read-only IAM controlled experiment.

The default invocation is a dry run. It does not construct an AWS session.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.aws_security.iam_experiment import main

if __name__ == "__main__":
    raise SystemExit(main())
