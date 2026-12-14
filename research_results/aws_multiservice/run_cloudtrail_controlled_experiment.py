"""Entry point for the read-only CloudTrail experiment.

The default path is a dry run. This module does not create a session unless
``main`` is asked to execute and every approval check has passed.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.aws_security.cloudtrail_experiment import main

if __name__ == "__main__":
    raise SystemExit(main())
