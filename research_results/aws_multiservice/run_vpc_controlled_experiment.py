"""Run one controlled VPC security-group experiment.

This script does not change AWS resources. A live read requires the checked
scope to be approved, the confirmation phrase, and a caller-supplied account id.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.aws_security.vpc_experiment import main


if __name__ == "__main__":
    raise SystemExit(main())
