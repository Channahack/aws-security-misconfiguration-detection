"""Read-only multi-service AWS configuration assessment.

This package is separate from the IAM machine-learning study. Importing it
does not load the saved models, does not call AWS, and does not execute
``src.risk_engine``.
"""

from src.aws_security.rule_engine import RULES, assess, evaluate

__all__ = ["RULES", "assess", "evaluate"]
