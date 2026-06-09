"""Warden-AI rule registry — all built-in security and quality audit rules."""

from warden_ai.rules.security import SECURITY_RULES
from warden_ai.rules.quality import QUALITY_RULES

# Master registry of all rules
RULE_REGISTRY = SECURITY_RULES + QUALITY_RULES

__all__ = ["RULE_REGISTRY"]
