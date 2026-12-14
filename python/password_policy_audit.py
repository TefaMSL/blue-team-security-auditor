#!/usr/bin/env python3
"""
password_policy_audit.py — Defensive Enterprise Password Policy Compliance Checker.

Evaluates exported AD / IAM password policy JSON against CIS & NIST SP 800-63B
baseline thresholds (min length >= 14, lockout threshold <= 5, history >= 12,
reversible encryption disabled).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def evaluate_policy(policy: dict) -> dict:
    findings: list[str] = []
    if int(policy.get("min_length", 0)) < 14:
        findings.append("Minimum password length is below 14 characters")
    if int(policy.get("lockout_threshold", 0)) == 0 or int(policy.get("lockout_threshold", 99)) > 5:
        findings.append("Account lockout threshold should be between 1 and 5 invalid attempts")
    if int(policy.get("history_count", 0)) < 12:
        findings.append("Password history count is below 12")
    if bool(policy.get("reversible_encryption", False)):
        findings.append("Reversible encryption is enabled (CRITICAL)")
    if not bool(policy.get("mfa_enforced_admins", False)):
        findings.append("MFA is not enforced for administrative accounts")

    score = max(0, 100 - len(findings) * 20)
    return {
        "score_percent": score,
        "compliant": len(findings) == 0,
        "findings": findings,
    }


def main() -> int:
    p = argparse.ArgumentParser(description="Audit enterprise password policy JSON against CIS/NIST baseline.")
    p.add_argument("--policy", type=Path, help="Path to JSON policy file")
    p.add_argument("--mock", action="store_true", help="Evaluate built-in compliant policy example")
    args = p.parse_args()

    if args.mock or not args.policy:
        data = {
            "min_length": 14,
            "lockout_threshold": 5,
            "history_count": 24,
            "reversible_encryption": False,
            "mfa_enforced_admins": True,
        }
    else:
        data = json.loads(args.policy.read_text(encoding="utf-8"))

    res = evaluate_policy(data)
    print(json.dumps(res, indent=2))
    return 0 if res["compliant"] else 1


if __name__ == "__main__":
    sys.exit(main())
