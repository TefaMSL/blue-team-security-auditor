#!/usr/bin/env python3
"""
dns_email_sec_audit.py — Defensive Email Security Posture Evaluator (SPF & DMARC).

Evaluates SPF and DMARC TXT records for spoofing resilience (e.g., hardfail `-all`,
enforced DMARC `p=reject` or `p=quarantine`, and reporting `rua=`).
Supports `--mock` mode for offline testing and CI.
"""

from __future__ import annotations

import argparse
import json
import sys


def evaluate_email_posture(domain: str, spf: str, dmarc: str) -> dict:
    issues: list[str] = []
    if not spf.startswith("v=spf1"):
        issues.append("Missing valid SPF record (v=spf1)")
    elif "+all" in spf or "?all" in spf:
        issues.append("Permissive SPF mechanism (+all or ?all) allows spoofing")

    if not dmarc.startswith("v=DMARC1"):
        issues.append("Missing valid DMARC record (v=DMARC1)")
    else:
        if "p=none" in dmarc:
            issues.append("DMARC policy is monitoring-only (p=none); upgrade to quarantine/reject")
        if "rua=" not in dmarc:
            issues.append("DMARC aggregate reporting (rua=) not configured")

    score = max(0, 100 - len(issues) * 25)
    return {
        "domain": domain,
        "spf": spf,
        "dmarc": dmarc,
        "score_percent": score,
        "status": "STRONG" if not issues else "NEEDS_HARDENING",
        "issues": issues,
    }


def main() -> int:
    p = argparse.ArgumentParser(description="Evaluate SPF and DMARC email security posture.")
    p.add_argument("--domain", default="example.com")
    p.add_argument("--spf", default="v=spf1 include:_spf.example.com -all")
    p.add_argument("--dmarc", default="v=DMARC1; p=reject; rua=mailto:dmarc@example.com; adkim=s; aspf=s")
    p.add_argument("--mock", action="store_true", help="Run built-in example evaluation")
    args = p.parse_args()

    res = evaluate_email_posture(args.domain, args.spf, args.dmarc)
    print(json.dumps(res, indent=2))
    return 0 if res["status"] == "STRONG" else 1


if __name__ == "__main__":
    sys.exit(main())
