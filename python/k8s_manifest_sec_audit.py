#!/usr/bin/env python3
"""
k8s_manifest_sec_audit.py — Defensive Kubernetes Pod/Deployment Security Linter.

Checks Kubernetes workload YAML text for core Pod Security Standards (Restricted):
  - No privileged: true
  - runAsNonRoot: true present
  - readOnlyRootFilesystem: true present
  - allowPrivilegeEscalation: false present
  - capabilities drop ALL present
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

MOCK_HARDENED_K8S = """
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
      containers:
        - name: api
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
"""


def audit_k8s_manifest(text: str) -> dict:
    findings: list[dict] = []

    if re.search(r"^\s*privileged\s*:\s*true\b", text, flags=re.IGNORECASE | re.MULTILINE):
        findings.append({"severity": "CRITICAL", "issue": "Container runs as privileged (privileged: true)"})
    if not re.search(r"^\s*runAsNonRoot\s*:\s*true\b", text, flags=re.IGNORECASE | re.MULTILINE):
        findings.append({"severity": "HIGH", "issue": "Missing securityContext.runAsNonRoot: true"})
    if not re.search(r"^\s*readOnlyRootFilesystem\s*:\s*true\b", text, flags=re.IGNORECASE | re.MULTILINE):
        findings.append({"severity": "MEDIUM", "issue": "Missing securityContext.readOnlyRootFilesystem: true"})
    if not re.search(r"^\s*allowPrivilegeEscalation\s*:\s*false\b", text, flags=re.IGNORECASE | re.MULTILINE):
        findings.append({"severity": "HIGH", "issue": "Missing securityContext.allowPrivilegeEscalation: false"})
    if not re.search(r"drop\s*:\s*\[?\s*['\"]?ALL['\"]?", text, flags=re.IGNORECASE):
        findings.append({"severity": "MEDIUM", "issue": "Container capabilities do not drop ALL"})

    score = max(0, 100 - len(findings) * 20)
    return {
        "score_percent": score,
        "compliant": len(findings) == 0,
        "findings": findings,
    }


def main() -> int:
    p = argparse.ArgumentParser(description="Audit Kubernetes Deployment/Pod YAML for security controls.")
    p.add_argument("--file", type=Path, help="Path to Kubernetes YAML manifest")
    p.add_argument("--mock", action="store_true", help="Run against built-in hardened manifest sample")
    args = p.parse_args()

    text = MOCK_HARDENED_K8S if (args.mock or not args.file) else args.file.read_text(encoding="utf-8", errors="replace")
    report = audit_k8s_manifest(text)
    print(json.dumps(report, indent=2))
    return 0 if report["compliant"] else 1


if __name__ == "__main__":
    sys.exit(main())
