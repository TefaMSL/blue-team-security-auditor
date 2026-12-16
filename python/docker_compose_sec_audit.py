#!/usr/bin/env python3
"""
docker_compose_sec_audit.py — Defensive Docker Compose Security Linter.

Scans a docker-compose.yml text for common container security misconfigurations:
  - privileged: true
  - network_mode: host
  - Docker socket bind mount (/var/run/docker.sock)
  - Missing no-new-privileges security_opt
  - Unpinned ':latest' image tags
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

MOCK_HARDENED_COMPOSE = """
services:
  api:
    image: ghcr.io/tefamsl/ci-cd-docker-k8s-lab:1.0.0
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
"""


def audit_compose_text(text: str) -> dict:
    findings: list[dict] = []

    if re.search(r"^\s*privileged\s*:\s*true\b", text, flags=re.IGNORECASE | re.MULTILINE):
        findings.append({"severity": "CRITICAL", "issue": "Container runs in privileged mode (privileged: true)"})
    if re.search(r"^\s*network_mode\s*:\s*['\"]?host['\"]?\b", text, flags=re.IGNORECASE | re.MULTILINE):
        findings.append({"severity": "HIGH", "issue": "Container uses host network namespace (network_mode: host)"})
    if "/var/run/docker.sock" in text:
        findings.append({"severity": "CRITICAL", "issue": "Docker daemon socket (/var/run/docker.sock) is mounted"})
    if "no-new-privileges:true" not in text:
        findings.append({"severity": "MEDIUM", "issue": "Missing security_opt: no-new-privileges:true"})
    if re.search(r"^\s*image\s*:\s*\S+:latest\b", text, flags=re.IGNORECASE | re.MULTILINE):
        findings.append({"severity": "LOW", "issue": "Unpinned ':latest' container image tag detected"})

    score = max(0, 100 - len(findings) * 20)
    return {
        "score_percent": score,
        "compliant": len(findings) == 0,
        "findings": findings,
    }


def main() -> int:
    p = argparse.ArgumentParser(description="Audit docker-compose.yml for container security misconfigurations.")
    p.add_argument("--file", type=Path, help="Path to docker-compose.yml")
    p.add_argument("--mock", action="store_true", help="Run against built-in hardened compose sample")
    args = p.parse_args()

    text = MOCK_HARDENED_COMPOSE if (args.mock or not args.file) else args.file.read_text(encoding="utf-8", errors="replace")
    report = audit_compose_text(text)
    print(json.dumps(report, indent=2))
    return 0 if report["compliant"] else 1


if __name__ == "__main__":
    sys.exit(main())
