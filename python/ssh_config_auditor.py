#!/usr/bin/env python3
"""
ssh_config_auditor.py — Defensive OpenSSH `sshd_config` Compliance Auditor.

Parses an OpenSSH server configuration file (or built-in sample with `--mock`)
and checks CIS-aligned hardening directives:
  - PermitRootLogin no
  - PasswordAuthentication no
  - PermitEmptyPasswords no
  - X11Forwarding no
  - MaxAuthTries <= 4
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

MOCK_SSHD = """
Port 22
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 3
ClientAliveInterval 300
"""


def parse_directives(text: str) -> dict[str, str]:
    directives: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = re.split(r"\s+", line, maxsplit=1)
        if len(parts) == 2:
            directives[parts[0].lower()] = parts[1].strip().lower()
    return directives


def audit_sshd_config(text: str) -> dict:
    cfg = parse_directives(text)
    findings: list[str] = []

    if cfg.get("permitrootlogin") != "no":
        findings.append("PermitRootLogin is not set to 'no'")
    if cfg.get("passwordauthentication") != "no":
        findings.append("PasswordAuthentication is not set to 'no'")
    if cfg.get("permitemptypasswords") != "no":
        findings.append("PermitEmptyPasswords is not set to 'no'")
    if cfg.get("x11forwarding") != "no":
        findings.append("X11Forwarding is not set to 'no'")

    max_tries = int(cfg.get("maxauthtries", "6")) if cfg.get("maxauthtries", "6").isdigit() else 6
    if max_tries > 4:
        findings.append(f"MaxAuthTries ({max_tries}) exceeds recommended limit of 4")

    score = max(0, 100 - len(findings) * 20)
    return {
        "score_percent": score,
        "compliant": len(findings) == 0,
        "findings": findings,
    }


def main() -> int:
    p = argparse.ArgumentParser(description="Audit OpenSSH sshd_config for CIS hardening compliance.")
    p.add_argument("--config", type=Path, help="Path to sshd_config file")
    p.add_argument("--mock", action="store_true", help="Run against built-in hardened sample")
    args = p.parse_args()

    text = MOCK_SSHD if (args.mock or not args.config) else args.config.read_text(encoding="utf-8", errors="replace")
    report = audit_sshd_config(text)
    print(json.dumps(report, indent=2))
    return 0 if report["compliant"] else 1


if __name__ == "__main__":
    sys.exit(main())
