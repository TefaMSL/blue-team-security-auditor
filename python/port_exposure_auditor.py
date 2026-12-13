#!/usr/bin/env python3
"""
port_exposure_auditor.py — Authorized Host TCP Port Policy Compliance Checker.

Compares observed listening/open TCP ports on an authorized host against an
expected allowlist policy and flags unexpected or high-risk exposed ports
(Telnet 23, SMB 445, RDP 3389, Docker unencrypted API 2375, Redis 6379, etc.).
"""

from __future__ import annotations

import argparse
import json
import socket
import sys

HIGH_RISK_PORTS = {
    21: "FTP",
    23: "Telnet",
    445: "SMB",
    2375: "Docker API (Unencrypted)",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


def evaluate_ports(open_ports: list[int], allowed_ports: set[int]) -> dict:
    unexpected = sorted(p for p in open_ports if p not in allowed_ports)
    high_risk = [{"port": p, "service": HIGH_RISK_PORTS[p]} for p in unexpected if p in HIGH_RISK_PORTS]
    return {
        "open_ports": sorted(open_ports),
        "allowed_ports": sorted(allowed_ports),
        "unexpected_ports": unexpected,
        "high_risk_exposures": high_risk,
        "compliant": len(unexpected) == 0,
    }


def scan_authorized_host(host: str, ports: list[int], timeout: float = 1.0) -> list[int]:
    found = []
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                found.append(port)
        except OSError:
            continue
    return found


def main() -> int:
    p = argparse.ArgumentParser(description="Verify an authorized host against an allowed TCP port policy.")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--allow", default="22,80,443", help="Comma-separated allowed TCP ports")
    p.add_argument("--check", default="21,22,23,80,443,445,2375,3306,3389,6379")
    p.add_argument("--mock", action="store_true", help="Evaluate built-in sample port snapshot offline")
    args = p.parse_args()

    allowed = {int(x.strip()) for x in args.allow.split(",") if x.strip()}
    if args.mock:
        open_ports = [22, 80, 443, 6379]
    else:
        probe_list = [int(x.strip()) for x in args.check.split(",") if x.strip()]
        open_ports = scan_authorized_host(args.host, probe_list)

    report = evaluate_ports(open_ports, allowed)
    print(json.dumps(report, indent=2))
    return 0 if report["compliant"] else 1


if __name__ == "__main__":
    sys.exit(main())
