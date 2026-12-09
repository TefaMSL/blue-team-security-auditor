#!/usr/bin/env python3
"""
log_ioc_hunter.py — Fast Defensive Log Threat-Hunting & IOC Correlation Tool.

Scans plain-text web/SSH log files against a JSON Indicator of Compromise (IOC)
feed and built-in attack-signature regexes (SQLi, path traversal, shell injection,
SSH brute-force thresholds). Outputs a structured JSON triage report.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
ATTACK_SIGNATURES = [
    ("SQLI_PROBE", re.compile(r"(?i)(union\s+select|or\s+1=1|information_schema|sleep\(\d+\))")),
    ("PATH_TRAVERSAL", re.compile(r"(?i)(\.\./\.\./|/etc/passwd|win\.ini)")),
    ("ENV_CRED_PROBE", re.compile(r"(?i)(/\.env|/\.git/config|/wp-login\.php)")),
    ("SSH_AUTH_FAIL", re.compile(r"(?i)(Failed password for|Invalid user)")),
]


def hunt_log(log_path: Path, ioc_path: Path | None, brute_threshold: int = 5) -> dict:
    bad_ips: set[str] = set()
    if ioc_path and ioc_path.exists():
        feed = json.loads(ioc_path.read_text(encoding="utf-8"))
        bad_ips = set(feed.get("malicious_ips", []))

    matches: list[dict] = []
    ssh_fail_by_ip: Counter[str] = Counter()

    for lineno, raw in enumerate(log_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        ips = IP_RE.findall(raw)
        for ip in ips:
            if ip in bad_ips:
                matches.append({"line": lineno, "category": "IOC_IP_MATCH", "indicator": ip, "excerpt": raw[:140]})
        for sig_name, rx in ATTACK_SIGNATURES:
            if rx.search(raw):
                matches.append({"line": lineno, "category": sig_name, "indicator": ips[0] if ips else "n/a", "excerpt": raw[:140]})
                if sig_name == "SSH_AUTH_FAIL" and ips:
                    ssh_fail_by_ip[ips[0]] += 1

    brute_force = [
        {"ip": ip, "failed_attempts": cnt}
        for ip, cnt in ssh_fail_by_ip.items()
        if cnt >= brute_threshold
    ]
    return {
        "file": str(log_path),
        "total_hits": len(matches),
        "brute_force_suspects": brute_force,
        "hits": matches,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Hunt IOCs and attack patterns in server logs.")
    p.add_argument("--log", type=Path, required=True, help="Log file to analyze")
    p.add_argument("--iocs", type=Path, help="Optional JSON IOC feed file")
    p.add_argument("--brute-threshold", type=int, default=5)
    args = p.parse_args(argv)

    report = hunt_log(args.log, args.iocs, args.brute_threshold)
    print(json.dumps(report, indent=2))
    return 1 if (report["total_hits"] > 0 or report["brute_force_suspects"]) else 0


if __name__ == "__main__":
    sys.exit(main())
