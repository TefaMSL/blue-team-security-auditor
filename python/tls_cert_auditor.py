#!/usr/bin/env python3
"""
tls_cert_auditor.py — Defensive TLS Certificate & HTTP Security Headers Auditor.

Checks HTTPS endpoints for certificate expiration, TLS version, and essential
security headers (Strict-Transport-Security, Content-Security-Policy,
X-Content-Type-Options, X-Frame-Options, Referrer-Policy).
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import urllib.request
from datetime import datetime, timezone

REQUIRED_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
]


def evaluate_headers(headers: dict[str, str]) -> dict:
    lowered = {k.lower(): v for k, v in headers.items()}
    present = [h for h in REQUIRED_HEADERS if h in lowered]
    missing = [h for h in REQUIRED_HEADERS if h not in lowered]
    score = round((len(present) / len(REQUIRED_HEADERS)) * 100, 1)
    return {"header_score_percent": score, "present": present, "missing": missing}


def inspect_tls(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
            cert = tls_sock.getpeercert()
            proto = tls_sock.version()
    not_after_raw = cert.get("notAfter", "")
    expires = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days_left = (expires - datetime.now(timezone.utc)).days
    return {
        "host": host,
        "tls_version": proto,
        "expires_utc": expires.isoformat(),
        "days_remaining": days_left,
        "cert_status": "CRITICAL" if days_left < 7 else ("WARNING" if days_left < 21 else "OK"),
    }


def audit_url(url: str) -> dict:
    clean = url if url.startswith("https://") else f"https://{url}"
    host = clean.split("://", 1)[1].split("/", 1)[0].split(":")[0]
    tls_info = inspect_tls(host)
    req = urllib.request.Request(clean, method="HEAD", headers={"User-Agent": "blue-team-auditor/1.0"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        hdr_eval = evaluate_headers(dict(resp.headers.items()))
    return {**tls_info, **hdr_eval}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Audit TLS certificates and HTTP security headers.")
    p.add_argument("targets", nargs="*", help="HTTPS URLs or hostnames to audit")
    p.add_argument("--mock", action="store_true", help="Run offline with sample evaluation output")
    args = p.parse_args(argv)

    if args.mock:
        sample = evaluate_headers({
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        })
        result = {"host": "app.example.com", "tls_version": "TLSv1.3", "days_remaining": 64, "cert_status": "OK", **sample}
        print(json.dumps(result, indent=2))
        return 0

    if not args.targets:
        p.error("Provide at least one target URL or use --mock")

    reports = [audit_url(t) for t in args.targets]
    print(json.dumps(reports, indent=2))
    return 1 if any(r["cert_status"] == "CRITICAL" for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
