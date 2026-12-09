# Blue-Team Security Posture & Threat-Hunting Auditor

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![PowerShell](https://img.shields.io/badge/PowerShell-AD%20Security-5391FE?logo=powershell&logoColor=white)
![Bash](https://img.shields.io/badge/Bash-CIS%20Audit-4EAA25?logo=gnubash&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)

A defensive, read-only **Security Auditing & Threat-Hunting Toolkit** for Blue-Team engineers and IT Security Managers covering **Web/TLS hardening, Log IOC Hunting, Active Directory attack-path auditing, and Linux CIS baseline checks**.

```mermaid
flowchart LR
  tls["tls_cert_auditor.py\n(TLS & HTTP Headers)"] --> rep["JSON / CSV / Score Reports"]
  ioc["log_ioc_hunter.py\n(SSH / Web Log IOCs)"] --> rep
  ad["Audit-ADSecurityBaseline.ps1\n(Kerberoasting · AS-REP · DA Sprawl)"] --> rep
  cis["linux_cis_audit.sh\n(CIS Benchmark Score)"] --> rep
```

## Tools Included

| Tool | Stack | What It Audits |
| :--- | :--- | :--- |
| `python/tls_cert_auditor.py` | Python 3 | TLS protocol version, certificate expiry (< 14 days), and HTTP security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`). Supports `--mock` mode. |
| `python/log_ioc_hunter.py` | Python 3 | Scans SSH/Web logs against a JSON IOC feed (`samples/ioc_feed.example.json`), detecting malicious IPs, brute-force bursts, and SQLi/path-traversal probes. |
| `powershell/Audit-ADSecurityBaseline.ps1` | PowerShell | Read-only Active Directory audit for Kerberoastable users, AS-REP Roastable accounts, unconstrained delegation, `PasswordNeverExpires`, and Domain Admins count. |
| `bash/linux_cis_audit.sh` | Bash | Read-only Linux CIS-aligned security posture audit (SSH hardening, ASLR, SYN cookies, UFW/firewalld, `/etc/shadow` permissions) with a 0–100% score. |

## Quick Start

```bash
# Run unit tests
python3 -m unittest discover -s tests -v

# Hunt IOCs in sample auth/web logs
python3 python/log_ioc_hunter.py --log samples/sample_access.log --iocs samples/ioc_feed.example.json

# Audit HTTP security headers & TLS (offline mock mode)
python3 python/tls_cert_auditor.py --mock

# Run Linux CIS read-only audit
sudo ./bash/linux_cis_audit.sh
```

> [!NOTE]
> All tools are strictly **defensive and read-only**. Sample logs and IOC feeds use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## License

[MIT](./LICENSE)
