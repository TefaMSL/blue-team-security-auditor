# MITRE ATT&CK Coverage Matrix

| Auditor Module | Control / Detection | MITRE ATT&CK Technique |
| :--- | :--- | :--- |
| `Audit-ADSecurityBaseline.ps1` | Kerberoastable user SPNs | `T1558.003` Kerberoasting |
| `Audit-ADSecurityBaseline.ps1` | AS-REP Roastable accounts | `T1558.004` AS-REP Roasting |
| `Audit-ADSecurityBaseline.ps1` | Unconstrained Kerberos Delegation | `T1550.003` Pass the Ticket |
| `log_ioc_hunter.py` | SSH Brute-Force burst detection | `T1110.001` Password Guessing |
| `log_ioc_hunter.py` | SQLi / Path Traversal / `.env` probes | `T1190` Exploit Public-Facing App |
| `tls_cert_auditor.py` | Weak TLS / Missing HSTS & CSP | `T1557` Adversary-in-the-Middle |
| `linux_cis_audit.sh` | ASLR, SYN cookies, SSH & `/etc/shadow` | CIS Linux Benchmark Level 1 |
