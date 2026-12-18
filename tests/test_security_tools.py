import unittest
from pathlib import Path

from python.dns_email_sec_audit import evaluate_email_posture
from python.docker_compose_sec_audit import MOCK_HARDENED_COMPOSE, audit_compose_text
from python.k8s_manifest_sec_audit import MOCK_HARDENED_K8S, audit_k8s_manifest
from python.log_ioc_hunter import hunt_log
from python.password_policy_audit import evaluate_policy
from python.port_exposure_auditor import evaluate_ports
from python.ssh_config_auditor import MOCK_SSHD, audit_sshd_config
from python.tls_cert_auditor import evaluate_headers

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class TestBlueTeamAuditor(unittest.TestCase):
    def test_header_evaluation(self):
        res = evaluate_headers({"Strict-Transport-Security": "max-age=31536000", "X-Frame-Options": "DENY"})
        self.assertEqual(res["header_score_percent"], 40.0)
        self.assertIn("content-security-policy", res["missing"])

    def test_log_ioc_hunter(self):
        report = hunt_log(SAMPLES / "sample_access.log", SAMPLES / "ioc_feed.example.json", brute_threshold=3)
        self.assertGreaterEqual(report["total_hits"], 4)
        self.assertEqual(len(report["brute_force_suspects"]), 1)
        self.assertEqual(report["brute_force_suspects"][0]["ip"], "198.51.100.66")

    def test_dns_email_posture(self):
        strong = evaluate_email_posture("example.com", "v=spf1 -all", "v=DMARC1; p=reject; rua=mailto:dmarc@example.com")
        self.assertEqual(strong["status"], "STRONG")
        weak = evaluate_email_posture("example.com", "v=spf1 +all", "v=DMARC1; p=none")
        self.assertEqual(weak["status"], "NEEDS_HARDENING")
        self.assertGreaterEqual(len(weak["issues"]), 2)

    def test_port_exposure_policy(self):
        ok = evaluate_ports([22, 443], {22, 80, 443})
        self.assertTrue(ok["compliant"])
        bad = evaluate_ports([22, 443, 2375, 6379], {22, 443})
        self.assertFalse(bad["compliant"])
        self.assertEqual(len(bad["high_risk_exposures"]), 2)

    def test_password_policy_audit(self):
        good = evaluate_policy({"min_length": 14, "lockout_threshold": 5, "history_count": 24, "reversible_encryption": False, "mfa_enforced_admins": True})
        self.assertTrue(good["compliant"])
        weak = evaluate_policy({"min_length": 8, "lockout_threshold": 0, "history_count": 3, "reversible_encryption": True, "mfa_enforced_admins": False})
        self.assertFalse(weak["compliant"])
        self.assertEqual(len(weak["findings"]), 5)

    def test_sshd_config_audit(self):
        ok = audit_sshd_config(MOCK_SSHD)
        self.assertTrue(ok["compliant"])
        bad = audit_sshd_config("PermitRootLogin yes\nPasswordAuthentication yes\nMaxAuthTries 6\n")
        self.assertFalse(bad["compliant"])
        self.assertGreaterEqual(len(bad["findings"]), 3)

    def test_docker_compose_sec_audit(self):
        ok = audit_compose_text(MOCK_HARDENED_COMPOSE)
        self.assertTrue(ok["compliant"])
        bad = audit_compose_text("services:\n  app:\n    image: nginx:latest\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n")
        self.assertFalse(bad["compliant"])
        self.assertGreaterEqual(len(bad["findings"]), 3)

    def test_k8s_manifest_sec_audit(self):
        ok = audit_k8s_manifest(MOCK_HARDENED_K8S)
        self.assertTrue(ok["compliant"])
        bad = audit_k8s_manifest("kind: Deployment\nspec:\n  containers:\n    - name: web\n      securityContext:\n        privileged: true\n")
        self.assertFalse(bad["compliant"])
        self.assertEqual(len(bad["findings"]), 5)


if __name__ == "__main__":
    unittest.main()
