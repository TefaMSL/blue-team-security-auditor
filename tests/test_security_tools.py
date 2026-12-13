import unittest
from pathlib import Path

from python.dns_email_sec_audit import evaluate_email_posture
from python.log_ioc_hunter import hunt_log
from python.port_exposure_auditor import evaluate_ports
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


if __name__ == "__main__":
    unittest.main()
