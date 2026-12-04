import unittest
from sentinelx.engine import analyze_text

class EngineTests(unittest.TestCase):
    def test_brute_force_alert(self):
        lines = "\n".join(
            f"sshd: Failed password for admin from 203.0.113.10 port {5000+i} ssh2"
            for i in range(5)
        )
        alerts = analyze_text(lines)
        self.assertTrue(any(a["rule_id"] == "SX-001" for a in alerts))

    def test_empty_input(self):
        self.assertEqual(analyze_text(""), [])

if __name__ == "__main__":
    unittest.main()
