import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

if sys.platform == "win32":
    stub = types.ModuleType("fcntl")
    stub.LOCK_EX = stub.LOCK_SH = stub.LOCK_UN = stub.LOCK_NB = 0
    stub.fcntl = stub.flock = stub.lockf = lambda *args, **kwargs: None
    sys.modules.setdefault("fcntl", stub)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "extensions"))
import dns_tls_guard  # noqa: E402


def eve(**item):
    return json.dumps(item) + "\n"


class SniEventsTest(unittest.TestCase):
    def test_missing_file(self):
        state = dns_tls_guard.sni_events(
            Path(tempfile.gettempdir()) / "missing-eve-for-test.json"
        )
        self.assertFalse(state["available"])
        self.assertEqual(state["events"], [])
        self.assertEqual(state["summary"], [])

    def test_parses_and_aggregates(self):
        rows = [
            eve(
                event_type="tls",
                timestamp="2026-12-22T10:00:00",
                src_ip="192.0.2.10",
                dest_ip="198.51.100.1",
                tls={"sni": "Example.COM"},
            ),
            eve(
                event_type="tls",
                src_ip="192.0.2.10",
                dest_ip="198.51.100.2",
                tls={"sni": "example.com"},
            ),
            eve(
                event_type="tls",
                src_ip="192.0.2.11",
                dest_ip="198.51.100.3",
                tls={"sni": "mail.example.net"},
            ),
            eve(event_type="dns", src_ip="192.0.2.10"),
            eve(event_type="tls", src_ip="192.0.2.10", tls={"sni": "bad host"}),
            eve(event_type="tls", src_ip="192.0.2.10", tls={}),
            "not json\n",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "eve.json"
            path.write_text("".join(rows), encoding="utf-8")
            state = dns_tls_guard.sni_events(path)
        self.assertTrue(state["available"])
        self.assertEqual(
            [e["sni_visible"] for e in state["events"]],
            ["example.com", "example.com", "mail.example.net"],
        )
        self.assertEqual(
            state["summary"],
            [
                {
                    "source": "192.0.2.10",
                    "count": 2,
                    "snis": [{"sni": "example.com", "count": 2}],
                },
                {
                    "source": "192.0.2.11",
                    "count": 1,
                    "snis": [{"sni": "mail.example.net", "count": 1}],
                },
            ],
        )

    def test_iptm_alerts(self):
        rows = [
            eve(
                event_type="alert",
                timestamp="2026-12-22T11:00:00",
                src_ip="192.0.2.20",
                dest_ip="198.51.100.9",
                alert={
                    "signature": "IPTM SNI 1",
                    "metadata": [
                        {"key": "iptm_role", "value": "sni_block"},
                        {"key": "iptm_domain", "value": "example.org"},
                    ],
                },
            ),
            eve(
                event_type="alert",
                src_ip="192.0.2.20",
                alert={
                    "signature": "IPTM JA3 1",
                    "metadata": {"iptm_role": "ja3_alert", "iptm_ja3": "a" * 32},
                },
            ),
            eve(
                event_type="alert",
                src_ip="192.0.2.20",
                alert={
                    "signature": "IPTM SNI 1",
                    "metadata": [{"key": "iptm_role", "value": "sni_block"}],
                },
            ),
            eve(
                event_type="alert",
                src_ip="192.0.2.20",
                alert={
                    "signature": "Other rule",
                    "metadata": [{"key": "iptm_role", "value": "other"}],
                },
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "eve.json"
            path.write_text("".join(rows), encoding="utf-8")
            state = dns_tls_guard.sni_events(path)
        self.assertEqual(
            [a["role"] for a in state["alerts"]],
            ["sni_block", "ja3_alert", "sni_block"],
        )
        self.assertEqual(state["alerts"][0]["target"], "example.org")
        self.assertEqual(
            state["alert_summary"],
            [
                {"source": "192.0.2.20", "signature": "IPTM SNI 1", "count": 2},
                {"source": "192.0.2.20", "signature": "IPTM JA3 1", "count": 1},
            ],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
