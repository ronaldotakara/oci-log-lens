import unittest
from pathlib import Path

from oci_log_lens.__main__ import load_events
from oci_log_lens.analyzer import (
    analyze_events,
    normalize_event,
    render_dashboard,
    render_markdown,
)

ROOT = Path(__file__).resolve().parents[1]


class AnalyzerTest(unittest.TestCase):
    def setUp(self):
        self.result = analyze_events(load_events(ROOT / "examples" / "sample_logs.jsonl"))

    def test_sample_dashboard_counts(self):
        self.assertEqual(self.result["total"], 31)
        self.assertGreaterEqual(self.result["suspicious"], 8)
        self.assertEqual(self.result["blocked"], 5)
        self.assertEqual(self.result["high_ports"], 2)
        self.assertEqual(self.result["errors"], 1)

    def test_normalizes_oci_like_fields(self):
        event = normalize_event(
            {
                "data": {
                    "clientAdd": "203.0.113.10:49152",
                    "request": "GET /login?next=/admin HTTP/1.1",
                    "lbStatusCode": 403,
                    "backendStatusCode": 403,
                    "userAgent": "Mozilla/5.0",
                }
            }
        )
        self.assertEqual(event["client_ip"], "203.0.113.10")
        self.assertEqual(event["path"], "/login?next=/admin")
        self.assertEqual(event["status"], 403)

    def test_waf_detect_alone_counts_as_suspicious(self):
        result = analyze_events(
            [
                {
                    "source": "waf",
                    "client_ip": "203.0.113.10",
                    "method": "GET",
                    "path": "/login",
                    "status": 200,
                    "action": "DETECT",
                }
            ]
        )
        self.assertEqual(result["suspicious"], 1)

    def test_sampling_note_shows_in_summary_and_dashboard(self):
        note = "Amostra de 1 a cada 10 eventos"
        self.assertIn(note, render_markdown(self.result, note=note))
        self.assertIn(note, render_dashboard(self.result, note=note))
        self.assertNotIn("Amostra", render_markdown(self.result))

    def test_dashboard_is_human_readable(self):
        dashboard = render_dashboard(self.result)
        self.assertIn("IPs que merecem atenção", dashboard)
        self.assertIn("Por que chamou atenção", dashboard)
        self.assertIn("Como decidir", dashboard)


if __name__ == "__main__":
    unittest.main()
