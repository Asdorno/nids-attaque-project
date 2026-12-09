import unittest
from datetime import datetime, timezone

from common.models import TrafficEvent
from detectors.sqli import SQLiDetector
from nids.pipeline import evaluate


def event(query: dict[str, str]) -> TrafficEvent:
    return TrafficEvent(
        timestamp=datetime.now(timezone.utc),
        source_ip="192.0.2.10",
        destination_ip="192.0.2.20",
        protocol="http",
        method="GET",
        path="/",
        query=query,
    )


class SQLiDetectorTests(unittest.TestCase):
    def setUp(self):
        self.detector = SQLiDetector()

    def test_normal_search_has_no_finding(self):
        self.assertIsNone(self.detector.analyze(event({"search": "invoice"})))

    def test_keyword_with_benign_punctuation_does_not_raise_alert(self):
        searches = (
            "Select a customer's invoice",
            "Select a customer%27s invoice",
            "Select an invoice (monthly)",
        )
        for search in searches:
            with self.subTest(search=search):
                decision = evaluate(event({"search": search}), [self.detector])
                self.assertEqual(decision.action, "allow")
                self.assertEqual(decision.classification, "normal")

    def test_benign_punctuation_stays_below_suspicious_threshold(self):
        finding = self.detector.analyze(
            event({"search": "customer's invoice (monthly)"})
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.classification, "normal")
        self.assertLess(finding.score, 4.0)

    def test_encoded_punctuation_is_recorded_but_not_alone_blocked(self):
        finding = self.detector.analyze(event({"q": "customer%27s%20invoice"}))
        self.assertIsNotNone(finding)
        self.assertIn("encoded_special_character", finding.reasons)
        self.assertEqual(finding.classification, "normal")

    def test_combined_structure_is_suspicious(self):
        finding = self.detector.analyze(
            event({"q": "select account from users--"})
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.classification, "suspicious")
        self.assertIn("sql_keyword", finding.reasons)
        self.assertIn("comment_marker", finding.reasons)
        self.assertIn("keyword_plus_structure", finding.reasons)

    def test_combined_signals_across_parameters_are_suspicious(self):
        decision = evaluate(event({"q": "select", "comment": "--"}), [self.detector])
        self.assertEqual(decision.action, "alert")
        self.assertEqual(decision.classification, "suspicious")
        self.assertIn("keyword_plus_structure", decision.findings[0].reasons)

    def test_pipeline_alerts_but_does_not_block_at_default_alert_threshold(self):
        decision = evaluate(
            event({"q": "select account from users--"}),
            [self.detector],
            alert_threshold=2.0,
        )
        self.assertEqual(decision.action, "alert")
        self.assertEqual(decision.classification, "suspicious")


if __name__ == "__main__":
    unittest.main()

