import unittest
from datetime import datetime, timezone

from common.models import Finding, TrafficEvent
from nids.pipeline import evaluate


class NoopDetector:
    name = "noop"

    def analyze(self, event):
        return None


class HighScoreDetector:
    name = "high-score"

    def analyze(self, event):
        return Finding(
            detector=self.name,
            score=100.0,
            classification="suspicious",
            confidence=1.0,
        )


class PipelineContractTests(unittest.TestCase):
    def test_normal_event_is_allowed_when_no_detector_finds_anything(self):
        event = TrafficEvent(
            timestamp=datetime.now(timezone.utc),
            source_ip="192.0.2.10",
            protocol="http",
        )
        decision = evaluate(event, [NoopDetector()])
        self.assertEqual(decision.action, "allow")
        self.assertEqual(decision.classification, "normal")
        self.assertEqual(decision.score, 0.0)

    def test_high_score_can_only_produce_alert(self):
        event = TrafficEvent(
            timestamp=datetime.now(timezone.utc),
            source_ip="192.0.2.10",
            protocol="http",
        )
        decision = evaluate(event, [HighScoreDetector()])
        self.assertEqual(decision.action, "alert")
        self.assertNotEqual(decision.action, "block")


if __name__ == "__main__":
    unittest.main()

