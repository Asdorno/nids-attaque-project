import unittest
from datetime import datetime, timezone

from common.models import TrafficEvent
from nids.pipeline import evaluate


class NoopDetector:
    name = "noop"

    def analyze(self, event):
        return None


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


if __name__ == "__main__":
    unittest.main()

