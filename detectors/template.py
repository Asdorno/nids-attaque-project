"""Copy this template when starting a new detector."""

from common.models import Finding, TrafficEvent
from nids.pipeline import Detector


class ExampleDetector(Detector):
    name = "replace-me"

    def analyze(self, event: TrafficEvent) -> Finding | None:
        # Keep detectors pure: inspect the event and return a finding.
        # Do not block traffic or make network calls here.
        return None

