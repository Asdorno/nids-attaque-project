"""Threshold detector for labelled synthetic SSH authentication observations."""

from collections import deque
from datetime import timedelta

from common.models import Finding, TrafficEvent
from nids.pipeline import Detector


class SyntheticSSHDetector(Detector):
    name = "ssh-demo"

    def __init__(self) -> None:
        self.failures: dict[str, deque] = {}

    def analyze(self, event: TrafficEvent) -> Finding | None:
        if event.protocol != "ssh" or event.metadata.get("authentication") != "failure":
            return None
        failures = self.failures.setdefault(event.source_ip, deque())
        cutoff = event.timestamp - timedelta(seconds=30)
        while failures and failures[0] <= cutoff:
            failures.popleft()
        failures.append(event.timestamp)
        if len(failures) == 5:
            return Finding(
                self.name, 4, "suspicious", 1.0, ("five_failures_in_30_seconds",)
            )
        return None
