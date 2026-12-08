"""Minimal detector orchestration skeleton.

This module intentionally has no network capture or blocking side effects.
The project is alert-only.
"""

from __future__ import annotations

from collections.abc import Iterable

from common.models import Decision, Finding, TrafficEvent


class Detector:
    """Interface every detector should implement."""

    name = "unnamed"

    def analyze(self, event: TrafficEvent) -> Finding | None:
        raise NotImplementedError


def evaluate(
    event: TrafficEvent,
    detectors: Iterable[Detector],
    *,
    alert_threshold: float = 2.0,
) -> Decision:
    """Combine detector findings into an alert-only decision."""

    findings = tuple(
        finding
        for detector in detectors
        if (finding := detector.analyze(event)) is not None
    )
    score = max((finding.score for finding in findings), default=0.0)

    if score >= alert_threshold:
        action = "alert"
        classification = "suspicious"
    else:
        action = "allow"
        classification = "normal"

    return Decision(action, score, classification, findings)

