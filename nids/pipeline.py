"""Minimal detector orchestration skeleton.

This module intentionally has no network capture or blocking side effects.
Those concerns belong to adapters and the future enforcement layer.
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
    block_threshold: float = 5.0,
) -> Decision:
    """Combine detector findings without performing enforcement."""

    findings = tuple(
        finding
        for detector in detectors
        if (finding := detector.analyze(event)) is not None
    )
    score = max((finding.score for finding in findings), default=0.0)

    if score >= block_threshold:
        action = "block"
        classification = "suspicious"
    elif score >= alert_threshold:
        action = "alert"
        classification = "suspicious"
    else:
        action = "allow"
        classification = "normal"

    return Decision(action, score, classification, findings)

