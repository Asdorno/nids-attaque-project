"""Small, stable data contracts shared by all detector implementations."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class TrafficEvent:
    """A normalized observation presented to every detector.

    Adapters may populate only the fields available for their protocol. The
    detector must tolerate missing optional fields instead of parsing raw logs
    independently.
    """

    timestamp: datetime
    source_ip: str
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str = "unknown"
    method: str | None = None
    path: str | None = None
    query: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Finding:
    """One detector's explanation of an event or event sequence."""

    detector: str
    score: float
    classification: str
    confidence: float
    reasons: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Decision:
    """Central policy result; detectors do not enforce it themselves."""

    action: str
    score: float
    classification: str
    findings: tuple[Finding, ...] = ()

