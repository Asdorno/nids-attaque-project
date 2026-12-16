"""Explainable SQL injection heuristic for normalized HTTP events.

This detector is intentionally alert-only. It does not send requests, block
clients, or claim that a database query was executed. It scores structural
signals in a normalized HTTP event so the team can calibrate false positives
before connecting an enforcement layer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

from common.models import Finding, TrafficEvent
from nids.pipeline import Detector

SQL_KEYWORD_RE = re.compile(
    r"\b(?:select|union|where|insert|update|delete|drop|from|having)\b",
    re.IGNORECASE,
)
COMMENT_MARKER_RE = re.compile(r"(?:--|/\*|\*/|#)")
BOOLEAN_WITH_QUOTE_RE = re.compile(
    r"(?:['\"])\s*(?:or|and)\s+",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RuleMatch:
    rule_id: str
    weight: float


def _decode_once(value: str) -> tuple[str, bool]:
    decoded = unquote(value)
    return decoded, decoded != value


def _request_values(event: TrafficEvent) -> list[tuple[str, str]]:
    """Return field names and values without trusting lab-only headers."""

    values: list[tuple[str, str]] = []
    if event.path:
        values.append(("path", event.path))
    values.extend((f"query:{key}", value) for key, value in event.query.items())
    if event.body:
        values.append(("body", event.body))
    return values


def _matches(value: str) -> list[RuleMatch]:
    decoded, was_encoded = _decode_once(value)
    matches: list[RuleMatch] = []

    if was_encoded and re.search(r"['\"()#]", decoded):
        matches.append(RuleMatch("encoded_special_character", 1.0))

    if SQL_KEYWORD_RE.search(decoded):
        matches.append(RuleMatch("sql_keyword", 1.0))

    if COMMENT_MARKER_RE.search(decoded):
        matches.append(RuleMatch("comment_marker", 1.0))

    if re.search(r"['\"()]", decoded):
        matches.append(RuleMatch("unexpected_query_punctuation", 1.0))

    if BOOLEAN_WITH_QUOTE_RE.search(decoded):
        matches.append(RuleMatch("boolean_operator_after_quote", 2.0))

    return matches


class SQLiDetector(Detector):
    """Score request structure and return an explainable finding."""

    name = "sqli"

    def __init__(self, suspicious_threshold: float = 4.0) -> None:
        self.suspicious_threshold = suspicious_threshold

    def analyze(self, event: TrafficEvent) -> Finding | None:
        matched_rules: dict[str, float] = {}
        matched_fields: dict[str, list[str]] = {}

        for field_name, value in _request_values(event):
            for match in _matches(value):
                matched_rules[match.rule_id] = max(
                    matched_rules.get(match.rule_id, 0.0), match.weight
                )
                matched_fields.setdefault(match.rule_id, []).append(field_name)

        if not matched_rules:
            return None

        if "sql_keyword" in matched_rules and "comment_marker" in matched_rules:
            matched_rules["keyword_plus_structure"] = 2.0

        score = sum(matched_rules.values())
        # Weak signals remain visible in findings and stay below the default
        # pipeline alert threshold even when several appear together.
        if (
            not {"keyword_plus_structure", "boolean_operator_after_quote"}
            & matched_rules.keys()
        ):
            score = min(score, 1.0)

        classification = (
            "suspicious" if score >= self.suspicious_threshold else "normal"
        )
        confidence = min(0.99, 0.5 + (0.1 * score))

        return Finding(
            detector=self.name,
            score=score,
            classification=classification,
            confidence=confidence,
            reasons=tuple(sorted(matched_rules)),
            metadata={"matched_fields": matched_fields},
        )
