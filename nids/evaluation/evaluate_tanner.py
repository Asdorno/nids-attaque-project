#!/usr/bin/env python3
"""Evaluate the SQLi detector against Tanner JSONL records."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from detectors.sql import SQLiDetector
from nids.adapters.tanner import read_jsonl, to_event
from nids.pipeline import evaluate


def expected_by_request(path: Path, run_id: str | None) -> dict[str, str]:
    """Load experiment labels without exposing them to the detector."""

    if not path:
        return {}

    labels: dict[str, str] = {}
    for result in read_jsonl(path):
        if run_id and result.get("run_id") != run_id:
            continue
        if result.get("status_code") is None:
            continue
        parsed = urlsplit(str(result.get("url", "")))
        request_path = parsed.path or "/"
        if parsed.query:
            request_path += f"?{parsed.query}"
        labels[request_path] = str(result.get("expected_classification", "unknown"))
    return labels


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tanner-report", type=Path, required=True)
    parser.add_argument(
        "--results",
        type=Path,
        help="Optional local generator JSONL for evaluation labels",
    )
    parser.add_argument("--run-id", help="Only evaluate records with this lab run ID")
    args = parser.parse_args()

    detector = SQLiDetector()
    labels = expected_by_request(args.results, args.run_id) if args.results else {}
    decisions = []
    for record in read_jsonl(args.tanner_report):
        headers = {str(k).lower(): str(v) for k, v in record.get("headers", {}).items()}
        if args.run_id and headers.get("x-lab-run-id") != args.run_id:
            continue
        event = to_event(record)
        decision = evaluate(event, [detector])
        decisions.append((record, decision, labels.get(str(record.get("path", "")))))

    if not decisions:
        raise SystemExit("No matching Tanner records found")

    counts = Counter(decision.action for _, decision, _ in decisions)
    print(f"records evaluated: {len(decisions)}")
    print(f"actions: {dict(counts)}")

    labelled = [item for item in decisions if item[2] is not None]
    if labelled:
        confusion = Counter(
            (expected, decision.classification) for _, decision, expected in labelled
        )
        correct = sum(
            expected == decision.classification for _, decision, expected in labelled
        )
        print(f"labelled records: {len(labelled)}")
        print(f"correct classifications: {correct}/{len(labelled)}")
        print(f"confusion: {dict(confusion)}")
    print("\nper-request results:")
    for record, decision, expected in decisions:
        print(
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "path": record.get("path"),
                    "action": decision.action,
                    "score": decision.score,
                    "classification": decision.classification,
                    "expected_classification": expected,
                    "reasons": [
                        reason
                        for finding in decision.findings
                        for reason in finding.reasons
                    ],
                },
                sort_keys=True,
            )
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
