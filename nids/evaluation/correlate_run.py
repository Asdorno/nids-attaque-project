#!/usr/bin/env python3
"""Correlate local generator results with Tanner JSONL events."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterable


def read_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8") as input_file:
        for line_number, line in enumerate(input_file, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON on line {line_number} of {path}: {error}"
                ) from error
            if not isinstance(event, dict):
                raise ValueError(f"Expected an object on line {line_number} of {path}")
            yield event


def normalized_headers(event: dict[str, Any]) -> dict[str, str]:
    headers = event.get("headers", {})
    if not isinstance(headers, dict):
        return {}
    return {str(key).lower(): str(value) for key, value in headers.items()}


def tanner_session_uuid(event: dict[str, Any]) -> str | None:
    response_msg = event.get("response_msg", {})
    if not isinstance(response_msg, dict):
        return None
    response = response_msg.get("response", {})
    if not isinstance(response, dict):
        return None
    message = response.get("message", {})
    if not isinstance(message, dict):
        return None
    value = message.get("sess_uuid")
    return str(value) if value is not None else None


def tanner_detection(event: dict[str, Any]) -> str | None:
    response_msg = event.get("response_msg", {})
    if not isinstance(response_msg, dict):
        return None
    response = response_msg.get("response", {})
    if not isinstance(response, dict):
        return None
    message = response.get("message", {})
    if not isinstance(message, dict):
        return None
    detection = message.get("detection", {})
    if not isinstance(detection, dict):
        return None
    value = detection.get("name")
    return str(value) if value is not None else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--results", type=Path, required=True, help="Local runner JSONL file"
    )
    parser.add_argument(
        "--tanner-report", type=Path, required=True, help="Copied Tanner JSONL report"
    )
    parser.add_argument("--run-id", required=True, help="Run ID to correlate")
    args = parser.parse_args()

    local_events = [
        event
        for event in read_jsonl(args.results)
        if event.get("run_id") == args.run_id
    ]
    if not local_events:
        raise SystemExit(f"No local events found for run_id={args.run_id}")

    tanner_events = []
    for event in read_jsonl(args.tanner_report):
        headers = normalized_headers(event)
        if headers.get("x-lab-run-id") == args.run_id:
            tanner_events.append(event)

    local_by_case = Counter(
        event.get("traffic_class", "unknown") for event in local_events
    )
    tanner_detections = Counter(
        tanner_detection(event) or "unknown" for event in tanner_events
    )

    print(f"run_id: {args.run_id}")
    print(f"local requests: {len(local_events)}")
    print(f"Tanner events: {len(tanner_events)}")
    print(f"missing Tanner events: {len(local_events) - len(tanner_events)}")
    print(f"local classes: {dict(local_by_case)}")
    print(f"Tanner detections: {dict(tanner_detections)}")

    print("\nTanner event details:")
    for event in tanner_events:
        print(
            json.dumps(
                {
                    "timestamp": event.get("timestamp"),
                    "method": event.get("method"),
                    "path": event.get("path"),
                    "status": event.get("status"),
                    "peer": event.get("peer"),
                    "sensor_uuid": event.get("uuid"),
                    "session_uuid": tanner_session_uuid(event),
                    "detection": tanner_detection(event),
                },
                sort_keys=True,
            )
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
