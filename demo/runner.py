"""Replay labelled observations locally through the shared NIDS pipeline."""

import argparse
import json
import math
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from common.models import TrafficEvent
from nids.pipeline import evaluate
from nids.registry import new_detectors


def load_scenarios() -> dict:
    return json.loads(
        Path(__file__).with_name("scenarios.json").read_text(encoding="utf-8")
    )


def replay(scenario: dict, count: int, interval: float, *, stop=None) -> dict:
    if not 1 <= count <= 100:
        raise ValueError("Event count must be between 1 and 100")
    if not math.isfinite(interval) or not 0 <= interval <= 60:
        raise ValueError("Event interval must be between 0 and 60 seconds")
    detectors = new_detectors(scenario["detectors"])
    start = datetime.now(timezone.utc)
    fixtures = scenario["events"]
    alert_index = scenario.get("expected_alert_index")
    window = scenario.get("expectation_window_seconds", 0)
    rows = []
    for index in range(count):
        if stop is not None and stop.is_set():
            break
        fixture = fixtures[index % len(fixtures)]
        timestamp = start + timedelta(seconds=index * interval)
        event = TrafficEvent(
            timestamp=timestamp,
            source_ip="192.0.2.10",
            destination_ip="192.0.2.20",
            protocol=scenario["protocol"],
            method="GET" if scenario["protocol"] == "http" else None,
            path="/" if scenario["protocol"] == "http" else None,
            query=fixture.get("query", {}),
            metadata=fixture.get("metadata", {}),
        )
        expected = fixture["expected"]
        if index + 1 == alert_index and index * interval < window:
            expected = "alert"
        rows.append(
            {
                "sequence": index + 1,
                "timestamp": timestamp.isoformat(),
                "fixture_label": fixture.get("label"),
                "expected": expected,
                "decision": asdict(evaluate(event, detectors)),
                "response": None,
            }
        )
    return {"run_id": uuid4().hex, "source": scenario["source"], "rows": rows}


def main() -> None:
    scenarios = load_scenarios()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=scenarios)
    parser.add_argument("--count", type=int)
    parser.add_argument("--interval", type=float, default=1)
    args = parser.parse_args()
    scenario = scenarios[args.scenario]
    count = scenario["default_count"] if args.count is None else args.count
    try:
        result = replay(scenario, count, args.interval)
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
