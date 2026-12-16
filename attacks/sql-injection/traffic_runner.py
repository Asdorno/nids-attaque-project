#!/usr/bin/env python3
"""Run labelled, non-destructive HTTP scenarios for the SQLi lab."""

from __future__ import annotations

import argparse
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

DEFAULT_SCENARIO_FILE = Path(__file__).with_name("scenarios.json")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_scenarios(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as scenario_file:
        document = json.load(scenario_file)

    scenarios = document.get("scenarios")
    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("Scenario file must contain a non-empty 'scenarios' list")

    for scenario in scenarios:
        for field in ("id", "traffic_class", "method", "path"):
            if not scenario.get(field):
                raise ValueError(f"Scenario is missing required field: {field}")
        if not isinstance(scenario.get("params", {}), dict):
            raise ValueError(f"Scenario {scenario['id']} has invalid params")

    return scenarios


def build_url(target: str, scenario: dict[str, Any]) -> str:
    base = target.rstrip("/")
    path = scenario["path"]
    query = urlencode(scenario.get("params", {}))
    return f"{base}/{path.lstrip('/')}" + (f"?{query}" if query else "")


def send_request(
    url: str,
    scenario: dict[str, Any],
    participant: str,
    run_id: str,
    timeout: float,
) -> dict[str, Any]:
    if urlsplit(url).scheme not in {"http", "https"}:
        raise ValueError("The lab target must use HTTP or HTTPS")
    headers = {
        "User-Agent": "University-NIDS-Lab/1.0",
        "X-Lab-Participant": participant,
        "X-Lab-Run-ID": run_id,
        "X-Lab-Case": scenario["traffic_class"],
    }
    request = Request(url, method=scenario["method"].upper(), headers=headers)
    started = time.perf_counter()

    result: dict[str, Any] = {
        "run_id": run_id,
        "participant": participant,
        "scenario_id": scenario["id"],
        "traffic_class": scenario["traffic_class"],
        "expected_classification": scenario.get("expected_classification", "unknown"),
        "generated_at": utc_now(),
        "method": scenario["method"].upper(),
        "url": url,
        "request_headers": headers,
        "status_code": None,
        "response_size": None,
        "elapsed_ms": None,
        "error": None,
    }

    try:
        # The URL scheme is checked above.
        with urlopen(request, timeout=timeout) as response:  # nosec B310
            body = response.read()
            result["status_code"] = response.status
            result["response_size"] = len(body)
    except HTTPError as error:
        body = error.read()
        result["status_code"] = error.code
        result["response_size"] = len(body)
    except (TimeoutError, URLError, OSError) as error:
        result["error"] = str(error)
    finally:
        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 2)

    return result


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target", required=True, help="Lab base URL, e.g. http://203.0.113.10"
    )
    parser.add_argument(
        "--participant", default="unknown", help="Lab participant identifier"
    )
    parser.add_argument("--run-id", default=None, help="Experiment identifier")
    parser.add_argument("--scenario-file", type=Path, default=DEFAULT_SCENARIO_FILE)
    parser.add_argument("--output", type=Path, default=Path("results.jsonl"))
    parser.add_argument(
        "--class", dest="traffic_class", help="Run only one traffic class"
    )
    parser.add_argument("--scenario-id", help="Run only one scenario ID")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument(
        "--dry-run", action="store_true", help="Print requests without sending them"
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    scenarios = load_scenarios(args.scenario_file)
    run_id = args.run_id or f"{args.participant}-{uuid.uuid4()}"

    selected = [
        scenario
        for scenario in scenarios
        if (
            args.traffic_class is None
            or scenario["traffic_class"] == args.traffic_class
        )
        and (args.scenario_id is None or scenario["id"] == args.scenario_id)
    ]

    if not selected:
        raise SystemExit(
            f"No scenarios found for class={args.traffic_class!r}, "
            f"scenario_id={args.scenario_id!r}"
        )

    if not args.dry_run:
        args.output.parent.mkdir(parents=True, exist_ok=True)
    output_file = None if args.dry_run else args.output.open("a", encoding="utf-8")
    try:
        for scenario in selected:
            url = build_url(args.target, scenario)
            repeat = int(scenario.get("repeat", 1))

            for attempt in range(1, repeat + 1):
                if args.dry_run:
                    print(
                        f"DRY RUN [{scenario['traffic_class']}] {scenario['method']} {url}"
                    )
                else:
                    result = send_request(
                        url,
                        scenario,
                        args.participant,
                        run_id,
                        args.timeout,
                    )
                    output_file.write(json.dumps(result) + "\n")
                    output_file.flush()
                    print(
                        f"{scenario['id']} attempt={attempt} "
                        f"status={result['status_code']} "
                        f"elapsed_ms={result['elapsed_ms']}"
                    )

                time.sleep(float(scenario.get("delay_seconds", 1)))
    finally:
        if output_file is not None:
            output_file.close()

    print(f"run_id={run_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
