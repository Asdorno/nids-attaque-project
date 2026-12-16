#!/usr/bin/env python3
"""Run the SQLi detector on Scapy-captured HTTP requests."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from detectors.sql import SQLiDetector
from nids.adapters.scapy_http import _event_json, capture
from nids.pipeline import evaluate


def send_to_logstash(url: str, result: dict) -> None:
    """Best-effort delivery; local alert logging remains authoritative."""

    event = result["event"]
    # T-Pot already maps the top-level "event" field as text.
    # Use fixed fields so arbitrary request headers and query keys aren't indexed.
    document = {
        "nids_source": result["nids_source"],
        "nids": {
            "action": result["action"],
            "classification": result["classification"],
            "score": result["score"],
            "detectors": [finding["detector"] for finding in result["findings"]],
            "reasons": sorted(
                {
                    reason
                    for finding in result["findings"]
                    for reason in finding["reasons"]
                }
            ),
            "capture_timestamp": event["timestamp"],
            "source_ip": event["source_ip"],
            "destination_ip": event["destination_ip"],
            "destination_port": event["destination_port"],
            "method": event["method"],
            "path": event["path"],
        },
    }
    request = Request(
        url,
        data=json.dumps(document).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        if urlsplit(url).scheme not in {"http", "https"}:
            raise RuntimeError("The Logstash endpoint must use HTTP or HTTPS")
        with urlopen(request, timeout=5) as response:  # nosec B310
            if response.status >= 300:
                raise RuntimeError(f"Logstash returned HTTP {response.status}")
    except (OSError, URLError, RuntimeError) as error:
        print(f"dashboard delivery failed: {error}", file=sys.stderr, flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pcap", type=Path, help="Read an offline PCAP")
    source.add_argument("--interface", help="Capture live traffic on an interface")
    parser.add_argument("--filter", default="tcp port 80")
    parser.add_argument("--count", type=int, default=0)
    parser.add_argument("--timeout", type=int)
    parser.add_argument("--output", type=Path, help="Optional JSONL decision output")
    parser.add_argument(
        "--logstash-url",
        help="Optional Logstash HTTP input URL, e.g. http://127.0.0.1:64305",
    )
    args = parser.parse_args()

    detector = SQLiDetector()
    output_file = args.output.open("a", encoding="utf-8") if args.output else None

    def handle(event) -> None:
        decision = evaluate(event, [detector])
        result = {
            "nids_source": "university-nids",
            "event": _event_json(event),
            "action": decision.action,
            "score": decision.score,
            "classification": decision.classification,
            "findings": [
                {
                    "detector": finding.detector,
                    "score": finding.score,
                    "confidence": finding.confidence,
                    "reasons": finding.reasons,
                }
                for finding in decision.findings
            ],
        }
        line = json.dumps(result)
        print(line, flush=True)
        if output_file:
            output_file.write(line + "\n")
            output_file.flush()
        if args.logstash_url:
            send_to_logstash(args.logstash_url, result)

    try:
        capture(
            handle,
            pcap=args.pcap,
            interface=args.interface,
            bpf_filter=args.filter,
            count=args.count,
            timeout=args.timeout,
        )
    finally:
        if output_file:
            output_file.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
