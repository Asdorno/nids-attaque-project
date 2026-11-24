#!/usr/bin/env python3
"""Run the SQLi detector on Scapy-captured HTTP requests."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from detectors.sqli import SQLiDetector
from nids.adapters.scapy_http import _event_json, capture
from nids.pipeline import evaluate


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pcap", type=Path, help="Read an offline PCAP")
    source.add_argument("--interface", help="Capture live traffic on an interface")
    parser.add_argument("--filter", default="tcp port 80")
    parser.add_argument("--count", type=int, default=0)
    parser.add_argument("--timeout", type=int)
    parser.add_argument("--output", type=Path, help="Optional JSONL decision output")
    args = parser.parse_args()

    detector = SQLiDetector()
    output_file = args.output.open("a", encoding="utf-8") if args.output else None

    def handle(event) -> None:
        decision = evaluate(event, [detector])
        result = {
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

