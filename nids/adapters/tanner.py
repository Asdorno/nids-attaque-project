#!/usr/bin/env python3
"""Translate Tanner JSONL records into shared TrafficEvent objects."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlsplit

from common.models import TrafficEvent


def read_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8") as input_file:
        for line_number, line in enumerate(input_file, start=1):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON on line {line_number}: {error}"
                ) from error
            if not isinstance(value, dict):
                raise ValueError(f"Expected an object on line {line_number}")
            yield value


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str):
        return datetime.now(timezone.utc)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _headers(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(key).lower(): str(item) for key, item in value.items()}


def _host_parts(headers: dict[str, str]) -> tuple[str | None, int | None]:
    host = headers.get("host", "")
    parsed = urlsplit(f"//{host}")
    return parsed.hostname, parsed.port


def to_event(record: dict[str, Any]) -> TrafficEvent:
    """Translate one Tanner record without using lab labels as evidence."""

    headers = _headers(record.get("headers"))
    path = str(record.get("path", "/"))
    parsed = urlsplit(path)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    peer = record.get("peer") if isinstance(record.get("peer"), dict) else {}
    destination_ip, destination_port = _host_parts(headers)

    return TrafficEvent(
        timestamp=_timestamp(record.get("timestamp")),
        source_ip=str(peer.get("ip", "unknown")),
        destination_ip=destination_ip,
        source_port=int(peer["port"]) if peer.get("port") is not None else None,
        destination_port=destination_port,
        protocol="http",
        method=str(record.get("method", "")).upper() or None,
        path=parsed.path or "/",
        query=query,
        headers=headers,
        metadata={
            "tanner_status": record.get("status"),
            "tanner_uuid": record.get("uuid"),
            "tanner_session_uuid": record.get("cookies", {}).get("sess_uuid")
            if isinstance(record.get("cookies"), dict)
            else None,
            "tanner_record": record,
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Tanner JSONL report")
    parser.add_argument(
        "--output", type=Path, required=True, help="Normalized JSONL output"
    )
    args = parser.parse_args()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as output_file:
        for record in read_jsonl(args.input):
            event = to_event(record)
            output_file.write(
                json.dumps(
                    {
                        "timestamp": event.timestamp.isoformat(),
                        "source_ip": event.source_ip,
                        "destination_ip": event.destination_ip,
                        "source_port": event.source_port,
                        "destination_port": event.destination_port,
                        "protocol": event.protocol,
                        "method": event.method,
                        "path": event.path,
                        "query": event.query,
                        "headers": event.headers,
                        "metadata": event.metadata,
                    }
                )
                + "\n"
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
