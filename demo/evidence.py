"""Match live demo requests with decisions in the Scapy JSONL log."""

import json
from pathlib import Path


def decisions_for_paths(log: Path, paths: set[str]) -> dict[str, dict]:
    """Return matching GET decisions from the most recent 2 MiB of the log."""
    if not paths:
        return {}
    with log.open("rb") as stream:
        end = stream.seek(0, 2)
        start = max(0, end - 2 * 1024 * 1024)
        stream.seek(start)
        data = stream.read(end - start)
    lines = data.split(b"\n")
    # The first line can start mid-record, and the final one may still be written.
    matches = {}
    for line in lines[bool(start) : -1]:
        try:
            row = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if not isinstance(row, dict):
            continue
        event = row.get("event")
        if not isinstance(event, dict) or event.get("method") != "GET":
            continue
        path = event.get("path")
        if (
            isinstance(path, str)
            and path in paths
            and row.get("action") in ("allow", "alert")
        ):
            matches[path] = {
                key: row.get(key)
                for key in ("action", "score", "classification", "findings")
            }
    return matches
