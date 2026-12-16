"""Collect responses from bounded, benign requests to a configured lab origin."""

import http.client
import json
import math
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from threading import Event
from urllib.parse import urlencode, urlsplit
from uuid import uuid4

BODY_LIMIT = 256 * 1024
PREVIEW_LIMIT = 512
SEARCHES = ("invoice", "monthly statement", "office supplies")


def lab_origin(value: str) -> tuple[str, str, int | None]:
    url = urlsplit(value)
    if (
        url.scheme not in {"http", "https"}
        or not url.hostname
        or url.username is not None
        or url.password is not None
        or url.path not in {"", "/"}
        or url.query
        or url.fragment
    ):
        raise ValueError("Configure a lab origin such as http://lab.example:80")
    return url.scheme, url.hostname, url.port


def request_row(
    origin: tuple[str, str, int | None],
    run_id: str,
    sequence: int,
    preview: bool,
    on_sent=None,
    *,
    event=None,
) -> dict:
    scheme, host, port = origin
    path = f"/nids-demo-{run_id}-{sequence}"
    target = (
        path + "?" + urlencode({"search": SEARCHES[(sequence - 1) % len(SEARCHES)]})
    )
    method = "POST" if event else "GET"
    if event:
        target = "/"
    connection_type = (
        http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    )
    connection = connection_type(host, port, timeout=3)
    timestamp = datetime.now(timezone.utc).isoformat()
    start = time.monotonic()
    response = {
        "status": None,
        "content_type": None,
        "bytes_read": 0,
        "truncated": False,
        "preview": None,
        "error": None,
    }
    request = {
        "run_id": run_id,
        "source": "live-http",
        "sequence": sequence,
        "timestamp": timestamp,
        "method": method,
        "path": path,
        "target": target,
        "sent": False,
    }
    try:
        headers = {"User-Agent": "University-NIDS-Demo/1.0"}
        if event:
            label, build_document = event
            request.update(scenario="sql", source="synthetic-sql", event_label=label)
            headers["Content-Type"] = "application/json"
            body = json.dumps(build_document(path, timestamp)).encode()
            connection.request(method, target, body=body, headers=headers)
        else:
            connection.request(method, target, headers=headers)
        request["sent"] = True
        if on_sent is not None:
            on_sent({**request, "response": None})
        with connection.getresponse() as incoming:
            response["status"] = incoming.status
            response["content_type"] = incoming.headers.get_content_type()
            deadline = time.monotonic() + 3
            sample = bytearray()
            while response["bytes_read"] <= BODY_LIMIT:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Response body read timed out")
                chunk = incoming.read1(
                    min(8192, BODY_LIMIT + 1 - response["bytes_read"])
                )
                if not chunk:
                    break
                response["bytes_read"] += len(chunk)
                if preview and len(sample) < PREVIEW_LIMIT:
                    sample.extend(chunk[: PREVIEW_LIMIT - len(sample)])
            response["truncated"] = response["bytes_read"] > BODY_LIMIT
            response["bytes_read"] = min(response["bytes_read"], BODY_LIMIT)
            if preview and response["content_type"].startswith("text/"):
                response["preview"] = sample.decode("utf-8", errors="replace")
    except (OSError, http.client.HTTPException) as error:
        response["error"] = str(error) or type(error).__name__
    finally:
        connection.close()
    response["latency_ms"] = round((time.monotonic() - start) * 1000, 1)
    return {**request, "response": response}


def new_live_run(
    target: str,
    count: int,
    interval: float,
    stop: Event,
    *,
    preview: bool = False,
    on_sent=None,
    duration: float | None = None,
    run_id=None,
    events=None,
) -> tuple[str, Iterator[dict]]:
    origin = lab_origin(target)
    if type(count) is not int or not 1 <= count <= 30:
        raise ValueError("Live request count must be between 1 and 30")
    if not math.isfinite(interval) or not 1 <= interval <= 30:
        raise ValueError("Live request interval must be between 1 and 30 seconds")
    run_id = run_id or uuid4().hex

    def rows() -> Iterator[dict]:
        start = time.monotonic()
        for sequence in range(1, count + 1):
            if sequence > 1:
                delay = interval
                if duration is not None:
                    delay = min(delay, max(0, start + duration - time.monotonic()))
                if stop.wait(delay):
                    break
            if stop.is_set():
                break
            if (
                sequence > 1
                and duration is not None
                and time.monotonic() - start >= duration
            ):
                break
            event = events[sequence - 1] if events else None
            yield request_row(origin, run_id, sequence, preview, on_sent, event=event)

    return run_id, rows()
