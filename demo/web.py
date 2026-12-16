"""Serve the NIDS demo console on localhost."""

import argparse
import json
import math
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from itertools import chain
from pathlib import Path
from threading import Event, Lock, Thread
from uuid import uuid4

from demo.intake import SCENARIOS, SQL_TYPES, sql_document
from demo.live import lab_origin, new_live_run


def live_target(value):
    if not isinstance(value, str):
        raise ValueError("Enter a lab IP address or IP:port")
    value = value.strip()
    if "://" not in value:
        try:
            address = ip_address(value)
        except ValueError:
            pass
        else:
            value = f"[{address}]" if address.version == 6 else str(address)
        value = "http://" + value
    _, host, port = lab_origin(value)
    try:
        ip_address(host)
    except ValueError:
        raise ValueError("Enter a lab IP address or IP:port") from None
    if port == 0:
        raise ValueError("Port must be between 1 and 65535")
    return value


class DemoSession:
    def __init__(self, target, intake=None):
        self.target = target
        self.intake = intake
        self.lock = Lock()
        self.stop = Event()
        self.run_id = None
        self.status = "idle"
        self.rows = {}

    def start(self, target, selected, count, duration, categories):
        if (
            not isinstance(selected, list)
            or not selected
            or any(
                not isinstance(name, str) or name not in SCENARIOS for name in selected
            )
        ):
            raise ValueError("Choose at least one scenario")
        if type(count) is not int or not 1 <= count <= 30:
            raise ValueError("Enter a quantity between 1 and 30 per scenario")
        if "sql" in selected:
            if not self.intake:
                raise ValueError("Configure the Logstash intake with --intake-origin")
            if (
                not isinstance(categories, list)
                or not categories
                or any(
                    not isinstance(category, str) or category not in SQL_TYPES
                    for category in categories
                )
            ):
                raise ValueError("Select at least one SQL category")
            categories = list(dict.fromkeys(categories))
            if count < len(categories):
                raise ValueError("Quantity must cover every selected SQL category")
        if duration is not None and (
            type(duration) not in (int, float)
            or not math.isfinite(duration)
            or not 1 <= duration <= 900
        ):
            raise ValueError("Enter a duration between 1 and 900 seconds")
        target = live_target(target) if "http" in selected else None
        with self.lock:
            if self.status == "running":
                raise ValueError("A run is already in progress")
            self.stop = Event()
            self.rows = {}
            self.run_id = uuid4().hex
            runs = []
            interval = max(1, duration / count) if duration else 1
            if target:
                _, rows = new_live_run(
                    target,
                    count,
                    interval,
                    self.stop,
                    preview=True,
                    on_sent=self.record,
                    duration=duration,
                    run_id=self.run_id,
                )
                runs.append(rows)
            if "sql" in selected:
                events = [
                    (SQL_TYPES[category], partial(sql_document, category))
                    for category in (
                        categories[index % len(categories)] for index in range(count)
                    )
                ]
                _, rows = new_live_run(
                    self.intake,
                    count,
                    1,
                    self.stop,
                    preview=True,
                    on_sent=self.record,
                    run_id=self.run_id + "-sql",
                    events=events,
                )
                runs.append(rows)
            self.status = "running"
            Thread(
                target=self.collect, args=(chain.from_iterable(runs),), daemon=True
            ).start()

    def record(self, row):
        with self.lock:
            self.rows[(row.get("scenario", "http"), row["sequence"])] = row

    def collect(self, rows):
        status = "finished"
        try:
            for row in rows:
                self.record(row)
        except Exception:
            status = "failed"
            raise
        finally:
            with self.lock:
                self.status = (
                    "stopped" if self.stop.is_set() and status == "finished" else status
                )

    def snapshot(self):
        with self.lock:
            return {
                "run_id": self.run_id,
                "status": self.status,
                "rows": list(self.rows.values()),
            }


def build_server(port, session):
    assets = Path(__file__).parent

    class Handler(BaseHTTPRequestHandler):
        def reply(self, body, content_type="application/json", status=200):
            if content_type == "application/json":
                body = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy", "frame-ancestors 'none'; script-src 'self'"
            )
            self.end_headers()
            self.wfile.write(body)

        def local_request(self):
            port = self.server.server_port
            hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
            host = self.headers.get("Host")
            return host in hosts and self.headers.get("Origin") in {
                None,
                f"http://{host}",
            }

        def do_GET(self):
            if not self.local_request():
                return self.reply({"error": "Local requests only"}, status=403)
            if self.path == "/":
                return self.reply(
                    (assets / "index.html").read_bytes(), "text/html; charset=utf-8"
                )
            if self.path == "/console.js":
                return self.reply(
                    (assets / "console.js").read_bytes(),
                    "text/javascript; charset=utf-8",
                )
            if self.path == "/api/config":
                return self.reply(
                    {
                        "target": session.target,
                        "intake": session.intake,
                        "scenarios": SCENARIOS,
                        "sql_types": SQL_TYPES,
                    }
                )
            if self.path == "/api/live":
                return self.reply(session.snapshot())
            self.reply({"error": "Unknown route"}, status=404)

        def do_POST(self):
            if not self.local_request():
                return self.reply({"error": "Local requests only"}, status=403)
            try:
                length = int(self.headers.get("Content-Length", 0))
                if (
                    self.headers.get_content_type() != "application/json"
                    or not 1 <= length <= 2048
                ):
                    raise ValueError("Expected a small JSON request")
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    raise ValueError("Expected a JSON object")
                if self.path == "/api/live/stop":
                    with session.lock:
                        session.stop.set()
                    return self.reply(session.snapshot())
                if self.path != "/api/live":
                    return self.reply({"error": "Unknown route"}, status=404)
                session.start(
                    data.get("target"),
                    data.get("scenarios"),
                    data.get("count"),
                    data.get("duration"),
                    data.get("sql_types"),
                )
                self.reply(session.snapshot())
            except (TypeError, ValueError, OverflowError) as error:
                self.reply({"error": str(error)}, status=400)

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab-origin")
    parser.add_argument(
        "--intake-origin", help="Loopback Logstash endpoint forwarded over SSH"
    )
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if args.lab_origin:
        try:
            live_target(args.lab_origin)
        except ValueError as error:
            parser.error(str(error))
    intake = None
    if args.intake_origin:
        try:
            intake = live_target(args.intake_origin)
            if not ip_address(lab_origin(intake)[1]).is_loopback:
                raise ValueError(
                    "Use a loopback address for the forwarded Logstash intake"
                )
        except ValueError as error:
            parser.error(str(error))
    session = DemoSession(args.lab_origin, intake)
    with build_server(args.port, session) as server:
        print(f"NIDS demo console: http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            session.stop.set()


if __name__ == "__main__":
    main()
