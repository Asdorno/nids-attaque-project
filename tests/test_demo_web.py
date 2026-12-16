import json
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event, Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from demo.web import DemoSession, build_server


@contextmanager
def serving(server):
    with server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()


def api(origin, path, data=None, headers=None):
    body = json.dumps(data).encode() if data is not None else None
    request = Request(
        origin + path,
        data=body,
        headers={
            "Content-Type": "application/json",
            **(headers or {}),
        },
    )
    with urlopen(request, timeout=5) as response:
        return json.load(response)


class DemoWebTests(unittest.TestCase):
    def test_validation_and_cross_origin_rejection(self):
        with serving(build_server(0, DemoSession(None))) as origin:
            config = api(origin, "/api/config")
            self.assertEqual(len(config["sql_types"]), 6)
            for data in (
                {"scenarios": [], "count": 2},
                {"scenarios": ["sql"], "count": 2, "sql_types": ["error-based"]},
                {"scenarios": ["http"], "target": "127.0.0.1/path", "count": 2},
                {"scenarios": ["http"], "target": "localhost", "count": 2},
                {
                    "scenarios": ["http"],
                    "target": "127.0.0.1",
                    "count": 2,
                    "duration": 0,
                },
            ):
                with self.subTest(data=data), self.assertRaises(HTTPError) as raised:
                    api(origin, "/api/live", data)
                raised.exception.close()
                self.assertEqual(raised.exception.code, 400)
            with self.assertRaises(HTTPError) as raised:
                api(
                    origin,
                    "/api/live/stop",
                    {},
                    headers={"Origin": "https://example.invalid"},
                )
            raised.exception.close()
            self.assertEqual(raised.exception.code, 403)

    def test_mixed_run_sends_inert_documents_and_reports_responses(self):
        received = Event()
        respond = Event()
        finished = Event()
        documents = []

        class Lab(BaseHTTPRequestHandler):
            def do_GET(self):
                self.reply(404)

            def do_POST(self):
                documents.append(
                    json.loads(
                        self.rfile.read(int(self.headers["Content-Length"])),
                    )
                )
                received.set()
                if respond.wait(3):
                    self.reply(200)

            def reply(self, status):
                body = b"Demo response"
                self.send_response(status)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class Session(DemoSession):
            def collect(self, rows):
                try:
                    super().collect(rows)
                finally:
                    finished.set()

        with serving(ThreadingHTTPServer(("127.0.0.1", 0), Lab)) as lab:
            with serving(build_server(0, Session(None, lab))) as origin:
                try:
                    api(
                        origin,
                        "/api/live",
                        {
                            "target": lab.removeprefix("http://"),
                            "scenarios": ["http", "sql"],
                            "count": 2,
                            "duration": 1,
                            "sql_types": ["error-based", "second-order"],
                        },
                    )
                    self.assertTrue(received.wait(3))
                    pending = api(origin, "/api/live")["rows"][-1]
                    self.assertEqual(pending["method"], "POST")
                    self.assertTrue(pending["sent"])
                    self.assertIsNone(pending["response"])
                finally:
                    respond.set()
                self.assertTrue(finished.wait(5))
                result = api(origin, "/api/live")
        self.assertEqual(result["status"], "finished")
        self.assertEqual(
            [row["response"]["status"] for row in result["rows"]], [404, 200, 200]
        )
        for document, row, category in zip(
            documents, result["rows"][1:], ("error-based", "second-order"), strict=True
        ):
            self.assertEqual(document["nids_source"], "university-nids")
            self.assertTrue(document["nids"]["synthetic"])
            self.assertEqual(document["nids"]["action"], "alert")
            self.assertEqual(document["nids"]["sql_category"], category)
            self.assertEqual(document["nids"]["path"], row["path"])
            self.assertNotIn("decision", row)
