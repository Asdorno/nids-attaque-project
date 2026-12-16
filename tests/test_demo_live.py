import http.client
import unittest
from email.message import Message
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

from demo.evidence import decisions_for_paths
from demo.live import BODY_LIMIT, PREVIEW_LIMIT, new_live_run


class LiveDemoTests(unittest.TestCase):
    def test_records_http_error_response_and_stop_prevents_second_request(self):
        stop = Event()
        run_id, rows = new_live_run("http://demo.invalid", 2, 1, stop, preview=True)
        with patch("demo.live.http.client.HTTPConnection") as connector:
            connection = connector.return_value
            response = connection.getresponse.return_value.__enter__.return_value
            response.status = 404
            response.headers = Message()
            response.headers["Content-Type"] = "text/html"
            response.read1.side_effect = [b"x" * 8192] * 32 + [b"x"]
            row = next(rows)
            stop.set()
            self.assertEqual(list(rows), [])
            connection.request.assert_called_once_with(
                "GET",
                f"/nids-demo-{run_id}-1?search=invoice",
                headers={"User-Agent": "University-NIDS-Demo/1.0"},
            )
        self.assertEqual(row["response"]["status"], 404)
        self.assertEqual(row["response"]["bytes_read"], BODY_LIMIT)
        self.assertTrue(row["response"]["truncated"])
        self.assertEqual(len(row["response"]["preview"]), PREVIEW_LIMIT)
        self.assertNotIn("decision", row)

    def test_transport_error_is_separate_from_http_failure(self):
        _, rows = new_live_run("http://demo.invalid", 1, 1, Event())
        with patch("demo.live.http.client.HTTPConnection") as connector:
            connector.return_value.request.side_effect = http.client.RemoteDisconnected(
                "Connection closed"
            )
            row = next(rows)
        self.assertIsNone(row["response"]["status"])
        self.assertIsNone(row["response"]["preview"])
        self.assertEqual(row["response"]["error"], "Connection closed")

    def test_rejects_non_origin_and_excess_traffic(self):
        for target, count, interval in [
            ("http://demo.invalid/login", 1, 1),
            ("http://demo.invalid", 31, 1),
            ("http://demo.invalid", 1, 0),
        ]:
            with self.subTest(target=target, count=count, interval=interval):
                with self.assertRaises(ValueError):
                    new_live_run(target, count, interval, Event())

    def test_only_complete_matching_live_decisions_are_reported(self):
        with TemporaryDirectory() as directory:
            log = Path(directory) / "decisions.jsonl"
            log.write_text(
                '{"event":{"method":"GET","path":"/unrelated"},"action":"alert"}\n'
                '{"event":{"method":"GET","path":"/wanted"},"action":"allow","score":0}\n'
                '{"event":{"method":"GET","path":"/pending"},"action":"alert"}',
                encoding="utf-8",
            )
            matches = decisions_for_paths(log, {"/wanted", "/pending"})
        self.assertEqual(set(matches), {"/wanted"})
        self.assertEqual(matches["/wanted"]["action"], "allow")
