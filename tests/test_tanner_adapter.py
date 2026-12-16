import unittest
from datetime import timezone

from nids.adapters.tanner import to_event


class TannerAdapterTests(unittest.TestCase):
    def test_converts_request_fields_and_decodes_query(self):
        event = to_event(
            {
                "method": "get",
                "path": "/?q=select&comment=--",
                "headers": {"Host": "194.31.143.184:80", "X-Lab-Case": "sqli-shaped"},
                "peer": {"ip": "192.0.2.10", "port": 49152},
                "status": 200,
                "uuid": "sensor-1",
                "timestamp": "2026-11-24T07:39:59.262661",
            }
        )

        self.assertEqual(event.method, "GET")
        self.assertEqual(event.path, "/")
        self.assertEqual(event.query, {"q": "select", "comment": "--"})
        self.assertEqual(event.source_ip, "192.0.2.10")
        self.assertEqual(event.source_port, 49152)
        self.assertEqual(event.destination_ip, "194.31.143.184")
        self.assertEqual(event.destination_port, 80)
        self.assertEqual(event.headers["x-lab-case"], "sqli-shaped")
        self.assertEqual(event.timestamp.tzinfo, timezone.utc)
        self.assertEqual(event.metadata["tanner_status"], 200)


if __name__ == "__main__":
    unittest.main()
