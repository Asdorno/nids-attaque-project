import unittest

try:
    from scapy.layers.inet import IP, TCP
    from scapy.layers.http import HTTPRequest
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

from nids.adapters.scapy_http import packet_to_event


@unittest.skipUnless(SCAPY_AVAILABLE, "Scapy is not installed")
class ScapyHTTPAdapterTests(unittest.TestCase):
    def test_http_packet_becomes_traffic_event(self):
        packet = (
            IP(src="192.0.2.10", dst="192.0.2.20")
            / TCP(sport=49152, dport=80)
            / HTTPRequest(
                Method=b"GET",
                Path=b"/?q=select&comment=--",
                Host=b"192.0.2.20",
                User_Agent=b"University-NIDS-Lab/1.0",
            )
        )

        event = packet_to_event(packet)

        self.assertIsNotNone(event)
        self.assertEqual(event.method, "GET")
        self.assertEqual(event.path, "/")
        self.assertEqual(event.query, {"q": "select", "comment": "--"})
        self.assertEqual(event.source_ip, "192.0.2.10")
        self.assertEqual(event.destination_port, 80)
        self.assertEqual(event.headers["user-agent"], "University-NIDS-Lab/1.0")


if __name__ == "__main__":
    unittest.main()

