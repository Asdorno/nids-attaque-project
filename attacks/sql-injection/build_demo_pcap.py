"""Write a synthetic offline capture for the SQLi detector demo."""

import argparse
from pathlib import Path
from urllib.parse import urlencode

from scapy.all import IP, TCP, Ether, Raw, wrpcap


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    packets = []
    for port, search in enumerate(
        (
            "invoice",
            "Select a customer's invoice",
            "Select a heading -- then click Next",
            "monthly statement",
        ),
        start=49152,
    ):
        query = urlencode({"search": search})
        request = (
            f"GET /?{query} HTTP/1.1\r\nHost: demo.invalid\r\nConnection: close\r\n\r\n"
        )
        packets.append(
            Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:20")
            / IP(src="192.0.2.10", dst="192.0.2.20")
            / TCP(sport=port, dport=80, flags="PA", seq=1)
            / Raw(load=request.encode("ascii"))
        )
    with args.output.open("xb") as output:
        wrpcap(output, packets)


if __name__ == "__main__":
    main()
