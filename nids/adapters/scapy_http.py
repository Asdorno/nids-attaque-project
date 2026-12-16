"""Convert Scapy HTTP packets into shared TrafficEvent objects.

The adapter supports offline PCAP analysis and live capture. It has no
blocking or other enforcement side effects.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, urlsplit

from common.models import TrafficEvent

try:
    from scapy.all import IP, TCP, Raw, load_layer, sniff
    from scapy.layers.http import HTTPRequest
    from scapy.sessions import TCPSession
except ImportError:  # Keep non-Scapy tests and tools importable.
    IP = TCP = Raw = HTTPRequest = sniff = TCPSession = None  # type: ignore[assignment]
    load_layer = None  # type: ignore[assignment]


def require_scapy() -> None:
    if sniff is None:
        raise RuntimeError(
            "Scapy is required for packet capture. Install it with "
            "'python3 -m pip install -r requirements.txt'."
        )
    load_layer("http")


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _headers(request: Any) -> dict[str, str]:
    """Extract known HTTPRequest fields using stable lower-case names."""

    excluded = {"Method", "Path", "Http_Version", "Unknown_Headers"}
    result: dict[str, str] = {}
    for field_name, value in getattr(request, "fields", {}).items():
        if field_name in excluded or value is None:
            continue
        header_name = field_name.replace("_", "-").lower()
        result[header_name] = _text(value)

    unknown = getattr(request, "Unknown_Headers", None)
    if isinstance(unknown, (list, tuple)):
        for item in unknown:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                result[_text(item[0]).lower()] = _text(item[1])
    return result


def _host_parts(headers: dict[str, str]) -> tuple[str | None, int | None]:
    host = headers.get("host", "")
    parsed = urlsplit(f"//{host}")
    return parsed.hostname, parsed.port


def packet_to_event(packet: Any) -> TrafficEvent | None:
    """Convert one reassembled Scapy HTTP request packet, if present."""

    require_scapy()
    if (
        not packet.haslayer(HTTPRequest)
        or not packet.haslayer(IP)
        or not packet.haslayer(TCP)
    ):
        return None

    request = packet[HTTPRequest]
    headers = _headers(request)
    raw_path = _text(getattr(request, "Path", b"/"))
    parsed = urlsplit(raw_path)
    peer = packet[IP]
    transport = packet[TCP]
    body = None
    if packet.haslayer(Raw):
        body = _text(packet[Raw].load)

    packet_time = getattr(packet, "time", None)
    timestamp = (
        datetime.fromtimestamp(float(packet_time), timezone.utc)
        if packet_time
        else datetime.now(timezone.utc)
    )
    destination_ip, destination_port = _host_parts(headers)

    return TrafficEvent(
        timestamp=timestamp,
        source_ip=str(peer.src),
        destination_ip=destination_ip or str(peer.dst),
        source_port=int(transport.sport),
        destination_port=int(transport.dport),
        protocol="http",
        method=_text(getattr(request, "Method", b"GET")).upper(),
        path=parsed.path or "/",
        query=dict(parse_qsl(parsed.query, keep_blank_values=True)),
        headers=headers,
        body=body,
        metadata={"capture_source": "scapy"},
    )


def capture(
    callback: Callable[[TrafficEvent], None],
    *,
    pcap: Path | None = None,
    interface: str | None = None,
    bpf_filter: str = "tcp port 80",
    count: int = 0,
    timeout: int | None = None,
) -> None:
    """Capture HTTP requests from a PCAP or live interface."""

    require_scapy()

    def handle(packet: Any) -> None:
        event = packet_to_event(packet)
        if event is not None:
            callback(event)

    sniff(
        offline=str(pcap) if pcap else None,
        iface=interface if pcap is None else None,
        filter=bpf_filter if pcap is None else None,
        session=TCPSession,
        prn=handle,
        store=False,
        count=count,
        timeout=timeout,
    )


def _event_json(event: TrafficEvent) -> dict[str, Any]:
    return {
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
        "body": event.body,
        "metadata": event.metadata,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pcap", type=Path, help="Read an offline PCAP")
    source.add_argument("--interface", help="Capture live traffic on an interface")
    parser.add_argument(
        "--filter", default="tcp port 80", help="BPF filter for live capture"
    )
    parser.add_argument("--count", type=int, default=0)
    parser.add_argument("--timeout", type=int)
    args = parser.parse_args()

    capture(
        lambda event: print(json.dumps(_event_json(event))),
        pcap=args.pcap,
        interface=args.interface,
        bpf_filter=args.filter,
        count=args.count,
        timeout=args.timeout,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
