# NIDS architecture

## Responsibilities

| Layer | Responsibility |
|---|---|
| Traffic generator | Produce controlled, labelled test traffic |
| Scapy adapter | Capture packets and convert reassembled HTTP traffic into `TrafficEvent` |
| Log adapters | Convert T-Pot, SSH, DNS, or TLS logs into `TrafficEvent` for offline validation |
| Detector | Identify signals for one threat family and explain them |
| Decision engine | Combine findings and apply alert thresholds |
| Output | Write alerts and experiment metrics |
| Email digest | Read new alert decisions from JSONL and submit a recap over SMTP TLS |

The detector layer is deliberately independent of T-Pot. T-Pot is an observation target and source of evidence; it is not the shared application contract for every threat family.

Scapy is the required capture library for the final NIDS path. The initial
adapter supports HTTP over TCP port 80 and can read a PCAP or capture from a
live interface. HTTPS request contents are not visible to a passive packet
sniffer unless TLS is terminated before the capture point.

The first executable detector path is:

```text
python -m nids.run_scapy_sqli
    → Scapy capture
    → TrafficEvent
    → SQLiDetector
    → JSONL decision output
    → optional Logstash HTTP input
    → existing T-Pot `logstash-*` index
    → Kibana
```

The email digest reads the same local JSONL decisions from a saved cursor.
`python -m nids.email_digest` is the service entry point for the implementation
in `nids/alerting/`. The digest handles notifications independently of capture.

## Code boundaries

Each threat has a lab folder under `attacks/` and an importable detector
package under `detectors/`. For example, `attacks/sql-injection/` builds the
demo input, and `detectors/sql/` owns its scoring rules. The live runtime
imports the detector and feeds it normalized events. It gets those events
from Scapy, while offline evaluations can use the Tanner log adapter.

Only the SQLi detector is currently wired into the live runner. For a new
detector, first identify the telemetry it needs. Extend an adapter or add a
protocol-specific adapter when the HTTP runner lacks those fields. Use the
[contribution guide](contributing-detector.md) for the PR workflow.

## Why one repository and one pipeline?

Separate repositories would make shared event formats, thresholds, tests, and integration harder to keep compatible. A single repository with small detector modules lets each teammate work independently while preserving one executable system.

The simpler alternative—one large script with all rules—is easier for the first hour but creates merge conflicts and makes detector-specific tests difficult. A plugin framework or distributed event bus would scale further, but is premature for this university project.

## Alert-only policy

The NIDS only emits `allow` or `alert` decisions. It does not reject, drop,
rate-limit, or otherwise modify traffic. This is a project requirement and
keeps evaluation focused on detection quality and false positives.

