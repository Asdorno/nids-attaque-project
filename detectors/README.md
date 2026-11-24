# Detector modules

Each file owns one threat family and implements the shared `Detector` interface from `nids.pipeline`.

Detector responsibilities:

- inspect normalized `TrafficEvent` objects;
- return a `Finding` with a score, confidence, and explainable reasons;
- remain side-effect free;
- document which fields and time windows it needs.

Detector non-responsibilities:

- opening sockets or generating attacks;
- reading a private log format directly;
- blocking an IP by itself;
- trusting lab labels such as `X-Lab-Case` as detection evidence.

The first implementation should be `sqli.py`, followed by a test fixture containing both normal searches and SQL-injection-shaped requests.

