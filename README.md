# University NIDS project

Collaborative university project for generating controlled lab traffic and detecting suspicious activity around a T-Pot environment.

## Contributors

| GitHub nickname | Name |
|---|---|
| `Asdorno` | FEDYSHCHEV Artem |
| `FBI` | COUSIN Erin |
| `Antoine` | LECOMTE Antoine |
| `Mattieu` | MARECAILLES-HENAUT Mattieu |
| `AxelBurgnies` | BURGNIES Axel |

## Project structure

```text
attacks/       Controlled, labelled traffic scenarios and runners
common/        Shared event and result contracts
config/        Detector thresholds and runtime configuration
detectors/     One detector module per threat family
docs/          Experiment and architecture documentation
nids/           Pipeline and decision engine
results/       Local experiment evidence (JSONL)
tests/         Shared and detector-specific tests
```

The intended data flow is:

```text
traffic source -> capture/adapter -> normalized event -> detectors
                                                     -> decision engine
                                                     -> alert/log
```

Detection and enforcement are deliberately separate. This project is alert-only: the NIDS reports suspicious traffic but never blocks, drops, or rate-limits packets.

## Threat ownership

| Threat family | Suggested module | Initial evidence |
|---|---|---|
| Port discovery / Nmap | `detectors/port_scan.py` | connection attempts across ports and time window |
| SSH attacks | `detectors/ssh.py` | SSH protocol events, failures, source and timing |
| Brute force | `detectors/brute_force.py` | repeated authentication failures across services |
| SQL injection-shaped HTTP traffic | `detectors/sqli.py` | normalized HTTP request structure |
| DoS / DDoS indicators | `detectors/denial_of_service.py` | rate, concurrency, response degradation |
| SYN analysis | `detectors/syn.py` | SYN/SYN-ACK/ACK or connection-state telemetry |
| DNS / certificate anomalies | `detectors/dns_tls.py` | DNS answers and TLS certificate metadata |

Worm propagation is intentionally deferred. It requires a broader multi-host test environment and is not a good first detector for this project.

SSH and brute force are related but not identical: the SSH detector can understand SSH-specific behavior, while the brute-force detector can aggregate authentication failures from several services.

## Team contribution rule

Every detector contribution should include:

1. the detector module;
2. benign and suspicious labelled fixtures;
3. unit tests for both classes;
4. documented features, thresholds, and known false positives;
5. an example output using the shared result format.

Do not let individual detectors block traffic directly. They return findings; the central decision engine chooses `allow` or `alert`.

## Continuous integration

GitHub Actions runs **Code quality** and **Tests** on pull requests and pushes
to `main`, using Python 3.13. The quality job checks Python syntax and scenario
JSON. The test job installs Scapy and runs the offline unit test suite.

Run the same checks from the repository root with your virtual environment
activated:

```bash
python -m pip install -r requirements.txt
git ls-files -z -- '*.py' | xargs -0 python -m py_compile
python -m json.tool attacks/scenarios.json > /dev/null
python -c "import scapy"
python -m unittest discover -s tests -v
```

## Current status

- The HTTP traffic generator and Tanner correlation tools are in `attacks/`.
- The shared NIDS contracts and pipeline skeleton are being introduced.
- Scapy is the required packet-capture library; its adapter is in `nids/adapters/`.
- `python -m nids.run_scapy_sqli` connects Scapy capture to the SQLi scorer.
- `deploy/nids-scapy-alert.service` provides a narrowly scoped VPS service for live alert-only capture.
- The SQL injection detector is not yet implemented.
- T-Pot is currently used as an observation target; traffic blocking is outside this project’s NIDS scope.

See `docs/architecture.md` and `docs/contributing-detector.md` before adding a detector.
