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
attacks/                  Controlled lab inputs by threat family
detectors/                Detection rules by threat family
nids/                     Shared runtime and decision policy
  adapters/               Scapy capture and Tanner log parsing
  alerting/               Email digest delivery
  evaluation/             Offline correlation and scoring
common/                   Shared event and finding models
config/                   Example detector configuration
demo/                     Local traffic console and synthetic event sender
deploy/                   VPS setup and service definitions
docs/                     Architecture and contribution guides
results/                  Experiment output
tests/                    Shared and detector-specific tests
```

The intended data flow is:

```text
traffic source -> capture/adapter -> normalized event -> detectors
                                                     -> decision engine
                                                     -> alert/log
```

Detection and enforcement are deliberately separate. This project is alert-only: the NIDS reports suspicious traffic but never blocks, drops, or rate-limits packets.

## Threat folders

| Threat family | Lab inputs | Detector rules |
|---|---|---|
| Port discovery / Nmap | [port-scan](attacks/port-scan/) | [port_scan](detectors/port_scan/) |
| SSH attacks | [ssh](attacks/ssh/) | [ssh](detectors/ssh/) |
| DoS / DDoS | [dos-ddos](attacks/dos-ddos/) | [denial_of_service](detectors/denial_of_service/) |
| Brute force | [brute-force](attacks/brute-force/) | [brute_force](detectors/brute_force/) |
| SQL injection | [sql-injection](attacks/sql-injection/) | [sql](detectors/sql/) |
| Worm propagation (deferred) | [worms](attacks/worms/) | [worms](detectors/worms/) |
| TCP SYN analysis | [syn-analysis](attacks/syn-analysis/) | [syn](detectors/syn/) |
| DNS hijacking / TLS certificate anomalies | [dns-tls](attacks/dns-tls/) | [dns_tls](detectors/dns_tls/) |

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
python -m json.tool attacks/sql-injection/scenarios.json > /dev/null
python -c "import scapy"
python -m unittest discover -s tests -v
```

## Current status

- The local demo console sends benign HTTP requests and can submit labeled synthetic SQL alerts to Logstash. See the [demo setup](docs/contributing-detector.md#run-the-traffic-console) in the contributor guide.
- The SQLi lab tools are in `attacks/sql-injection/`. Tanner correlation is in `nids/evaluation/`.
- Scapy is the required packet-capture library; its adapter is in `nids/adapters/`.
- `python -m nids.run_scapy_sqli` connects Scapy capture to the SQLi scorer.
- `deploy/nids-scapy-alert.service` provides a narrowly scoped VPS service for live alert-only capture.
- The SQLi detector is implemented and its Kibana and email alert delivery have been verified in the lab. Other detector integrations are pending.
- T-Pot is currently used as an observation target; traffic blocking is outside this project’s NIDS scope.

See `docs/architecture.md` and `docs/contributing-detector.md` before adding a detector.
