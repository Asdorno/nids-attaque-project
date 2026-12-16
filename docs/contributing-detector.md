# Adding a detector

Start a branch from `main`, such as `detector/port-scan`, and keep the PR
focused on one threat family. Use the existing SQLi files as a working example.

1. **Lab inputs.** Put controlled scenarios and offline demo builders in
   `attacks/<threat-slug>/`, using hyphens for folder names. Include ordinary
   traffic alongside synthetic cases and document expected decisions.
2. **Detection.** Put rules in `detectors/<threat_package>/rules.py` and export
   the detector from the package's `__init__.py`. Use underscores in importable
   package names, for example `detectors.port_scan`. Start from
   `detectors/template.py`. Consume a `TrafficEvent` and return a `Finding`
   with a stable detector name, score, and reasons, or `None` if no rule matches.
   Document required fields, thresholds, time windows, and known false positives
   in the package README.
3. **Runtime wiring.** Put packet or log parsing in `nids/adapters/`. Register
   the detector in the runner that supplies its inputs. Keep shared decision
   policy in `nids/pipeline.py` and notification delivery in `nids/alerting/`.
   Keep scenario labels out of the detection logic so they remain independent
   ground truth. The project is alert-only.
4. **Verification.** Add `tests/test_<threat_package>.py` and put reusable
   sample data under `tests/fixtures/<threat-slug>/`. Test a benign control,
   an alert case, and any relevant threshold or missing-field boundary.
   Run `python -m unittest discover -s tests -v` before opening the PR.
   Use synthetic fixtures in CI so checks can run on GitHub's runner.

In the PR, explain the required telemetry, show one expected decision, and
include the local test command. Keep live logs, credentials, and generated
captures out of the commit. If a change affects a shared model, runner, or
deployment command, call that out so other detector owners can review it.

## Add an offline demo scenario

Register a detector factory in `nids/registry.py` and add a scenario to
`demo/scenarios.json`. The manifest names the protocol, detector IDs, default
count, and a sequence of synthetic observations with expected actions.
The runner constructs fresh detectors for each replay and advances event
timestamps by the configured interval without waiting in real time.
Keep expected actions in the manifest and assert them against observed
decisions in CI.

Run `python -m demo.runner sql` for the HTTP scoring demo or
`python -m demo.runner ssh --count 5 --interval 1` for the synthetic SSH
threshold. The SSH demo receives normalized authentication observations only.

## Run the traffic console

Start the browser console with `python -m demo.web` and open
`http://127.0.0.1:8765/`. For benign traffic, enter the lab IP address or
IP:port. Use an explicit `https://` origin for HTTPS. The optional duration
limits when new benign HTTP requests start. If both scenarios are checked,
benign traffic runs first.

For synthetic SQL alerts, forward a local port to the VPS Logstash intake
over your existing SSH connection:

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:16430:127.0.0.1:64305 -p 64295 USER@VPS
python -m demo.web --intake-origin http://127.0.0.1:16430
```

Select one or more SQL categories and a quantity that covers them all.
The sender cycles through the checked categories and sends labeled JSON
documents to the configured intake. These documents contain no executable
SQL. Use **This live run** in the Kibana lookup panel to find them by their
unique event IDs. The `nids.synthetic: true` filter identifies these test
documents. An HTTP success confirms intake acceptance. The email digest
reads the separate Scapy decision log, so direct intake events do not
generate email.

Keep synthetic document builders in `demo/intake.py` and reuse the bounded
HTTP response collection in `demo/live.py` for future demo scenarios.
Use the offline replay commands above to inspect detector decisions locally.
