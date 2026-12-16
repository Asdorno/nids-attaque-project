# Traffic generator

This first version sends labelled, non-destructive HTTP requests to the T-Pot
Snare/Tanner endpoint. It is intended for controlled university lab traffic,
not for testing arbitrary systems.

## Dry run

From the repository root:

```bash
python3 attacks/sql-injection/traffic_runner.py \
  --target http://YOUR_TPOT_IP \
  --participant alice \
  --dry-run
```

## Send the scenarios

Replace `YOUR_TPOT_IP` with the lab T-Pot address:

```bash
python3 attacks/sql-injection/traffic_runner.py \
  --target http://YOUR_TPOT_IP \
  --participant alice \
  --run-id alice-baseline-001 \
  --output results/alice-baseline-001.jsonl
```

The runner sends these traffic classes:

- `normal`: ordinary homepage/search-like parameters.
- `benign-punctuation`: normal text containing punctuation, useful for false-positive testing.
- `sqli-shaped`: non-destructive quote, parenthesis, and comment-marker cases.
- `sqli-shaped`: also includes one harmless SQL-like structural string so the
  scorer can be tested against combined signals without executing a query.
- `sqli-shaped`: includes a multi-parameter variant to test request-level
  combination when Tanner does not preserve one complex value.
- `encoded-variant`: a case containing a quote that the HTTP client encodes in the URL.

The local JSONL output is the experiment's ground truth. The HTTP headers are
only correlation metadata; a future NIDS must not trust them for detection.

To run one isolated scenario:

```bash
python3 attacks/sql-injection/traffic_runner.py \
  --target http://YOUR_TPOT_IP \
  --scenario-id sqli-shaped-multi-param \
  --participant alice \
  --run-id alice-sqli-multi-param-001 \
  --output results/alice-sqli-multi-param-001.jsonl
```

## Verify events in Tanner

SSH into the T-Pot VPS and run:

```bash
docker exec tanner tail -F /var/log/tanner/tanner_report.json
```

Then run the generator from the client machine. Each request should appear as
a JSON line containing fields such as `method`, `path`, `headers`, `peer`,
`status`, and `timestamp`.

To search for a specific run after the test:

```bash
docker exec tanner sh -lc \
  'grep "X-Lab-Run-ID\|x-lab-run-id" /var/log/tanner/tanner_report.json | tail -n 20'
```

## Correlate a completed run

Copy the report from the T-Pot container to the VPS host:

```bash
docker cp tanner:/var/log/tanner/tanner_report.json /tmp/codex-lab-001-tanner.jsonl
```

Then copy that file to the machine containing this repository. For example,
from the client machine:

```bash
scp -P 64295 root@YOUR_TPOT_IP:/tmp/codex-lab-001-tanner.jsonl .
```

Run the local correlation tool:

```bash
python3 nids/evaluation/correlate_run.py \
  --results results/codex-lab-001.jsonl \
  --tanner-report codex-lab-001-tanner.jsonl \
  --run-id codex-lab-001
```

It reports how many locally generated requests were found in Tanner and
summarizes Tanner's own detection names. Tanner may call all of these requests
`index`; that is expected and is not the future NIDS verdict.

Tanner may classify every request as `index`; that is its web-honeypot
classification, not a SQL-injection verdict. The future NIDS will provide
that classification.

## Evaluate Tanner records with the SQLi scorer

After copying a report locally:

```bash
python3 -m nids.evaluation.evaluate_tanner \
  --tanner-report results/codex-sqli-adapter-001-tanner.jsonl \
  --run-id codex-sqli-adapter-001
```

For a run produced by the current scenario file, include the local generator
results to compare detector classifications with the experiment labels:

```bash
python3 -m nids.evaluation.evaluate_tanner \
  --tanner-report results/codex-sqli-multi-param-003-tanner.jsonl \
  --results results/codex-sqli-multi-param-003.jsonl \
  --run-id codex-sqli-multi-param-003
```

The labels are evaluation ground truth only. They are never passed into the
detector.

To inspect the normalized shared events separately:

```bash
python3 -m nids.adapters.tanner \
  --input results/codex-sqli-adapter-001-tanner.jsonl \
  --output results/codex-sqli-adapter-001-events.jsonl
```
