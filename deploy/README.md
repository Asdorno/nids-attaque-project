# VPS alert-only service

This service runs the Scapy HTTP detector as `asdorno`, not as root. It grants
only `CAP_NET_RAW`, which is needed for packet capture. It does not access
Docker and cannot block, drop, or rate-limit traffic. It also forwards each
decision to T-Pot's existing local Logstash HTTP input on port `64305`.

Install it on the VPS after pulling the repository:

```bash
cd /home/users/asdorno/nids-attaque-project

sudo install -o root -g root -m 0644 \
  deploy/nids-scapy-alert.service \
  /etc/systemd/system/nids-scapy-alert.service

sudo systemctl daemon-reload
sudo systemctl enable --now nids-scapy-alert.service
```

Check status:

```bash
systemctl status nids-scapy-alert.service --no-pager
```

Read the detector output without needing Docker access:

```bash
tail -f /home/users/asdorno/nids-attaque-project/results/live-scapy-alert.jsonl
```

Stop and disable it:

```bash
sudo systemctl disable --now nids-scapy-alert.service
```

If the service fails with a permission error from libpcap, do not add the user
to the Docker group or grant broad passwordless sudo. Report the exact status
and journal output first; we can adjust the narrowly scoped capture permission.

The Logstash delivery is best-effort. The local JSONL file remains the
authoritative evidence if Elasticsearch or Logstash is temporarily unavailable.

## Email digests over SMTP TLS

Run `python -m nids.email_digest` periodically from a separate unprivileged
job. It reads new decisions from the local JSONL log and emails a digest only
when the batch contains alerts.

1. Configure `NIDS_SMTP_HOST`, `NIDS_SMTP_PORT`, `NIDS_SMTP_TLS` (either
   `implicit` or `starttls`), `NIDS_SMTP_FROM`, `NIDS_SMTP_TO`,
   `NIDS_SMTP_USER`, and `NIDS_SMTP_PASSWORD_FILE` for the job. The password
   file should be readable only by the job user. The default port is 465 for
   implicit TLS and 587 for STARTTLS.
2. Set `NIDS_EMAIL_PROTECTION=tls-only` for a readable recap in the email
   body. TLS secures the connection to the submission server. For OpenPGP
   message encryption, use `openpgp` and configure the recipient's public key.
3. Use a private, persistent directory for the cursor. Launch
   the following command using the project's virtual environment:

```bash
NIDS_EMAIL_PROTECTION=tls-only .venv/bin/python -m nids.email_digest \
  --log results/live-scapy-alert.jsonl \
  --cursor "$HOME/.local/state/nids/email-cursor.json"
```

The first run reads from the beginning of the log, up to 1,000 decisions per
invocation. A failed encryption or SMTP submission leaves that batch pending.
If the log is replaced or truncated, review the cursor before resuming.

For an offline demonstration, use a fresh directory and run:

```bash
.venv/bin/python attacks/sql-injection/build_demo_pcap.py /tmp/nids-demo.pcap
.venv/bin/python -m nids.run_scapy_sqli --pcap /tmp/nids-demo.pcap \
  --output /tmp/nids-demo.jsonl
```

The capture contains three ordinary searches and one benign phrase chosen to
exercise the alert rule. The expected decisions are allow, allow, alert, allow.
Use the demo JSONL and a separate cursor for your first email test.

### Schedule production digests

The units in `deploy/` check for new alerts five minutes after each batch
finishes. Configure and verify a single delivery with the demo before enabling
the timer. The first production run records its starting position at the last
complete decision in the live log. Later runs resume from that cursor.

On the VPS, provision the settings and state directories:

```bash
sudo install -d -m 0700 /etc/nids-email
sudo install -d -o asdorno -g asdorno -m 0700 \
  /var/lib/nids-email
```

In `/etc/nids-email/settings`, set the following values for your provider:

```ini
NIDS_SMTP_HOST=smtp.example.invalid
NIDS_SMTP_PORT=465
NIDS_SMTP_TLS=implicit
NIDS_SMTP_FROM=nids@example.invalid
NIDS_SMTP_TO=recipient@example.invalid
NIDS_SMTP_USER=nids@example.invalid
NIDS_EMAIL_PROTECTION=tls-only
```

The recipient can be a university inbox. The SMTP settings must belong to an
authorized sender account or relay, which can be a separate provider.

For OpenPGP, create a private GnuPG directory owned by the service user,
import and verify the recipient's public key, then set
`NIDS_EMAIL_PROTECTION=openpgp`, `NIDS_GPG_HOME`, and
`NIDS_OPENPGP_FINGERPRINT` in the settings file.

Put the sender's SMTP credential in `/etc/nids-email/smtp-password` as a single line.
Keep that file owned by root with mode `0600`. systemd passes it to the
digest process as a credential file.

```bash
sudo install -m 0644 deploy/nids-email-digest.service deploy/nids-email-digest.timer /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/nids-email-digest.service /etc/systemd/system/nids-email-digest.timer
sudo systemctl daemon-reload
```

From the project directory on the VPS as `asdorno`, send one demo digest
using the same SMTP settings and credential as the scheduled service:

```bash
demo_dir=$(mktemp -d)
.venv/bin/python attacks/sql-injection/build_demo_pcap.py "$demo_dir/demo.pcap"
.venv/bin/python -m nids.run_scapy_sqli --pcap "$demo_dir/demo.pcap" \
  --output "$demo_dir/demo.jsonl"

sudo systemd-run --wait --collect --pipe \
  -p User=asdorno -p Group=asdorno \
  -p "WorkingDirectory=$PWD" \
  -p EnvironmentFile=/etc/nids-email/settings \
  -p LoadCredential=smtp-password:/etc/nids-email/smtp-password \
  -p StateDirectory=nids-email -p StateDirectoryMode=0700 \
  -p UMask=0077 -p NoNewPrivileges=yes -p ProtectSystem=strict \
  -p ProtectHome=read-only \
  "$PWD/.venv/bin/python" -m nids.email_digest \
  --log "$demo_dir/demo.jsonl" --cursor "$demo_dir/cursor.json"
```

Expect `Alerts emailed: 1` and verify that the inbox contains a recap with one
alert. For OpenPGP mode, decrypt the attachment to read the recap. Then enable
the timer:

```bash
sudo systemctl enable --now nids-email-digest.timer
systemctl list-timers nids-email-digest.timer
sudo journalctl -u nids-email-digest.service -n 20 --no-pager
```

### Verify the live alert path

1. Check that the first timer run finishes and creates
   `/var/lib/nids-email/cursor.json`. This establishes the starting point for
   new alerts.
2. From your client, send one benign search phrase that exercises the SQLi
   heuristic. Replace the host with your T-Pot address:

   ```bash
   probe="nids-demo-$(date +%s)"
   curl -sS -G --data-urlencode 'search=Select a heading -- then click Next' \
     "http://YOUR_TPOT_HOST/$probe"
   printf '%s\n' "$probe"
   ```

   The test path may return HTTP 404. Scapy inspects the incoming request
   independently of the response.
3. In Kibana Discover, select `logstash-*` and a time range that covers the
   request. Replace `PROBE_ID` with the printed value:

   ```text
   nids_source:"university-nids" AND nids.action:"alert" AND nids.path.keyword:"/PROBE_ID"
   ```

   The expected score is `4.0`. The phrase is a known false positive used
   to verify the notification path.
4. After the next timer run, look for `Alerts emailed: 1` in the
   digest service journal and confirm the matching recap arrived in the
   inbox. If no other alerts occurred, the following run should log
   `Alerts emailed: 0`.
