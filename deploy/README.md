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

