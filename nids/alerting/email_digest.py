"""Read JSONL alert decisions and send a digest over SMTP TLS."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import smtplib
import ssl
import subprocess
from email.message import EmailMessage
from pathlib import Path
from tempfile import NamedTemporaryFile


def read_batch(log, limit: int) -> list[dict]:
    alerts = []
    for _ in range(limit):
        start = log.tell()
        line = log.readline()
        if not line.endswith(b"\n"):
            log.seek(start)
            break
        record = json.loads(line)
        if record.get("action") == "alert":
            alerts.append(record)
    return alerts


def summarize(alerts: list[dict]) -> str:
    lines = [f"NIDS alerts in this batch: {len(alerts)}"]
    for alert in alerts:
        event = alert["event"]
        findings = alert["findings"]
        lines.append(
            json.dumps(
                {
                    "timestamp": event["timestamp"],
                    "source_ip": event["source_ip"],
                    "destination_ip": event["destination_ip"],
                    "destination_port": event["destination_port"],
                    "score": alert["score"],
                    "detectors": sorted({item["detector"] for item in findings}),
                    "reasons": sorted(
                        {reason for item in findings for reason in item["reasons"]}
                    ),
                }
            )
        )
    return "\n".join(lines) + "\n"


def encrypt(summary: str, fingerprint: str, keyring: Path) -> str:
    if not re.fullmatch(r"[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", fingerprint):
        raise ValueError("Use the full, verified OpenPGP recipient fingerprint")
    return subprocess.run(
        [
            "gpg",
            "--no-options",
            "--homedir",
            str(keyring),
            "--batch",
            "--no-tty",
            "--trust-model",
            "always",
            "--armor",
            "--recipient",
            fingerprint,
            "--encrypt",
        ],
        input=summary,
        text=True,
        capture_output=True,
        check=True,
        timeout=15,
    ).stdout


def send(content: str, *, openpgp: bool = True) -> None:
    message = EmailMessage()
    message["From"] = os.environ["NIDS_SMTP_FROM"]
    message["To"] = os.environ["NIDS_SMTP_TO"]
    message["Subject"] = "NIDS alert digest"
    if openpgp:
        message.set_content("The OpenPGP-encrypted alert digest is attached.")
        message.add_attachment(
            content.encode("ascii"),
            maintype="application",
            subtype="octet-stream",
            filename="nids-alerts.asc",
        )
    else:
        message.set_content(content)
    host = os.environ["NIDS_SMTP_HOST"]
    mode = os.environ.get("NIDS_SMTP_TLS", "implicit")
    port = int(os.environ.get("NIDS_SMTP_PORT", "587" if mode == "starttls" else "465"))
    context = ssl.create_default_context()
    if mode == "implicit":
        client = smtplib.SMTP_SSL(host, port, context=context, timeout=15)
    elif mode == "starttls":
        client = smtplib.SMTP(host, port, timeout=15)
    else:
        raise ValueError("NIDS_SMTP_TLS must be implicit or starttls")
    with client:
        if mode == "starttls":
            client.starttls(context=context)
        credential_directory = os.environ.get("CREDENTIALS_DIRECTORY")
        password_file = (
            Path(credential_directory) / "smtp-password"
            if credential_directory
            else Path(os.environ["NIDS_SMTP_PASSWORD_FILE"])
        )
        password = password_file.read_text(encoding="utf-8").rstrip("\r\n")
        client.login(os.environ["NIDS_SMTP_USER"], password)
        client.send_message(message)


def deliver(
    log_path: Path,
    cursor_path: Path,
    fingerprint: str | None,
    keyring: Path | None,
    *,
    start_at_end: bool = False,
    tls_only: bool = False,
) -> int:
    # One digest process may own this cursor at a time.
    with cursor_path.with_suffix(cursor_path.suffix + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with log_path.open("rb") as log:
            stat = os.fstat(log.fileno())
            identity = [stat.st_dev, stat.st_ino]
            initialize_at_end = start_at_end and not cursor_path.exists()
            if initialize_at_end:
                # Snap to the last complete line in case Scapy is appending.
                end = stat.st_size
                while end:
                    start = max(0, end - 8192)
                    log.seek(start)
                    newline = log.read(end - start).rfind(b"\n")
                    if newline >= 0:
                        end = start + newline + 1
                        break
                    end = start
                start = end
                alerts = []
            elif cursor_path.exists():
                cursor = json.loads(cursor_path.read_text(encoding="utf-8"))
                if (
                    cursor["identity"] != identity
                    or not 0 <= cursor["offset"] <= stat.st_size
                ):
                    raise ValueError(
                        "Decision log changed or was truncated. Review the cursor before retrying."
                    )
                log.seek(cursor["offset"])
            if not initialize_at_end:
                start = log.tell()
                alerts = read_batch(log, limit=1000)
                end = log.tell()
        if alerts:
            summary = summarize(alerts)
            if tls_only:
                send(summary, openpgp=False)
            else:
                if not fingerprint or keyring is None:
                    raise ValueError(
                        "OpenPGP delivery requires a fingerprint and keyring"
                    )
                send(encrypt(summary, fingerprint, keyring))
        if initialize_at_end or end != start:
            with NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=cursor_path.parent,
                delete=False,
            ) as output:
                temporary = Path(output.name)
                try:
                    json.dump({"identity": identity, "offset": end}, output)
                    output.flush()
                    os.fsync(output.fileno())
                    temporary.replace(cursor_path)
                finally:
                    temporary.unlink(missing_ok=True)
    return len(alerts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", required=True, type=Path)
    parser.add_argument("--cursor", required=True, type=Path)
    parser.add_argument(
        "--recipient-fingerprint", default=os.environ.get("NIDS_OPENPGP_FINGERPRINT")
    )
    parser.add_argument(
        "--gpg-home", type=Path, default=os.environ.get("NIDS_GPG_HOME")
    )
    parser.add_argument(
        "--start-at-end",
        action="store_true",
        help="On first run, start after the last complete decision",
    )
    args = parser.parse_args()
    protection = os.environ.get("NIDS_EMAIL_PROTECTION", "openpgp")
    if protection not in {"openpgp", "tls-only"}:
        parser.error("NIDS_EMAIL_PROTECTION must be openpgp or tls-only")
    if protection == "openpgp" and not (args.recipient_fingerprint and args.gpg_home):
        parser.error("OpenPGP delivery requires a fingerprint and keyring")
    try:
        count = deliver(
            args.log,
            args.cursor,
            args.recipient_fingerprint,
            args.gpg_home,
            start_at_end=args.start_at_end,
            tls_only=protection == "tls-only",
        )
    except subprocess.CalledProcessError:
        parser.exit(
            1,
            "NIDS digest failed: GPG could not encrypt for the configured recipient\n",
        )
    except smtplib.SMTPException as error:
        parser.exit(
            1, f"NIDS digest failed during SMTP submission ({type(error).__name__})\n"
        )
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"NIDS digest failed: {error}\n")
    print(f"Alerts emailed: {count}")


if __name__ == "__main__":
    main()
