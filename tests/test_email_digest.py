import json
import smtplib
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

from nids.alerting.email_digest import deliver, send


class DigestTests(unittest.TestCase):
    def test_start_at_end_keeps_later_records_and_partial_line(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log, cursor = root / "events.jsonl", root / "cursor.json"
            previous = b'{"action":"alert"}\n'
            partial = b'{"action":'
            log.write_bytes(previous + partial)
            with patch("nids.alerting.email_digest.send") as send:
                self.assertEqual(deliver(log, cursor, "", root, start_at_end=True), 0)
                self.assertEqual(
                    json.loads(cursor.read_text())["offset"], len(previous)
                )
                with log.open("ab") as output:
                    output.write(b'"allow"}\n')
                self.assertEqual(deliver(log, cursor, "", root, start_at_end=True), 0)
                self.assertEqual(
                    json.loads(cursor.read_text())["offset"], log.stat().st_size
                )
                send.assert_not_called()

    def test_sends_only_alerts_and_resumes_after_success(self):
        alert = {
            "action": "alert",
            "event": {
                "timestamp": "2026-12-09T10:00:00Z",
                "source_ip": "192.0.2.10",
                "destination_ip": "192.0.2.20",
                "destination_port": 80,
                "headers": {"authorization": "sample-secret"},
            },
            "findings": [{"detector": "sqli", "reasons": ["keyword_plus_structure"]}],
            "score": 4,
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log, cursor = root / "events.jsonl", root / "cursor.json"
            log.write_text('{"action":"allow"}\n' + json.dumps(alert) + "\n")
            with (
                patch(
                    "nids.alerting.email_digest.encrypt", return_value="ciphertext"
                ) as encrypt,
                patch(
                    "nids.alerting.email_digest.send",
                    side_effect=[OSError("offline"), None],
                ) as send,
            ):
                with self.assertRaises(OSError):
                    deliver(log, cursor, "fingerprint", root)
                self.assertFalse(cursor.exists())
                self.assertEqual(deliver(log, cursor, "fingerprint", root), 1)
                self.assertEqual(deliver(log, cursor, "fingerprint", root), 0)
                self.assertEqual(send.call_count, 2)
                send.assert_called_with("ciphertext")
                summary = encrypt.call_args.args[0]
                self.assertIn("NIDS alerts in this batch: 1", summary)
                self.assertIn("keyword_plus_structure", summary)
                self.assertNotIn("sample-secret", summary)

            tls_cursor = root / "tls-cursor.json"
            with (
                patch("nids.alerting.email_digest.encrypt") as encrypt,
                patch("nids.alerting.email_digest.send") as send,
            ):
                self.assertEqual(deliver(log, tls_cursor, None, None, tls_only=True), 1)
                encrypt.assert_not_called()
                send.assert_called_once_with(summary, openpgp=False)

    def test_smtp_uses_tls_before_login_and_attaches_only_ciphertext(self):
        ciphertext = "-----BEGIN PGP MESSAGE-----\nfixture\n-----END PGP MESSAGE-----\n"
        with tempfile.TemporaryDirectory() as directory:
            password_file = Path(directory) / "smtp-password"
            password_file.write_text("test-password\n")
            settings = {
                "NIDS_SMTP_FROM": "nids@example.invalid",
                "NIDS_SMTP_TO": "recipient@example.invalid",
                "NIDS_SMTP_USER": "test-user",
                "NIDS_SMTP_HOST": "smtp.example.invalid",
                "NIDS_SMTP_PORT": "587",
                "NIDS_SMTP_TLS": "starttls",
                "NIDS_SMTP_PASSWORD_FILE": str(password_file),
            }
            with (
                patch.dict("os.environ", settings),
                patch("nids.alerting.email_digest.smtplib.SMTP") as smtp,
            ):
                client = smtp.return_value
                client.starttls.side_effect = smtplib.SMTPNotSupportedError(
                    "TLS unavailable"
                )
                with self.assertRaises(smtplib.SMTPNotSupportedError):
                    send(ciphertext)
                client.login.assert_not_called()
                client.send_message.assert_not_called()

                client.reset_mock()
                client.starttls.side_effect = None
                send(ciphertext)
                context = client.starttls.call_args.kwargs["context"]
                self.assertTrue(context.check_hostname)
                self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                message = client.send_message.call_args.args[0]
                self.assertEqual(
                    client.method_calls,
                    [
                        call.starttls(context=context),
                        call.login("test-user", "test-password"),
                        call.send_message(message),
                    ],
                )
                (attachment,) = message.iter_attachments()
                self.assertEqual(attachment.get_filename(), "nids-alerts.asc")
                self.assertEqual(
                    attachment.get_payload(decode=True), ciphertext.encode("ascii")
                )
                self.assertNotIn("test-password", message.as_string())

                (Path(directory) / "smtp-password").write_text(
                    "systemd-test-password\n"
                )
                with patch.dict(
                    "os.environ",
                    {
                        "CREDENTIALS_DIRECTORY": directory,
                        "NIDS_SMTP_PASSWORD_FILE": "/unused",
                    },
                ):
                    send("NIDS alerts in this batch: 1", openpgp=False)
                client.login.assert_called_with("test-user", "systemd-test-password")
                message = client.send_message.call_args.args[0]
                self.assertIn("NIDS alerts in this batch: 1", message.get_content())
                self.assertEqual(list(message.iter_attachments()), [])
