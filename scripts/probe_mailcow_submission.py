#!/usr/bin/env python3
"""Single-message, authenticated SMTP acceptance probe for isolated Mailcow.

Only for a disposable test sender/recipient. No server configuration changes.
This checks the SMTP DATA response, not actual delivery, signatures or DKIM.
Passwords are entered via a local masked prompt and never printed or logged.
"""
from __future__ import annotations

import argparse
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
import getpass
import secrets
import smtplib
import ssl
import sys


class SMTPDataStageNotReached(ValueError):
    """No DATA/EOM result: MAIL FROM or RCPT TO failed earlier."""


def smtp_probe(*, host: str, port: int, tls: str, username: str,
               password: str, sender: str, recipient: str,
               probe_id: str, timeout: float = 15.0) -> int:
    if tls not in ("starttls", "implicit"):
        raise ValueError("TLS is required for credentials")
    if not (1 <= port <= 65535) or timeout <= 0 or timeout > 60:
        raise ValueError("Unsafe SMTP endpoint parameters")

    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = f"OpenSigWeave SMTP isolated acceptance {probe_id}"
    message["Message-ID"] = f"<osw-{probe_id}@test.invalid>"
    message["X-OpenSigWeave-Test-ID"] = probe_id
    message.set_content("OpenSigWeave isolated SMTP acceptance test. No sensitive data.")
    raw = message.as_bytes(policy=SMTP_POLICY)

    context = ssl.create_default_context()
    factory = smtplib.SMTP_SSL if tls == "implicit" else smtplib.SMTP
    opts = dict(host=host, port=port, timeout=timeout)
    if tls == "implicit":
        opts["context"] = context
    with factory(**opts) as client:
        client.ehlo()
        if tls == "starttls":
            client.starttls(context=context)
            client.ehlo()
        client.login(username, password)
        code, _ = client.mail(sender)
        if code != 250:
            # A pre-DATA 4xx is not evidence that Rspamd/Engine enforced
            # failure_policy at DATA/EOM. Do not convert it to PASS.
            raise SMTPDataStageNotReached("SMTP MAIL FROM failed before DATA")
        code, _ = client.rcpt(recipient)
        if code not in (250, 251):
            raise SMTPDataStageNotReached("SMTP RCPT TO failed before DATA")
        # A Milter may reject at DATA with 451 before the 354 reply,
        # or at EOM after the terminating dot. Both must count as 4xx.
        # Do not log the server reply: relays may echo internal addresses.
        try:
            code, _ = client.data(raw)
        except smtplib.SMTPDataError as exc:
            return exc.smtp_code
        return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Trusted Mailcow SMTP host")
    parser.add_argument("--port", type=int, choices=(465, 587), required=True)
    parser.add_argument("--tls", choices=("starttls", "implicit"), required=True)
    parser.add_argument("--sender", required=True, help="Disposable authorized envelope sender")
    parser.add_argument("--recipient", required=True, help="Disposable controlled recipient")
    parser.add_argument("--username", required=True, help="Authorized SMTP submission login")
    parser.add_argument("--expect", choices=("accepted", "temporary-reject"), required=True)
    parser.add_argument("--confirm-isolated-test", action="store_true", required=True,
                        help="Acknowledge this sends exactly one real test message")
    args = parser.parse_args(argv)
    if (args.port == 465 and args.tls != "implicit") or (
            args.port == 587 and args.tls != "starttls"):
        parser.error("Use implicit TLS for 465 or STARTTLS for 587")
    password = getpass.getpass("Disposable SMTP password (hidden): ")
    probe_id = secrets.token_hex(8)
    try:
        code = smtp_probe(host=args.host, port=args.port, tls=args.tls,
                          username=args.username, password=password,
                          sender=args.sender, recipient=args.recipient,
                          probe_id=probe_id)
    except (OSError, ssl.SSLError, smtplib.SMTPException, ValueError):
        print(f"INCONCLUSIVE: no verified DATA/EOM decision (transport, authentication, "
              f"MAIL FROM or RCPT TO); test_id={probe_id}")
        return 2
    finally:
        password = ""  # Best-effort; do not copy credentials into logs.
    print(f"SMTP response code={code}; test_id={probe_id}")
    if args.expect == "temporary-reject":
        if 400 <= code <= 499:
            print("PASS: SMTP DATA/EOM temporary failure reported; confirm NOQUEUE/no 250 in Postfix logs")
            return 0
        print("FAIL: required 4xx not observed; inspect Postfix queue before continuing")
        return 1
    if code == 250:
        print("PASS: SMTP accepted; verify received signature, MIME and DKIM separately")
        return 0
    print("FAIL: SMTP acceptance was not confirmed")
    return 1


if __name__ == "__main__":
    sys.exit(main())
