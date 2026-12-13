#!/usr/bin/env python3
"""Send one synthetic code email and verify the bounded Worker extraction API."""
from __future__ import annotations

import hashlib
import json
import os
import smtplib
import socket
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate


ROOT = "https://" + os.environ["CUSTOM_DOMAIN"]
RESOURCE_API = ROOT + "/api/gateway-resource/v1"
D1_API = (
    "https://api.cloudflare.com/client/v4/accounts/"
    + os.environ["CLOUDFLARE_ACCOUNT_ID"]
    + "/d1/database/"
    + os.environ["D1_DATABASE_ID"]
    + "/query"
)
CODE = "731944"


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def signed(row):
    row = {**row, "request_digest": None}
    row["request_digest"] = hashlib.sha256(canonical(row).encode("utf-8")).hexdigest()
    return row


def request_json(url, *, token, body=None):
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/json",
        "User-Agent": "CodexCloudMailVerificationProbe/1.0",
    }
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = canonical(body).encode("utf-8")
    request = urllib.request.Request(url, method="POST", data=data, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        raw = error.read(4096)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {}
        raise RuntimeError(f"gateway:{error.code}:{payload.get('error', 'http_error')}") from None


def d1(sql, params):
    request = urllib.request.Request(
        D1_API,
        method="POST",
        data=json.dumps({"sql": sql, "params": params}).encode("utf-8"),
        headers={
            "Authorization": "Bearer " + os.environ["CLOUDFLARE_API_TOKEN"],
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        payload = json.loads(response.read().decode("utf-8"))
    first = payload.get("result", [{}])[0]
    if payload.get("success") is not True or first.get("success") is not True:
        raise RuntimeError("d1_failed")
    return first.get("results", [])


def send_code(address, message_id):
    message = EmailMessage()
    message["From"] = "Codex Verification <codex-verification@example.invalid>"
    message["To"] = address
    message["Subject"] = f"Your verification code is {CODE}"
    message["Message-ID"] = message_id
    message["Date"] = formatdate(localtime=False)
    message.set_content(
        f"Your verification code is {CODE}. This synthetic message verifies "
        "the gateway extraction boundary."
    )
    addresses = socket.getaddrinfo(
        "route1.mx.cloudflare.net", 25, socket.AF_INET, socket.SOCK_STREAM
    )
    if not addresses:
        raise RuntimeError("smtp_ipv4_unavailable")
    with smtplib.SMTP(addresses[0][4][0], 25, timeout=20) as smtp:
        smtp.ehlo("codex-verification.invalid")
        refused = smtp.send_message(
            message,
            from_addr="codex-verification@example.invalid",
            to_addrs=[address],
        )
        if refused:
            raise RuntimeError("smtp_refused")


def main():
    run_id = os.environ["GITHUB_RUN_ID"]
    domains = json.loads(os.environ["GATEWAY_RESOURCE_DOMAINS"])
    domain = "jiejiegao.indevs.in" if "jiejiegao.indevs.in" in domains else domains[0]
    token = os.environ["GATEWAY_RESOURCE_TOKEN"]
    started = int(time.time())
    natural_key = "verify-code-" + run_id
    create_operation = "op:verify-code:create:" + run_id
    release_operation = "op:verify-code:release:" + run_id
    binding = {
        "allocation_id": "allocation:verify-code:" + run_id,
        "grant_id": "grant:verify-code:" + run_id,
        "principal_id": "service:key:verify-probe",
        "project_id": "project:verify-probe",
        "grant_revision": 1,
    }
    account_id = None
    try:
        created = request_json(
            RESOURCE_API + "/mailboxes",
            token=token,
            body=signed({
                "provider_id": "provider:cloud-mail",
                "operation_id": create_operation,
                **binding,
                "mailbox_domain": domain,
                "mailbox_mode": "temporary_inbox",
                "lease_mode": "temporary",
                "expires_at": started + 600,
                "natural_key": natural_key,
            }),
        )
        if created.get("ok") is not True or created.get("outcome") != "confirmed":
            raise RuntimeError("create_not_confirmed")
        mailbox_ref = created["mailbox_ref"]
        suffix = hashlib.sha256(
            f"provider:cloud-mail:{binding['allocation_id']}:{natural_key}".encode("utf-8")
        ).hexdigest()[:40]
        address = f"gw-{suffix}@{domain}"
        message_id = f"<codex-verification-{run_id}@example.invalid>"
        send_code(address, message_id)

        email_id = None
        for _attempt in range(12):
            rows = d1(
                "SELECT email_id FROM email WHERE message_id = ? AND to_email = ? COLLATE NOCASE",
                [message_id, address],
            )
            if len(rows) == 1:
                email_id = rows[0]["email_id"]
                break
            time.sleep(5)
        if email_id is None:
            raise RuntimeError("inbound_not_persisted")

        code_request = signed({
            "provider_id": "provider:cloud-mail",
            **binding,
            "mailbox_ref": mailbox_ref,
            "after": started,
        })
        found = request_json(
            RESOURCE_API + "/mailboxes/verification-code",
            token=token,
            body=code_request,
        )
        item = found.get("verification_code")
        if (found.get("ok") is not True or not isinstance(item, dict)
                or set(item) != {"code", "message_id", "sender", "received_at"}
                or item.get("code") != CODE
                or item.get("message_id") != f"message:{email_id}"):
            raise RuntimeError("verification_code_mismatch")
        replay = request_json(
            RESOURCE_API + "/mailboxes/verification-code",
            token=token,
            body=code_request,
        )
        if replay.get("verification_code") != item:
            raise RuntimeError("verification_code_not_deterministic")

        released = request_json(
            RESOURCE_API + "/mailboxes/terminate",
            token=token,
            body=signed({
                "provider_id": "provider:cloud-mail",
                "operation_id": release_operation,
                **binding,
                "mailbox_ref": mailbox_ref,
                "action": "release",
            }),
        )
        if released.get("ok") is not True or released.get("resource_state") != "released":
            raise RuntimeError("release_not_confirmed")
        print("verification_code_probe=passed")
        print("inbound_rows=1")
        print("code_match=true")
        print("response_fields=4")
        print("release_state=released")
    finally:
        rows = d1(
            "SELECT account_id FROM gateway_mailbox_allocation WHERE natural_key = ?",
            [natural_key],
        )
        if len(rows) == 1:
            account_id = rows[0]["account_id"]
        if account_id is not None:
            d1("DELETE FROM email WHERE account_id = ?", [account_id])
        d1(
            "DELETE FROM gateway_mailbox_operation WHERE allocation_id = ?",
            [binding["allocation_id"]],
        )
        d1(
            "DELETE FROM gateway_mailbox_allocation WHERE natural_key = ?",
            [natural_key],
        )
        if account_id is not None:
            d1("DELETE FROM account WHERE account_id = ?", [account_id])
        counts = {
            "email": d1(
                "SELECT COUNT(*) AS count FROM email WHERE message_id = ?",
                [f"<codex-verification-{run_id}@example.invalid>"],
            )[0]["count"],
            "allocation": d1(
                "SELECT COUNT(*) AS count FROM gateway_mailbox_allocation WHERE natural_key = ?",
                [natural_key],
            )[0]["count"],
            "operation": d1(
                "SELECT COUNT(*) AS count FROM gateway_mailbox_operation WHERE allocation_id = ?",
                [binding["allocation_id"]],
            )[0]["count"],
        }
        if any(counts.values()):
            raise RuntimeError("probe_cleanup_incomplete")
        print("cleanup_counts=0/0/0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
