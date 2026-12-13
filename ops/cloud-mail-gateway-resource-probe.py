#!/usr/bin/env python3
"""Exercise one guarded Cloud Mail resource allocation and clean it up."""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request


ROOT = "https://" + os.environ["CUSTOM_DOMAIN"]
RESOURCE_API = ROOT + "/api/gateway-resource/v1"
D1_API = (
    "https://api.cloudflare.com/client/v4/accounts/"
    + os.environ["CLOUDFLARE_ACCOUNT_ID"]
    + "/d1/database/"
    + os.environ["D1_DATABASE_ID"]
    + "/query"
)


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
        "User-Agent": "CodexCloudMailResourceProbe/1.0",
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
            payload = {"ok": False, "error": "http_error"}
        content_type = (error.headers.get("Content-Type") or "").split(";", 1)[0]
        top_keys = sorted(payload.keys()) if isinstance(payload, dict) else []
        error_codes = [
            item.get("code") for item in payload.get("errors", [])
            if isinstance(item, dict)
        ] if isinstance(payload, dict) and isinstance(payload.get("errors"), list) else []
        message_codes = [
            item.get("code") for item in payload.get("messages", [])
            if isinstance(item, dict)
        ] if isinstance(payload, dict) and isinstance(payload.get("messages"), list) else []
        print(
            "gateway_http_error",
            error.code,
            "content_type=" + (content_type or "missing"),
            "cf_mitigated=" + (error.headers.get("cf-mitigated") or "none"),
            "body_bytes=" + str(len(raw)),
            "json_error=" + str(payload.get("error")),
            "keys=" + ",".join(top_keys),
            "success=" + str(payload.get("success")),
            "error_codes=" + ",".join(str(code) for code in error_codes),
            "message_codes=" + ",".join(str(code) for code in message_codes),
            "error_name=" + str(payload.get("error_name")),
            "error_category=" + str(payload.get("error_category")),
            "cloudflare_error=" + str(payload.get("cloudflare_error")),
            "owner_action_required=" + str(payload.get("owner_action_required")),
            "retryable=" + str(payload.get("retryable")),
        )
        raise RuntimeError(f"gateway:{error.code}:{payload.get('error')}") from None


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


def main():
    run_id = os.environ["GITHUB_RUN_ID"]
    domains = json.loads(os.environ["GATEWAY_RESOURCE_DOMAINS"])
    domain = "jiejiegao.indevs.in" if "jiejiegao.indevs.in" in domains else domains[0]
    token = os.environ["GATEWAY_RESOURCE_TOKEN"]
    now = int(time.time())
    natural_key = "probe-" + run_id
    operation_id = "op:probe:create:" + run_id
    revoke_operation_id = "op:probe:revoke:" + run_id
    binding = {
        "allocation_id": "allocation:probe:" + run_id,
        "grant_id": "grant:probe:" + run_id,
        "principal_id": "agent:probe",
        "project_id": "project:probe",
        "grant_revision": 1,
    }
    account_id = None
    try:
        created = request_json(
            RESOURCE_API + "/mailboxes",
            token=token,
            body=signed({
                "provider_id": "provider:cloud-mail",
                "operation_id": operation_id,
                **binding,
                "mailbox_domain": domain,
                "mailbox_mode": "temporary_inbox",
                "lease_mode": "temporary",
                "expires_at": now + 600,
                "natural_key": natural_key,
            }),
        )
        if created.get("ok") is not True or created.get("outcome") != "confirmed":
            raise RuntimeError("create_not_confirmed")
        mailbox_ref = created["mailbox_ref"]
        if created.get("resource_state") != "active":
            raise RuntimeError("create_not_active")

        inspected = request_json(
            RESOURCE_API + "/mailboxes/inspect",
            token=token,
            body={"provider_id": "provider:cloud-mail", "mailbox_ref": mailbox_ref},
        )
        if inspected.get("ok") is not True or inspected.get("state") != "active":
            raise RuntimeError("inspect_not_active")

        revoked = request_json(
            RESOURCE_API + "/mailboxes/terminate",
            token=token,
            body=signed({
                "provider_id": "provider:cloud-mail",
                "operation_id": revoke_operation_id,
                **binding,
                "mailbox_ref": mailbox_ref,
                "action": "revoke",
            }),
        )
        if revoked.get("ok") is not True or revoked.get("resource_state") != "revoked":
            raise RuntimeError("revoke_not_confirmed")

        rows = d1(
            "SELECT account_id, state FROM gateway_mailbox_allocation WHERE natural_key = ?",
            [natural_key],
        )
        if len(rows) != 1 or rows[0].get("state") != "revoked":
            raise RuntimeError("d1_revoke_mismatch")
        account_id = rows[0]["account_id"]
        print("gateway_resource_probe=passed")
        print("created_state=active")
        print("revoked_state=revoked")
        print("d1_state=revoked")
    finally:
        if account_id is None:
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
        cleanup_counts = {
            "allocation": d1(
                "SELECT COUNT(*) AS count FROM gateway_mailbox_allocation WHERE natural_key = ?",
                [natural_key],
            )[0]["count"],
            "operation": d1(
                "SELECT COUNT(*) AS count FROM gateway_mailbox_operation WHERE allocation_id = ?",
                [binding["allocation_id"]],
            )[0]["count"],
            "account": d1(
                "SELECT COUNT(*) AS count FROM account WHERE account_id = ?",
                [account_id],
            )[0]["count"] if account_id is not None else 0,
        }
        if any(cleanup_counts.values()):
            raise RuntimeError("probe_cleanup_incomplete")
        print("cleanup_counts=0/0/0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
