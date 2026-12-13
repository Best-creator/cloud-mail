#!/usr/bin/env python3
"""Read-only Cloudflare capability inventory for domain-mail management."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections import Counter


BASE = "https://api.cloudflare.com/client/v4"
TOKEN = os.environ["CLOUDFLARE_API_TOKEN"]
ACCOUNT = os.environ["CLOUDFLARE_ACCOUNT_ID"]
CUSTOM_DOMAIN = os.environ["CUSTOM_DOMAIN"]


def get(path):
    request = urllib.request.Request(
        BASE + path,
        headers={
            "Authorization": "Bearer " + TOKEN,
            "Accept": "application/json",
            "User-Agent": "CodexCloudflareMailAudit/1.0",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        raw = error.read(4096)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {}
        return error.code, payload


def main():
    report = {}
    status, payload = get("/user/tokens/verify")
    report["token_verify"] = {
        "http": status,
        "status": (payload.get("result") or {}).get("status")
        if isinstance(payload.get("result"), dict) else None,
    }

    status, payload = get(f"/zones?per_page=50&account.id={ACCOUNT}")
    zones = payload.get("result", []) if isinstance(payload.get("result"), list) else []
    report["zones"] = {
        "http": status,
        "count": len(zones),
        "target_visible": any(zone.get("name") == CUSTOM_DOMAIN for zone in zones),
    }
    target = next((zone for zone in zones if zone.get("name") == CUSTOM_DOMAIN), None)
    if target:
        zone_id = target["id"]
        status, payload = get(f"/zones/{zone_id}/email/routing")
        result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
        report["email_routing"] = {
            "http": status,
            "enabled": result.get("enabled"),
            "status": result.get("status"),
        }
        status, payload = get(f"/zones/{zone_id}/email/routing/rules?per_page=100")
        rules = payload.get("result", []) if isinstance(payload.get("result"), list) else []
        report["email_routing_rules"] = {
            "http": status,
            "count": len(rules),
            "enabled_count": sum(rule.get("enabled") is True for rule in rules),
        }
        status, payload = get(f"/zones/{zone_id}/dns_records?per_page=100")
        records = payload.get("result", []) if isinstance(payload.get("result"), list) else []
        report["dns_records"] = {
            "http": status,
            "count": len(records),
            "by_type": dict(sorted(Counter(
                str(record.get("type")) for record in records
            ).items())),
        }

    status, payload = get(f"/accounts/{ACCOUNT}/workers/domains?per_page=100")
    domains = payload.get("result", []) if isinstance(payload.get("result"), list) else []
    report["worker_domains"] = {
        "http": status,
        "count": len(domains),
        "target_bound": any(item.get("hostname") == CUSTOM_DOMAIN for item in domains),
    }

    status, payload = get(f"/accounts/{ACCOUNT}/d1/database?page=1&per_page=100")
    databases = payload.get("result", []) if isinstance(payload.get("result"), list) else []
    report["d1"] = {
        "http": status,
        "count": len(databases),
        "cloud_mail_named": sum(item.get("name") == "cloud-mail" for item in databases),
    }
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
