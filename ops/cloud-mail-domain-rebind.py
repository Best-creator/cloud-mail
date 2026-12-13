#!/usr/bin/env python3
"""Recreate the exact Cloud Mail custom domain on the current Worker."""
from __future__ import annotations

import json
import os
import time
import urllib.request


BASE_URL = "https://api.cloudflare.com/client/v4/accounts/" + os.environ["CLOUDFLARE_ACCOUNT_ID"]
TOKEN = os.environ["CLOUDFLARE_API_TOKEN"]
HOSTNAME = os.environ["CUSTOM_DOMAIN"]


def call(method, path, body=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        BASE_URL + path,
        method=method,
        data=data,
        headers={
            "Authorization": "Bearer " + TOKEN,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if payload.get("success") is not True:
        raise RuntimeError("cloudflare_api_failed")
    return payload


def main():
    domains = call("GET", "/workers/domains?page=1&per_page=100")["result"]
    matches = [entry for entry in domains if entry.get("hostname") == HOSTNAME]
    if len(matches) != 1:
        raise RuntimeError("domain_binding_not_unique")
    existing = matches[0]
    if existing.get("service") != "cloud-mail" or existing.get("enabled") is not True:
        raise RuntimeError("domain_binding_invalid")

    domain_id = existing.get("id")
    payload = {
        "enabled": True,
        "hostname": HOSTNAME,
        "previews_enabled": False,
        "service": "cloud-mail",
        "zone_id": existing["zone_id"],
        "zone_name": existing["zone_name"],
    }
    call("DELETE", "/workers/domains/" + domain_id)
    print("Cloud Mail custom domain detached.")

    for attempt in range(1, 4):
        try:
            result = call("PUT", "/workers/domains", payload).get("result", {})
            if (
                result.get("hostname") == HOSTNAME
                and result.get("service") == "cloud-mail"
                and result.get("enabled") is True
            ):
                print("Cloud Mail custom domain reattached.")
                return 0
        except Exception:
            if attempt == 3:
                raise
        time.sleep(attempt)
    raise RuntimeError("domain_reattach_unconfirmed")


if __name__ == "__main__":
    raise SystemExit(main())
