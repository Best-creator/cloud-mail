#!/usr/bin/env python3
"""Read-only checks before adding the Cloud Mail gateway resource schema."""
from __future__ import annotations

import json
import os
import urllib.request


API = (
    "https://api.cloudflare.com/client/v4/accounts/"
    + os.environ["CLOUDFLARE_ACCOUNT_ID"]
    + "/d1/database/"
    + os.environ["D1_DATABASE_ID"]
    + "/query"
)


def query(sql, params=None):
    body = {"sql": sql}
    if params is not None:
        body["params"] = params
    request = urllib.request.Request(
        API,
        method="POST",
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Authorization": "Bearer " + os.environ["CLOUDFLARE_API_TOKEN"],
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if payload.get("success") is not True:
        raise RuntimeError("d1_query_failed")
    first = payload.get("result", [{}])[0]
    if first.get("success") is not True:
        raise RuntimeError("d1_statement_failed")
    return first.get("results", [])


def main():
    expect_applied = os.environ.get("EXPECT_APPLIED") == "1"
    account_counts = query(
        "SELECT COUNT(*) AS accounts, COUNT(DISTINCT lower(email)) AS unique_emails "
        "FROM account"
    )[0]
    duplicate_groups = query(
        "SELECT COUNT(*) AS count FROM ("
        "SELECT lower(email) FROM account GROUP BY lower(email) HAVING COUNT(*) > 1)"
    )[0]
    columns = {row["name"] for row in query("PRAGMA table_info('account')")}
    existing = {
        row["name"]
        for row in query(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name LIKE 'gateway_%' ORDER BY name"
        )
    }
    required_columns = {
        "account_id", "email", "user_id", "is_del", "status",
        "name", "all_receive", "sort",
    }
    admin_user_id = None
    if os.environ.get("ADMIN"):
        rows = query(
            "SELECT user_id FROM user WHERE email = ? AND is_del = 0 LIMIT 1",
            [os.environ["ADMIN"]],
        )
        if len(rows) == 1:
            admin_user_id = rows[0].get("user_id")
    if expect_applied:
        schema_version = query(
            "SELECT version FROM gateway_resource_schema LIMIT 1"
        )
        index = query(
            "SELECT name FROM pragma_index_list('account') "
            "WHERE name = 'idx_account_email_nocase' AND \"unique\" = 1"
        )
        expected_tables = {
            "gateway_resource_schema",
            "gateway_mailbox_allocation",
            "gateway_mailbox_operation",
        }
        status = (
            duplicate_groups["count"] == 0
            and account_counts["accounts"] == account_counts["unique_emails"]
            and required_columns <= columns
            and existing == expected_tables
            and schema_version == [{"version": 1}]
            and index == [{"name": "idx_account_email_nocase"}]
        )
        print(json.dumps({
            "status": "verified" if status else "blocked",
            "account_count": account_counts["accounts"],
            "duplicate_email_group_count": duplicate_groups["count"],
            "schema_version_verified": schema_version == [{"version": 1}],
            "unique_email_index_verified": index == [{"name": "idx_account_email_nocase"}],
            "gateway_tables_verified": existing == expected_tables,
            "admin_user_id": admin_user_id,
            "values_returned": False,
        }, ensure_ascii=True, sort_keys=True))
        return 0 if status else 2
    result = {
        "status": "ready" if (
            duplicate_groups["count"] == 0
            and account_counts["accounts"] == account_counts["unique_emails"]
            and required_columns <= columns
            and not existing
        ) else "blocked",
        "account_count": account_counts["accounts"],
        "unique_email_count": account_counts["unique_emails"],
        "duplicate_email_group_count": duplicate_groups["count"],
        "required_columns_present": required_columns <= columns,
        "missing_required_columns": sorted(required_columns - columns),
        "existing_gateway_tables": sorted(existing),
        "admin_user_id": admin_user_id,
        "values_returned": False,
    }
    print(json.dumps(result, ensure_ascii=True, sort_keys=True))
    return 0 if result["status"] == "ready" else 2


if __name__ == "__main__":
    raise SystemExit(main())
