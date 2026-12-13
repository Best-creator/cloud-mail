#!/usr/bin/env python3
"""仅在 Actions 内只读核验 Cloud Mail 当前绑定，输出固定白名单证据。"""
from __future__ import annotations

import datetime as dt
import hashlib
import http.client
import json
import os
import re
import signal
import socket
import ssl
import sys
import time


API_HOST = "api.cloudflare.com"
HOSTNAME = "jiejiegao.indevs.in"
DEFAULT_SCRIPT_NAME = "cloud-mail"
SOCKET_SECONDS = 8
TOTAL_SECONDS = 45
MAX_RESPONSE_BYTES = 512 * 1024
MAX_DOMAIN_BYTES = 256 * 1024
MAX_DOMAIN_PAGES = 4
MAX_PAGE_ROWS = 100
MAX_ROUTING_PAGES = 3
MAX_ROUTING_ROWS = 150
PREFIX = "CLOUD_MAIL_BINDING_AUDIT_JSON="
ACCOUNT_PATTERN = re.compile(r"[a-fA-F0-9]{32}\Z")
UUID_PATTERN = re.compile(r"[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}\Z")
SERVICE_PATTERN = re.compile(r"[a-z0-9_][a-z0-9_-]{0,62}\Z")
SAFE_BINDING_TYPES = {
    "d1", "D1", "kv_namespace", "r2_bucket", "plain_text", "secret_text",
    "json", "assets", "service", "durable_object_namespace",
}
SAFE_SCRIPT_HANDLERS = {"fetch", "scheduled", "email", "queue", "tail", "trace"}
PATH_PATTERN = re.compile(
    r"/client/v4/accounts/[a-fA-F0-9]{32}/(?:"
    r"workers/domains\?page=[1-4]&per_page=100|"
    r"workers/scripts/[a-z0-9_][a-z0-9_-]{0,62}/deployments|"
    r"workers/scripts/[a-z0-9_][a-z0-9_-]{0,62}/versions"
    r"\?page=1&per_page=20|"
    r"workers/scripts/[a-z0-9_][a-z0-9_-]{0,62}/versions/"
    r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}|"
    r"d1/database(?:\?page=[1-3]&per_page=100)?|"
    r"d1/database/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\Z"
)
ZONE_PATH_PATTERN = re.compile(
    r"/client/v4/zones/[a-fA-F0-9]{32}/(?:"
    r"email/routing/rules\?page=[1-3]&per_page=50&enabled=true|"
    r"email/routing/rules/catch_all|"
    r"workers/routes)\Z"
)


class AuditFailure(Exception):
    """只携带内部固定码及数字状态；不携带上游文本或请求头。"""

    def __init__(self, code, *, http_status=0, error_codes=()):
        self.code = code
        self.http_status = http_status if type(http_status) is int and 100 <= http_status <= 599 else 0
        self.error_codes = [value for value in error_codes
                            if type(value) is int and 0 <= value <= 2147483647][:8]


def require(condition, code):
    if not condition:
        raise AuditFailure(code)


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def uuid(value, code):
    require(isinstance(value, str) and UUID_PATTERN.fullmatch(value), code)
    return value.lower()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def reject_constant(_value):
    raise ValueError("nonfinite_json_constant")


class ReadOnlyClient:
    def __init__(self, account, token, counts):
        require(isinstance(account, str) and ACCOUNT_PATTERN.fullmatch(account), "account_id_invalid")
        require(isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,4096}", token),
                "api_token_invalid")
        self.account = account
        self._token = token
        self.counts = counts
        self.deadline = time.monotonic() + TOTAL_SECONDS
        self.context = ssl.create_default_context()

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "deadline_exceeded")
        return min(SOCKET_SECONDS, remaining)

    def read(self, path, *, domains=False):
        require(PATH_PATTERN.fullmatch(path) or ZONE_PATH_PATTERN.fullmatch(path),
                "request_path_rejected")
        require(self.counts["requests"] < 8, "request_count_exceeded")
        available = MAX_RESPONSE_BYTES - self.counts["response_bytes"]
        if domains:
            available = min(available, MAX_DOMAIN_BYTES - self.counts["domain_response_bytes"])
        require(available > 0, "response_budget_exceeded")
        connection = http.client.HTTPSConnection(API_HOST, port=443,
                                                timeout=self.remaining(), context=self.context)
        self.counts["requests"] += 1
        try:
            # 直接 HTTPSConnection，不读取代理配置，不接受任何重定向或替代主机。
            connection.connect()
            connection.sock.settimeout(self.remaining())
            connection.request("GET", path, headers={"Authorization": "Bearer " + self._token,
                                                     "Accept": "application/json",
                                                     "Accept-Encoding": "identity"})
            connection.sock.settimeout(self.remaining())
            response = connection.getresponse()
            status = response.status
            require(response.getheader("Content-Encoding", "identity").lower() == "identity",
                    "response_encoding_rejected")
            length = response.getheader("Content-Length")
            if length is not None:
                require(length.isascii() and length.isdecimal() and len(length) <= 10,
                        "response_length_invalid")
                require(int(length) <= available, "response_budget_exceeded")
            payload = bytearray()
            while True:
                if connection.sock is not None:
                    connection.sock.settimeout(self.remaining())
                else:
                    self.remaining()
                chunk = response.read(min(16384, available - len(payload) + 1))
                if not chunk:
                    break
                payload.extend(chunk)
                require(len(payload) <= available, "response_budget_exceeded")
            self.counts["response_bytes"] += len(payload)
            if domains:
                self.counts["domain_response_bytes"] += len(payload)
            self.remaining()
            try:
                parsed = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object,
                                    parse_constant=reject_constant)
            except (ValueError, UnicodeError, RecursionError):
                raise AuditFailure("api_json_invalid", http_status=status) from None
            require(isinstance(parsed, dict), "api_envelope_invalid")
            errors = parsed.get("errors", [])
            codes = [entry.get("code") for entry in errors if isinstance(entry, dict)] if isinstance(errors, list) else []
            if status != 200 or parsed.get("success") is not True:
                raise AuditFailure("api_read_failed", http_status=status, error_codes=codes)
            return parsed
        except AuditFailure:
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException, socket.timeout):
            raise AuditFailure("https_read_unavailable") from None
        finally:
            connection.close()

    def get(self, suffix, *, domains=False):
        return self.read("/client/v4/accounts/" + self.account + suffix, domains=domains)


def collect_domain(client, counts):
    matches = []
    total_expected = None
    complete = False
    for page in range(1, MAX_DOMAIN_PAGES + 1):
        envelope = client.get("/workers/domains?page=" + str(page) + "&per_page=100", domains=True)
        counts["domain_pages"] += 1
        rows = envelope.get("result")
        require(isinstance(rows, list) and len(rows) <= MAX_PAGE_ROWS, "domain_list_invalid")
        counts["domain_rows"] += len(rows)
        for entry in rows:
            require(isinstance(entry, dict), "domain_row_invalid")
            if entry.get("hostname") == HOSTNAME:
                matches.append(entry)
        metadata = envelope.get("result_info", {})
        require(isinstance(metadata, dict), "domain_pagination_invalid")
        require(set(metadata) <= {"page", "per_page", "count", "total_count", "total_pages"},
                "domain_pagination_unsupported")
        if "page" in metadata:
            require(type(metadata["page"]) is int and metadata["page"] == page,
                    "domain_pagination_invalid")
        if "total_count" in metadata:
            value = metadata["total_count"]
            require(type(value) is int and 0 <= value <= MAX_DOMAIN_PAGES * MAX_PAGE_ROWS,
                    "domain_pagination_budget_exceeded")
            require(total_expected is None or total_expected == value, "domain_pagination_changed")
            total_expected = value
            require(counts["domain_rows"] <= value, "domain_pagination_invalid")
            if counts["domain_rows"] == value:
                complete = True
        elif not any(key in metadata for key in ("page", "per_page", "total_pages")):
            # 官方 SinglePage 无分页元数据；只接受首批完整列表，不忽略未知游标。
            require(page == 1 and total_expected is None, "domain_pagination_changed")
            complete = True
        elif not rows:
            complete = True
        if complete:
            break
    require(complete, "domain_pagination_incomplete")
    counts["hostname_matches"] = len(matches)
    require(len(matches) == 1, "domain_match_not_unique")
    selected = matches[0]
    # 经典 Domain 响应没有 enabled 字段；存在时必须明确启用，环境必须为 production。
    if "enabled" in selected:
        require(selected["enabled"] is True, "domain_disabled")
        counts["domain_enabled_explicit"] = 1
    require(selected.get("environment") == "production", "domain_environment_unsupported")
    service = selected.get("service")
    require(isinstance(service, str) and SERVICE_PATTERN.fullmatch(service), "domain_service_invalid")
    zone_id = selected.get("zone_id")
    require(isinstance(zone_id, str) and ACCOUNT_PATTERN.fullmatch(zone_id),
            "domain_zone_id_invalid")
    return service, zone_id


def collect_routing_rows(client, zone_id, counts):
    rows = []
    total_expected = None
    complete = False
    for page in range(1, MAX_ROUTING_PAGES + 1):
        envelope = client.read(
            "/client/v4/zones/" + zone_id +
            "/email/routing/rules?page=" + str(page) + "&per_page=50&enabled=true"
        )
        counts["routing_rule_pages"] += 1
        current = envelope.get("result")
        require(isinstance(current, list) and len(current) <= 50, "routing_rule_list_invalid")
        rows.extend(current)
        counts["routing_rule_rows"] += len(current)
        require(len(rows) <= MAX_ROUTING_ROWS, "routing_rule_budget_exceeded")
        metadata = envelope.get("result_info", {})
        require(isinstance(metadata, dict), "routing_rule_pagination_invalid")
        if "total_count" in metadata:
            value = metadata["total_count"]
            require(type(value) is int and 0 <= value <= MAX_ROUTING_ROWS,
                    "routing_rule_pagination_budget_exceeded")
            require(total_expected is None or total_expected == value,
                    "routing_rule_pagination_changed")
            total_expected = value
            if len(rows) == value:
                complete = True
        elif not any(key in metadata for key in ("page", "per_page", "total_pages")):
            require(page == 1 and total_expected is None, "routing_rule_pagination_changed")
            complete = True
        elif not current:
            complete = True
        if complete:
            break
    require(complete, "routing_rule_pagination_incomplete")
    return rows


def action_type(value):
    return value if isinstance(value, str) and value in {"worker", "forward", "drop", "reject"} else "other"


def email_routing(client, service, zone_id, counts):
    report = {
        "status": "not_checked",
        "explicit_rule_count": 0,
        "explicit_worker_action_count": 0,
        "explicit_target_worker_rule_count": 0,
        "catch_all_enabled": False,
        "catch_all_worker_action": False,
        "catch_all_target_matches": False,
    }
    try:
        rows = collect_routing_rows(client, zone_id, counts)
        report["explicit_rule_count"] = len(rows)
        action_counts = {}
        for row in rows:
            require(isinstance(row, dict), "routing_rule_row_invalid")
            actions = row.get("actions")
            require(isinstance(actions, list) and len(actions) <= 10,
                    "routing_rule_actions_invalid")
            target_matches = False
            for action in actions:
                require(isinstance(action, dict), "routing_rule_action_invalid")
                kind = action_type(action.get("type"))
                action_counts[kind] = action_counts.get(kind, 0) + 1
                if kind != "worker":
                    continue
                report["explicit_worker_action_count"] += 1
                values = action.get("value")
                require(isinstance(values, list) and len(values) == 1 and
                        isinstance(values[0], str), "routing_worker_action_invalid")
                if values[0] == service:
                    target_matches = True
            if target_matches:
                report["explicit_target_worker_rule_count"] += 1
        report["action_type_counts"] = dict(sorted(action_counts.items()))

        catch_all = client.read(
            "/client/v4/zones/" + zone_id + "/email/routing/rules/catch_all"
        ).get("result")
        require(isinstance(catch_all, dict), "catch_all_rule_invalid")
        report["catch_all_enabled"] = catch_all.get("enabled") is True
        actions = catch_all.get("actions")
        require(isinstance(actions, list) and len(actions) <= 10,
                "catch_all_actions_invalid")
        for action in actions:
            require(isinstance(action, dict), "catch_all_action_invalid")
            if action.get("type") != "worker":
                continue
            report["catch_all_worker_action"] = True
            values = action.get("value")
            require(isinstance(values, list) and len(values) == 1 and
                    isinstance(values[0], str), "catch_all_worker_action_invalid")
            if values[0] == service:
                report["catch_all_target_matches"] = True
        if report["catch_all_enabled"] and report["catch_all_target_matches"]:
            report["status"] = "catch_all_to_worker"
        elif report["explicit_target_worker_rule_count"] > 0:
            report["status"] = "explicit_rule_to_worker"
        else:
            report["status"] = "worker_target_missing"
    except AuditFailure as failure:
        if failure.http_status != 403:
            raise
        report["status"] = "permission_denied"
        report["http_status"] = 403
        if failure.error_codes:
            report["cloudflare_error_codes"] = failure.error_codes
    return report


def worker_routes(client, service, zone_id, counts):
    report = {
        "status": "not_checked",
        "route_count": 0,
        "target_hostname_route_count": 0,
        "target_hostname_same_service_count": 0,
        "target_hostname_other_service_count": 0,
    }
    try:
        rows = client.read(
            "/client/v4/zones/" + zone_id + "/workers/routes"
        ).get("result")
        require(isinstance(rows, list) and len(rows) <= 1000,
                "worker_routes_invalid")
        counts["worker_route_rows"] = len(rows)
        report["route_count"] = len(rows)
        report["route_shapes"] = []
        other_services = set()
        for row in rows:
            require(isinstance(row, dict), "worker_route_row_invalid")
            pattern = row.get("pattern")
            script = row.get("script")
            require(isinstance(pattern, str) and 1 <= len(pattern) <= 1024,
                    "worker_route_pattern_invalid")
            require(isinstance(script, str) and SERVICE_PATTERN.fullmatch(script),
                    "worker_route_script_invalid")
            report["route_shapes"].append({
                "pattern_sha256": digest(pattern),
                "script_sha256": digest(script),
                "same_service": script == service,
            })
            normalized = pattern.lower()
            if normalized in {HOSTNAME, HOSTNAME + "/*"}:
                report["target_hostname_route_count"] += 1
                if script == service:
                    report["target_hostname_same_service_count"] += 1
                else:
                    report["target_hostname_other_service_count"] += 1
                    other_services.add(digest(script))
        if other_services:
            report["other_service_sha256"] = sorted(other_services)
            report["status"] = "target_hostname_other_service_route"
        else:
            report["status"] = "target_hostname_unshadowed"
    except AuditFailure as failure:
        if failure.http_status != 403:
            raise
        report["status"] = "permission_denied"
        report["http_status"] = 403
        if failure.error_codes:
            report["cloudflare_error_codes"] = failure.error_codes
    return report


def binding_shape(entry):
    if not isinstance(entry, dict):
        return {"object": False, "python_type": type(entry).__name__}
    kind = entry.get("type")
    name = entry.get("name")
    binding = entry.get("binding")
    identifier = entry.get("id")
    database_id = entry.get("database_id")
    safe_keys = {
        "type", "name", "binding", "id", "database_id", "namespace_id",
        "bucket_name", "class_name", "service", "environment",
    }
    return {
        "object": True,
        "keys": sorted(key for key in entry if key in safe_keys),
        "type": kind if isinstance(kind, str) and kind in SAFE_BINDING_TYPES else "other",
        "name_is_db": name == "db",
        "name_is_DB": name == "DB",
        "binding_is_db": binding == "db",
        "binding_is_DB": binding == "DB",
        "has_id": "id" in entry,
        "id_is_uuid": isinstance(identifier, str) and UUID_PATTERN.fullmatch(identifier) is not None,
        "has_database_id": "database_id" in entry,
        "database_id_is_uuid": (
            isinstance(database_id, str) and UUID_PATTERN.fullmatch(database_id) is not None
        ),
    }


def script_handlers(detail, resources):
    script = resources.get("script", {})
    handlers = script.get("handlers") if isinstance(script, dict) else None
    if handlers is None and isinstance(detail.get("metadata"), dict):
        handlers = detail["metadata"].get("handlers")
    require(handlers is None or (isinstance(handlers, list) and len(handlers) <= 20),
            "version_script_handlers_invalid")
    if handlers is None:
        return []
    result = []
    for handler in handlers:
        require(isinstance(handler, str) and 1 <= len(handler) <= 64,
                "version_script_handler_invalid")
        result.append(handler if handler in SAFE_SCRIPT_HANDLERS else "other")
    return sorted(set(result))


def latest_worker_version(client, service, counts):
    requested = os.environ.get("CLOUD_MAIL_VERSION_ID", "").strip()
    if requested:
        counts["version_rows"] = 0
        counts["deployed_versions"] = 1
        return [uuid(requested, "requested_version_id_invalid")]
    result = client.get(
        "/workers/scripts/" + service + "/versions?page=1&per_page=20"
    ).get("result")
    rows = result.get("items") if isinstance(result, dict) else result
    require(isinstance(rows, list) and 0 < len(rows) <= 20,
            "version_list_invalid")
    counts["version_rows"] = len(rows)
    seen = set()
    numbered = []
    dated = []
    for entry in rows:
        require(isinstance(entry, dict), "version_row_invalid")
        version_id = uuid(entry.get("id"), "version_id_invalid")
        require(version_id not in seen, "version_id_duplicate")
        seen.add(version_id)
        number = entry.get("number")
        if type(number) is int and number >= 0:
            numbered.append((number, version_id))
        metadata = entry.get("metadata")
        if isinstance(metadata, dict):
            created = metadata.get("created_on")
            if isinstance(created, str):
                try:
                    timestamp = dt.datetime.fromisoformat(created.replace("Z", "+00:00"))
                except ValueError:
                    timestamp = None
                if timestamp is not None and timestamp.tzinfo is not None:
                    dated.append((timestamp, version_id))
    if len(numbered) == len(rows):
        latest_number = max(number for number, _version_id in numbered)
        selected = [version_id for number, version_id in numbered if number == latest_number]
        require(len(selected) == 1, "latest_version_number_not_unique")
    elif len(dated) == len(rows):
        latest_time = max(timestamp for timestamp, _version_id in dated)
        selected = [version_id for timestamp, version_id in dated if timestamp == latest_time]
        require(len(selected) == 1, "latest_version_time_not_unique")
    else:
        selected = [rows[0]["id"]]
    counts["deployed_versions"] = 1
    return selected


def d1_inventory(client, counts, report):
    rows = []
    total_expected = None
    complete = False
    for page in range(1, 4):
        envelope = client.get(
            "/d1/database?page=" + str(page) + "&per_page=100"
        )
        counts["d1_inventory_pages"] += 1
        current = envelope.get("result")
        require(isinstance(current, list) and len(current) <= 100,
                "d1_inventory_invalid")
        rows.extend(current)
        counts["d1_inventory_rows"] += len(current)
        metadata = envelope.get("result_info", {})
        require(isinstance(metadata, dict), "d1_inventory_pagination_invalid")
        if "total_count" in metadata:
            value = metadata["total_count"]
            require(type(value) is int and 0 <= value <= 300,
                    "d1_inventory_pagination_budget_exceeded")
            require(total_expected is None or total_expected == value,
                    "d1_inventory_pagination_changed")
            total_expected = value
            if len(rows) == value:
                complete = True
        elif not any(key in metadata for key in ("page", "per_page", "total_pages")):
            require(page == 1 and total_expected is None,
                    "d1_inventory_pagination_changed")
            complete = True
        elif not current:
            complete = True
        if complete:
            break
    require(complete, "d1_inventory_pagination_incomplete")
    matches = 0
    for row in rows:
        require(isinstance(row, dict), "d1_inventory_row_invalid")
        require(isinstance(row.get("name"), str) and 1 <= len(row["name"]) <= 255,
                "d1_inventory_name_invalid")
        if row["name"] == DEFAULT_SCRIPT_NAME:
            matches += 1
    report["d1_inventory"] = {
        "database_count": len(rows),
        "cloud_mail_name_count": matches,
        "cloud_mail_name_unique": matches == 1,
    }


def audit(client, report):
    counts = report["counts"]
    service, zone_id = collect_domain(client, counts)
    report["service_sha256"] = digest(service)
    report["script_matches_default_name"] = service == DEFAULT_SCRIPT_NAME
    report["zone_id_sha256"] = digest(zone_id)
    report["email_routing"] = email_routing(client, service, zone_id, counts)
    report["worker_routes"] = worker_routes(client, service, zone_id, counts)
    d1_inventory(client, counts, report)
    versions = latest_worker_version(client, service, counts)
    database_ids = []
    etag_hashes = []
    report["binding_shapes"] = []
    report["script_handlers"] = []
    for version_id in versions:
        detail = client.get("/workers/scripts/" + service + "/versions/" + version_id).get("result")
        require(isinstance(detail, dict), "version_detail_invalid")
        require(uuid(detail.get("id"), "version_detail_id_invalid") == version_id, "version_detail_id_mismatch")
        resources = detail.get("resources")
        require(isinstance(resources, dict), "version_resources_invalid")
        bindings = resources.get("bindings")
        require(isinstance(bindings, list) and len(bindings) <= 100, "version_bindings_invalid")
        report["binding_shapes"].extend(binding_shape(entry) for entry in bindings)
        report["script_handlers"].extend(script_handlers(detail, resources))
        binding_objects = [entry for entry in bindings if isinstance(entry, dict)]
        # 诊断只统计同一对象的字段交集；别名仅用于计数，不能代替下方严格绑定核验。
        candidates = [entry for entry in binding_objects
                      if entry.get("type") in ("d1", "D1")
                      and (entry.get("name") in ("db", "DB")
                           or entry.get("binding") in ("db", "DB"))]
        diagnostics = {
            "version_binding_count": len(bindings),
            "expected_name_db_count": sum(entry.get("name") == "db" for entry in binding_objects),
            "name_DB_count": sum(entry.get("name") == "DB" for entry in binding_objects),
            "type_d1_count": sum(entry.get("type") == "d1" for entry in binding_objects),
            "type_D1_count": sum(entry.get("type") == "D1" for entry in binding_objects),
            "candidate_binding_count": len(candidates),
            "exact_type_name_count": sum(entry.get("type") == "d1" and entry.get("name") == "db"
                                         for entry in binding_objects),
            "type_and_name_alias_count": sum(entry.get("name") in ("db", "DB") for entry in candidates),
            "type_and_binding_alias_count": sum(entry.get("binding") in ("db", "DB") for entry in candidates),
            "binding_property_count": sum("binding" in entry for entry in candidates),
            "id_property_count": sum("id" in entry for entry in candidates),
            "database_id_property_count": sum("database_id" in entry for entry in candidates),
        }
        for name, value in diagnostics.items():
            counts[name] = counts.get(name, 0) + value
        matches = [entry for entry in bindings if isinstance(entry, dict)
                   and entry.get("type") == "d1" and entry.get("name") == "db"]
        require(len(matches) == 1, "version_db_binding_not_unique")
        database_ids.append(uuid(matches[0].get("id"), "version_db_id_invalid"))
        script = resources.get("script", {})
        require(isinstance(script, dict), "version_script_metadata_invalid")
        if "etag" in script:
            etag = script["etag"]
            require(isinstance(etag, str) and 0 < len(etag) <= 1024, "version_etag_invalid")
            etag_hashes.append(digest(etag))
        counts["version_details_verified"] += 1
    report["script_handlers"] = sorted(set(report["script_handlers"]))
    report["email_handler_present"] = "email" in report["script_handlers"]
    require(len(set(database_ids)) == 1, "deployed_versions_db_binding_differs")
    database_id = database_ids[0]
    metadata = client.get("/d1/database/" + database_id).get("result")
    require(isinstance(metadata, dict), "d1_metadata_invalid")
    require(uuid(metadata.get("uuid"), "d1_metadata_id_invalid") == database_id, "d1_metadata_id_mismatch")
    counts["d1_metadata_verified"] = 1
    report["version_id_sha256"] = [digest(version_id) for version_id in versions]
    report["script_etag_sha256"] = etag_hashes
    report["d1_id_sha256"] = digest(database_id)
    report["status"] = "current_domain_worker_versions_d1_binding_verified"


def deadline_alarm(_signum, _frame):
    raise AuditFailure("deadline_exceeded")


def main():
    report = {
        "observed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": "not_started", "hostname": HOSTNAME,
        "counts": {"requests": 0, "response_bytes": 0, "domain_response_bytes": 0,
                   "domain_pages": 0, "domain_rows": 0, "hostname_matches": 0,
                   "domain_enabled_explicit": 0, "routing_rule_pages": 0,
                   "routing_rule_rows": 0, "d1_inventory_pages": 0,
                   "d1_inventory_rows": 0, "worker_route_rows": 0,
                   "version_rows": 0,
                   "deployed_versions": 0, "version_details_verified": 0, "d1_metadata_verified": 0},
    }
    armed = False
    previous_handler = None
    exit_code = 2
    try:
        # 本机离线验证不触碰真实凭据；生产身份仅允许在手动 Actions 环境读取。
        require(os.environ.get("GITHUB_ACTIONS") == "true", "actions_context_required")
        if hasattr(signal, "setitimer"):
            previous_handler = signal.signal(signal.SIGALRM, deadline_alarm)
            signal.setitimer(signal.ITIMER_REAL, TOTAL_SECONDS)
            armed = True
        account = os.environ.get("CF_ACCOUNT_ID") or os.environ.get("CLOUDFLARE_ACCOUNT_ID")
        token = os.environ.get("CLOUDFLARE_API_TOKEN")
        client = ReadOnlyClient(account, token, report["counts"])
        audit(client, report)
        exit_code = 0
    except AuditFailure as failure:
        report["status"] = failure.code
        if failure.http_status:
            report["http_status"] = failure.http_status
        if failure.error_codes:
            report["cloudflare_error_codes"] = failure.error_codes
    except Exception:
        report["status"] = "audit_unavailable"
    finally:
        if armed:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous_handler)
    print(PREFIX + json.dumps(report, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
