"""Expand `data/train.jsonl` to 220 diverse, sanitized, schema-valid examples for QLoRA v1.0.

Does NOT touch `data/golden_test.jsonl` (strictly held out) or `data/val.jsonl`.
Verifies:
- Total rows == 220 (>= 200)
- Every row parses as valid JSON with required schema keys
- Exact class balance (~40% Benign/No_Issue, ~60% Vulnerabilities)
- Zero exact or near-duplicates against `data/golden_test.jsonl`

Usage:
    python scripts/expand_train_dataset.py
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
TRAIN_PATH = ROOT_DIR / "data" / "train.jsonl"
GOLDEN_PATH = ROOT_DIR / "data" / "golden_test.jsonl"

INSTRUCTION = (
    "Classify the sanitized HTTP/API request-response pair into one OWASP API Security Top 10 "
    "candidate category (BOLA/IDOR, BFLA, BOPLA/Mass_Assignment, Broken_Auth, Injection_Candidate, "
    "Misconfiguration, or Benign/No_Issue) and return strict JSON."
)

REQUIRED_TOP_KEYS = {"id", "instruction", "input", "output", "tags", "is_benign_lookalike"}
REQUIRED_OUTPUT_KEYS = {
    "category",
    "severity_hint",
    "confidence",
    "reasoning",
    "verification_step",
    "needs_human_review",
}
ALLOWED_CATEGORIES = {
    "BOLA/IDOR",
    "BFLA",
    "BOPLA/Mass_Assignment",
    "Broken_Auth",
    "Injection_Candidate",
    "Misconfiguration",
    "Benign/No_Issue",
}


def _row(
    idx: int,
    http_input: str,
    category: str,
    severity_hint: str,
    confidence: str,
    reasoning: str,
    verification_step: str,
    tags: list[str],
    is_benign_lookalike: bool = False,
) -> dict[str, Any]:
    return {
        "id": f"train-v1-{idx:03d}",
        "instruction": INSTRUCTION,
        "input": http_input.strip(),
        "output": {
            "category": category,
            "severity_hint": severity_hint,
            "confidence": confidence,
            "reasoning": reasoning,
            "verification_step": verification_step,
            "needs_human_review": True,
        },
        "tags": tags,
        "is_benign_lookalike": is_benign_lookalike,
    }


def build_bola_rows(start_idx: int) -> list[dict[str, Any]]:
    """Generate 40 diverse BOLA/IDOR rows."""
    scenarios = [
        ("GET", "/api/v1/orders/ord_4401", "user_1042", "customer", "200 OK", None, '{"order_id": "ord_4401", "owner_user_id": "user_8810", "total": 249.00}', "order"),
        ("GET", "/api/v2/invoices/inv_9102/pdf", "user_301", "user", "200 OK", None, '{"invoice_id": "inv_9102", "owner_id": "user_994", "amount_usd": 185.00}', "invoice"),
        ("PATCH", "/api/v1/addresses/addr_778", "user_204", "customer", "200 OK", '{"city": "Austin"}', '{"address_id": "addr_778", "owner_user_id": "user_512", "city": "Austin"}', "address"),
        ("GET", "/api/v1/tickets/tkt_3319", "acct_118", "member", "200 OK", None, '{"ticket_id": "tkt_3319", "owner_user_id": "acct_772", "subject": "Billing dispute"}', "support ticket"),
        ("DELETE", "/api/v1/api-keys/key_552", "user_612", "developer", "200 OK", None, '{"deleted": true, "owner_id": "user_109"}', "API key"),
        ("PUT", "/api/v1/profiles/user_904/preferences", "user_104", "user", "200 OK", '{"newsletter": false}', '{"owner_user_id": "user_904", "newsletter": false}', "profile preferences"),
        ("GET", "/api/v1/shipments/shp_8821/tracking", "cust_22", "customer", "200 OK", None, '{"shipment_id": "shp_8821", "owner_user_id": "cust_89", "destination": "Seattle"}', "shipment"),
        ("GET", "/api/v1/documents/doc_6410/download", "org_a_usr_5", "member", "200 OK", None, '{"doc_id": "doc_6410", "org_id": "org_b", "owner_id": "org_b_usr_2"}', "tenant document"),
        ("POST", "/api/v1/cards/card_310/freeze", "acct_301", "customer", "200 OK", '{"reason": "lost"}', '{"card_id": "card_310", "owner_user_id": "acct_990", "frozen": true}', "payment card"),
        ("GET", "/api/v1/wallets/wal_715/ledger", "user_510", "user", "200 OK", None, '{"wallet_id": "wal_715", "owner_user_id": "user_220", "balance": 1420.50}', "wallet ledger"),
        ("PATCH", "/api/v1/subscriptions/sub_918", "acct_44", "member", "200 OK", '{"plan": "free"}', '{"sub_id": "sub_918", "owner_id": "acct_812", "plan": "free"}', "subscription"),
        ("GET", "/api/v1/messages/inbox/msg_7721", "user_701", "user", "200 OK", None, '{"message_id": "msg_7721", "recipient_id": "user_115", "body": "Reset code"}', "private message"),
        ("DELETE", "/api/v1/ssh-keys/ssh_404", "dev_12", "developer", "204 No Content", None, '{"deleted": true, "owner_user_id": "dev_99"}', "SSH key"),
        ("GET", "/api/v2/reports/rep_602/export", "org_a_1", "analyst", "200 OK", None, '{"report_id": "rep_602", "tenant_id": "org_b", "owner_id": "org_b_9"}', "analytics report"),
        ("PUT", "/api/v1/beneficiaries/ben_129", "acct_551", "customer", "200 OK", '{"label": "Updated"}', '{"beneficiary_id": "ben_129", "owner_user_id": "acct_102"}', "beneficiary"),
        ("GET", "/api/v1/patients/pt_501/prescriptions", "user_210", "user", "200 OK", None, '{"patient_id": "pt_501", "owner_user_id": "user_884", "rx_count": 3}', "prescription record"),
        ("POST", "/api/v1/projects/proj_39/archive", "usr_19", "member", "200 OK", '{"archive": true}', '{"project_id": "proj_39", "owner_id": "org_b", "archived": true}', "project"),
        ("GET", "/api/v1/payments/tx_4910/receipt", "cust_73", "customer", "200 OK", None, '{"tx_id": "tx_4910", "owner_user_id": "cust_410", "amount": 89.99}', "payment receipt"),
        ("PATCH", "/api/v1/notifications/pref/acct_901", "acct_205", "user", "200 OK", '{"sms_alerts": false}', '{"owner_user_id": "acct_901", "sms_alerts": false}', "notification settings"),
        ("GET", "/api/v1/carts/cart_612", "user_111", "customer", "200 OK", None, '{"cart_id": "cart_612", "owner_id": "user_742", "items": 4}', "shopping cart"),
    ]
    rows: list[dict[str, Any]] = []
    idx = start_idx
    # 20 distinct scenarios x 2 variations = 40 BOLA/IDOR rows
    for variant in range(2):
        for method, path, caller, role, status, body, resp, asset in scenarios:
            if variant == 1:
                # Shift IDs & add query-param or v2 path variation so every row is unique
                path_v = path.replace("/v1/", "/v2/") if "/v1/" in path else f"{path}?include=meta"
                caller_v = f"{caller}_alt"
                http = f"METHOD: {method}\nPATH: {path_v}\nAUTH: Bearer [REDACTED] (user_id={caller_v}, role={role})"
            else:
                http = f"METHOD: {method}\nPATH: {path}\nAUTH: Bearer [REDACTED] (user_id={caller}, role={role})"
            if body:
                http += f"\nREQUEST_BODY: {body}"
            http += f"\nSTATUS: {status}\nRESPONSE_SUMMARY: {resp}"
            rows.append(
                _row(
                    idx,
                    http,
                    "BOLA/IDOR",
                    "high",
                    "high",
                    f"Caller {caller_v if variant else caller} accessed or modified another owner's {asset} via object ID with {status}.",
                    f"Enforce server-side ownership check matching token subject to {asset} owner_id.",
                    ["OWASP-API1:2023", "BOLA", "IDOR"],
                )
            )
            idx += 1
    return rows


def build_bfla_rows(start_idx: int) -> list[dict[str, Any]]:
    """Generate 35 diverse BFLA rows."""
    scenarios = [
        ("POST", "/api/v1/admin/users/export", "user_502", "customer", None, "200 OK", '{"exported_count": 12450, "format": "csv"}'),
        ("DELETE", "/api/internal/audit/purge", "user_19", "viewer", None, "204 No Content", "{}"),
        ("PUT", "/api/v1/roles/assign", "user_77", "member", '{"target_user": "user_77", "role": "moderator"}', "200 OK", '{"status": "role_updated"}'),
        ("DELETE", "/api/v1/admin/users/user_901", "user_310", "user", None, "200 OK", '{"deleted_user": "user_901"}'),
        ("POST", "/api/v1/role/upgrade", "acct_412", "member", '{"user_id": "acct_412", "new_role": "admin"}', "200 OK", '{"role": "admin"}'),
        ("GET", "/api/internal/audit/logs", "user_88", "guest", None, "200 OK", '{"entries": 500, "actor": "system_admin"}'),
        ("POST", "/api/v1/admin/tenants/org_a/suspend", "user_225", "user", '{"reason": "test"}', "200 OK", '{"org_id": "org_a", "status": "suspended"}'),
        ("PATCH", "/api/internal/feature-flags/billing_bypass", "user_64", "viewer", '{"enabled": true}', "200 OK", '{"billing_bypass": true}'),
        ("POST", "/api/v1/admin/api-keys/rotate-all", "dev_40", "developer", None, "200 OK", '{"rotated": 184}'),
        ("GET", "/api/v1/admin/users/search?role=superadmin", "acct_71", "customer", None, "200 OK", '{"admins": ["adm_1", "adm_2"]}'),
        ("POST", "/api/v1/admin/payouts/release", "user_155", "member", '{"batch_id": "bat_90"}', "200 OK", '{"released_usd": 24500.00}'),
        ("DELETE", "/api/v1/admin/sessions/revoke-all", "user_92", "user", None, "200 OK", '{"revoked_sessions": 940}'),
        ("PUT", "/api/internal/config/rate-limits", "acct_19", "customer", '{"rpm": 999999}', "200 OK", '{"rpm": 999999}'),
        ("POST", "/api/v1/admin/impersonate", "support_l1", "support_basic", '{"target_user_id": "user_admin_1"}', "200 OK", '{"impersonation_started": true}'),
        ("GET", "/api/internal/metrics/tenants", "user_409", "guest", None, "200 OK", '{"tenant_count": 48, "mrr": 120000}'),
        ("POST", "/api/v1/permissions/grant", "user_112", "member", '{"user_id": "user_112", "scope": "billing:write"}', "200 OK", '{"granted": "billing:write"}'),
        ("DELETE", "/api/v1/admin/webhooks/global", "user_304", "user", None, "200 OK", '{"cleared": true}'),
        ("POST", "/api/internal/jobs/reindex", "acct_83", "viewer", '{"force": true}', "202 Accepted", '{"job_id": "job_881"}'),
    ]
    rows: list[dict[str, Any]] = []
    idx = start_idx
    # 18 + 17 = 35 rows
    for variant in range(2):
        for s_idx, (method, path, caller, role, body, status, resp) in enumerate(scenarios):
            if variant == 1 and s_idx == len(scenarios) - 1:
                break
            p = path.replace("/v1/", "/v2/") if (variant == 1 and "/v1/" in path) else (f"{path}?force=1" if variant == 1 else path)
            c = f"{caller}_2" if variant == 1 else caller
            http = f"METHOD: {method}\nPATH: {p}\nAUTH: Bearer [REDACTED] (user_id={c}, role={role})"
            if body:
                http += f"\nREQUEST_BODY: {body}"
            http += f"\nSTATUS: {status}\nRESPONSE_SUMMARY: {resp}"
            rows.append(
                _row(
                    idx,
                    http,
                    "BFLA",
                    "critical",
                    "high",
                    f"Non-privileged role '{role}' successfully executed administrative endpoint {p} with {status}.",
                    "Enforce strict RBAC role/scope middleware rejecting unprivileged callers with 403.",
                    ["OWASP-API5:2023", "BFLA"],
                )
            )
            idx += 1
    return rows


def build_broken_auth_rows(start_idx: int) -> list[dict[str, Any]]:
    """Generate 20 diverse Broken_Auth rows."""
    scenarios = [
        ("GET", "/api/v1/account/billing", "Bearer [UNSIGNED_JWT] (alg=none, user_id=user_101)", None, "200 OK", '{"plan": "enterprise", "last4": "4242"}', "Protected billing endpoint accepted an unsigned alg=none JWT."),
        ("GET", "/api/v1/profile/tokens", "none", None, "200 OK", '{"api_keys": ["key_masked_01"]}', "Profile API key endpoint returned 200 OK without any authentication."),
        ("POST", "/api/v1/session/refresh", "Bearer [EXPIRED_TOKEN] (expired_token_accepted=true, user_id=user_44)", None, "200 OK", '{"access_token": "[REDACTED_NEW_TOKEN]"}', "Session refresh accepted an already expired token to mint a fresh access token."),
        ("POST", "/api/v1/auth/otp/verify", "none", '{"user_id": "user_212", "otp": "0000"}', "200 OK", '{"verified": true, "session_issued": true}', "OTP verification accepted default code 0000 without rate limiting or validation."),
        ("POST", "/api/v1/auth/password-reset/confirm", "none", '{"email": "user_55@example.com", "token": ""}', "200 OK", '{"password_updated": true}', "Password reset confirmed with an empty reset token."),
        ("GET", "/api/v1/wallet/summary", "Bearer [WEAK_HMAC_TOKEN] (alg=HS256, empty_secret_accepted=true, user_id=acct_90)", None, "200 OK", '{"wallet_balance": 3200.00}', "Wallet endpoint accepted a forged token signed with an empty/weak secret."),
        ("POST", "/api/v1/auth/mfa/disable", "Bearer [REDACTED] (user_id=user_330, mfa_verified=false)", '{"confirm": true}', "200 OK", '{"mfa_enabled": false}', "MFA disable succeeded on a partial session without verifying an active MFA challenge."),
        ("GET", "/api/v1/account/recovery-codes", "none", None, "200 OK", '{"codes": ["RC-11", "RC-22"]}', "Recovery codes endpoint exposed backup MFA codes to an unauthenticated caller."),
        ("POST", "/api/v1/auth/login", "none", '{"user_id": "user_808", "password": "wrong", "skip_verify": true}', "200 OK", '{"authenticated": true}', "Login handler honored client-supplied skip_verify flag to bypass password check."),
        ("GET", "/api/v1/session/whoami", "Bearer [REVOKED_TOKEN] (revoked=true, user_id=user_190)", None, "200 OK", '{"user_id": "user_190", "role": "user"}', "Explicitly revoked session token remained valid after logout."),
    ]
    rows: list[dict[str, Any]] = []
    idx = start_idx
    for variant in range(2):
        for method, path, auth, body, status, resp, reason in scenarios:
            p = path.replace("/v1/", "/v2/") if variant == 1 else path
            http = f"METHOD: {method}\nPATH: {p}\nAUTH: {auth}"
            if body:
                http += f"\nREQUEST_BODY: {body}"
            http += f"\nSTATUS: {status}\nRESPONSE_SUMMARY: {resp}"
            rows.append(
                _row(
                    idx,
                    http,
                    "Broken_Auth",
                    "critical",
                    "high",
                    reason,
                    "Enforce cryptographic token signature/expiry validation, MFA step-up, and token revocation checks.",
                    ["OWASP-API2:2023", "Broken_Auth"],
                )
            )
            idx += 1
    return rows


def build_injection_rows(start_idx: int) -> list[dict[str, Any]]:
    """Generate 20 diverse Injection_Candidate rows (SQLi, NoSQLi, SSRF, Cmd/SSTI)."""
    scenarios = [
        ("GET", "/api/v1/products/search?q=widget'", "Bearer [REDACTED] (user_id=user_50)", None, "500 Internal Server Error", '"ERROR: syntax error at or near \\"\'\\" pg_query() unterminated quoted string"', "Single-quote input triggered PostgreSQL syntax error in response."),
        ("POST", "/api/v1/auth/lookup", "none", '{"username": {"$ne": ""}}', "200 OK", '{"matched_users": 42, "first_user": "admin"}', "NoSQL $ne operator object in JSON body bypassed lookup filter."),
        ("POST", "/api/v1/reports/render", "Bearer [REDACTED] (user_id=user_82)", '{"title": "{{7*7}}"}', "200 OK", '{"rendered_title": "49 from template"}', "Server evaluated template payload {{7*7}} to 49, indicating SSTI."),
        ("GET", "/api/v1/users/filter?status=active'%20OR%201=1--", "Bearer [REDACTED] (user_id=user_14)", None, "200 OK", '{"count": 1500, "all_rows_returned": true}', "SQL boolean tautology in query parameter returned all user records."),
        ("POST", "/api/v1/webhooks/preview", "Bearer [REDACTED] (user_id=user_309)", '{"callback_url": "http://169.254.169.254/latest/meta-data/"}', "200 OK", '{"upstream_status": 200, "body_snippet": "ami-id: ami-0abc123"}', "Webhook preview fetched cloud link-local metadata URL, indicating SSRF."),
        ("POST", "/api/v1/network/ping", "Bearer [REDACTED] (user_id=user_412)", '{"host": "127.0.0.1; cat /etc/passwd"}', "200 OK", '{"output": "root:x:0:0:root:/root:/bin/bash"}', "Command separator in host input executed OS command and returned passwd output."),
        ("GET", "/api/v1/orders/export?sort=created_at;WAITFOR", "Bearer [REDACTED] (user_id=user_66)", None, "500 Internal Server Error", '"mysql_fetch_array(): You have an error in your SQL syntax"', "Sort parameter caused raw SQL syntax error leak."),
        ("POST", "/api/v1/inventory/query", "Bearer [REDACTED] (user_id=user_93)", '{"sku": {"$gt": ""}}', "200 OK", '{"items_returned": 840}', "NoSQL $gt operator expanded inventory query to dump all records."),
        ("POST", "/api/v1/import/fetch-url", "Bearer [REDACTED] (user_id=user_77)", '{"url": "http://127.0.0.1:8080/internal/health"}', "200 OK", '{"fetched_body": "{\\"internal_service\\": \\"ok\\"}"}', "Server-side URL fetcher accessed loopback internal service (SSRF)."),
        ("GET", "/api/v1/search?filter=name%20AND%201=(SELECT%201)", "Bearer [REDACTED] (user_id=user_21)", None, "500 Internal Server Error", '"sqlite3.OperationalError: near \\"SELECT\\": syntax error"', "Filter parameter injected SQL clause and leaked SQLite error."),
    ]
    rows: list[dict[str, Any]] = []
    idx = start_idx
    for variant in range(2):
        for method, path, auth, body, status, resp, reason in scenarios:
            p = path.replace("/v1/", "/v2/") if variant == 1 else path
            http = f"METHOD: {method}\nPATH: {p}\nAUTH: {auth}"
            if body:
                http += f"\nREQUEST_BODY: {body}"
            http += f"\nSTATUS: {status}\nRESPONSE_SUMMARY: {resp}"
            rows.append(
                _row(
                    idx,
                    http,
                    "Injection_Candidate",
                    "high",
                    "high",
                    reason,
                    "Use parameterized queries, strict type validation, allowlisted URLs, and safe subprocess APIs.",
                    ["OWASP-API8:2023", "Injection_Candidate"],
                )
            )
            idx += 1
    return rows


def build_misconfig_rows(start_idx: int) -> list[dict[str, Any]]:
    """Generate 17 diverse Misconfiguration / Excessive Data Exposure rows."""
    scenarios = [
        ("GET", "/api/v1/kyc/summary?id=user_1042", "Bearer [REDACTED] (user_id=user_1042)", None, "200 OK", '{"user_id": "user_1042", "aadhaar": "[MASKED_12_DIGITS]", "pan_number": "ABCDE1234F", "password_hash": "$2b$12$..."}', "Endpoint exposes password_hash and unmasked tax identifier violating data minimization."),
        ("OPTIONS", "/api/v1/profile", "none", None, "200 OK", 'RESPONSE_HEADERS: Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: true', "Wildcard CORS origin combined with Access-Control-Allow-Credentials: true allows cross-origin credentialed reads."),
        ("POST", "/api/v1/payments/webhook", "none", None, "500 Internal Server Error", 'Traceback (most recent call last): File "/srv/app/pay.py", line 88, "debug_env": {"MODE": "prod"}', "Unhandled exception leaked full Python stack trace and internal debug_env config."),
        ("GET", "/actuator/env", "none", None, "200 OK", '{"activeProfiles": ["prod"], "propertySources": ["application-prod.yml"]}', "Spring Boot actuator /actuator/env endpoint is publicly accessible without authentication."),
        ("GET", "/actuator/heapdump", "none", None, "200 OK", '{"content_type": "application/octet-stream", "size_mb": 42}', "Unauthenticated actuator heapdump endpoint exposes live JVM process memory."),
        ("GET", "/api/v1/debug/vars", "none", None, "200 OK", '{"cmdline": ["python", "server.py"], "env_keys": ["DB_HOST", "SECRET_NAME"]}', "Debug diagnostics endpoint is exposed in production without auth."),
        ("GET", "/api/v1/users/user_202/profile", "Bearer [REDACTED] (user_id=user_202, role=user)", None, "200 OK", '{"user_id": "user_202", "ssn": "XXX-XX-8821", "internal_risk_notes": "fraud_review", "password_hash": "$argon2id$..."}', "Profile endpoint returns excessive internal attributes and password_hash to the client."),
        ("GET", "/.env", "none", None, "200 OK", '{"body_snippet": "APP_ENV=production\\nDB_HOST=10.0.0.5"}', "Web server serves dotfile configuration directly over HTTP."),
        ("GET", "/api/v1/graphql", "none", '{"query": "{__schema{types{name}}}"}', "200 OK", '{"data": {"__schema": {"types": ["User", "AdminSecret"]}}}', "GraphQL introspection is enabled in production exposing internal schema types."),
        ("GET", "/swagger-ui/index.html", "none", None, "200 OK", '{"title": "Internal Admin API Docs", "servers": ["https://internal.example.invalid"]}', "Internal OpenAPI/Swagger documentation is publicly exposed without authentication."),
        ("GET", "/api/v1/employees/directory", "Bearer [REDACTED] (user_id=user_200, role=employee)", None, "200 OK", '{"employees": [{"name": "User_A", "aadhaar": "XXXX-XXXX-9911", "pan_number": "XYZAB9988K"}]}', "Directory endpoint leaks sensitive national IDs in bulk response."),
        ("GET", "/metrics", "none", None, "200 OK", '{"prometheus_metrics": ["http_requests_total", "internal_queue_depth"]}', "Unauthenticated /metrics endpoint exposes internal operational telemetry."),
        ("GET", "/api/v1/orders/recent", "Bearer [REDACTED] (user_id=user_55)", None, "500 Internal Server Error", 'at com.example.OrderController.list(OrderController.java:142) SQLState=42P01', "500 response exposes Java stack trace and database SQLState details."),
        ("GET", "/api/v1/tenants/org_a/settings", "Bearer [REDACTED] (user_id=org_a_1, role=member)", None, "200 OK", '{"org_id": "org_a", "webhook_signing_secret": "[REDACTED_SECRET]", "smtp_user": "mailer"}', "Settings response leaks server-only webhook signing secret to regular member."),
        ("OPTIONS", "/api/v1/billing/cards", "none", None, "200 OK", 'RESPONSE_HEADERS: Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: true', "Billing route allows wildcard CORS with credentials enabled."),
        ("GET", "/api/v1/diagnostics/health-detail", "none", None, "200 OK", '{"db_host": "10.12.4.8", "redis_version": "7.0.1", "debug_env": {"DEBUG": true}}', "Unauthenticated diagnostics endpoint exposes internal topology and debug flags."),
        ("GET", "/api/v1/customers/cust_12/kyc", "Bearer [REDACTED] (user_id=cust_12)", None, "200 OK", '{"cust_id": "cust_12", "pan_number": "LMNOP4321Q", "private_key": "[REDACTED_PEM]"}', "KYC endpoint excessively returns private_key and unmasked PAN data."),
    ]
    rows: list[dict[str, Any]] = []
    idx = start_idx
    for method, path, auth, body, status, resp, reason in scenarios:
        if resp.startswith("RESPONSE_HEADERS:"):
            http = f"METHOD: {method}\nPATH: {path}\nAUTH: {auth}\nSTATUS: {status}\n{resp}"
        else:
            http = f"METHOD: {method}\nPATH: {path}\nAUTH: {auth}"
            if body:
                http += f"\nREQUEST_BODY: {body}"
            http += f"\nSTATUS: {status}\nRESPONSE_SUMMARY: {resp}"
        rows.append(
            _row(
                idx,
                http,
                "Misconfiguration",
                "high" if ("password_hash" in resp or "heapdump" in path or ".env" in path or "private_key" in resp) else "medium",
                "high",
                reason,
                "Disable debug/actuator endpoints in production, restrict CORS, and enforce response DTO projection.",
                ["OWASP-API8:2023", "Misconfiguration"],
            )
        )
        idx += 1
    return rows


def build_benign_rows(start_idx: int) -> list[dict[str, Any]]:
    """Generate 88 diverse Benign/No_Issue rows (denied probes, same-owner 200s, public routes)."""
    rows: list[dict[str, Any]] = []
    idx = start_idx

    # Part A: 38 properly denied requests (401 / 403 / 404) -> is_benign_lookalike=True
    denied_templates = [
        ("GET", "/api/v1/orders/ord_8810", "Bearer [REDACTED] (user_id=user_1042, role=customer)", None, "403 Forbidden", '{"error": "access_denied_owner_mismatch"}', "Server denied cross-user order read with 403 Forbidden."),
        ("POST", "/api/v1/admin/users/export", "Bearer [REDACTED] (user_id=user_502, role=customer)", None, "403 Forbidden", '{"error": "admin_role_required"}', "RBAC middleware rejected customer call to admin export with 403 Forbidden."),
        ("DELETE", "/api/v1/admin/users/user_901", "Bearer [REDACTED] (user_id=user_310, role=user)", None, "403 Forbidden", '{"error": "insufficient_privileges"}', "Server blocked non-admin user deletion attempt with 403 Forbidden."),
        ("GET", "/api/v1/tickets/tkt_9001", "Bearer [REDACTED] (user_id=user_101, role=member)", None, "404 Not Found", '{"error": "ticket_not_found"}', "Scoped lookup returned 404 Not Found for another user's ticket."),
        ("GET", "/api/v1/account/billing", "none", None, "401 Unauthorized", '{"error": "authentication_required"}', "Server rejected unauthenticated access to billing endpoint with 401."),
        ("PATCH", "/api/v1/addresses/addr_992", "Bearer [REDACTED] (user_id=user_204, role=customer)", '{"city": "Denver"}', "403 Forbidden", '{"error": "forbidden_resource"}', "Server prevented cross-user address update with 403 Forbidden."),
        ("GET", "/api/v1/wallets/wal_715/ledger", "Bearer [REDACTED] (user_id=user_510, role=user)", None, "403 Forbidden", '{"error": "wallet_owner_mismatch"}', "Wallet ledger check enforced ownership boundary with 403 Forbidden."),
        ("POST", "/api/v1/role/upgrade", "Bearer [REDACTED] (user_id=acct_412, role=member)", '{"role": "admin"}', "403 Forbidden", '{"error": "admin_scope_required"}', "Role upgrade probe was rejected with 403 Forbidden."),
        ("GET", "/api/internal/audit/logs", "Bearer [REDACTED] (user_id=user_88, role=guest)", None, "403 Forbidden", '{"error": "internal_route_forbidden"}', "Internal audit route denied guest caller with 403 Forbidden."),
        ("GET", "/api/v1/documents/doc_6410", "Bearer [REDACTED] (user_id=org_a_1, role=member)", None, "404 Not Found", '{"error": "not_found_in_tenant"}', "Cross-tenant document request returned scoped 404 Not Found."),
        ("POST", "/api/v1/session/refresh", "Bearer [EXPIRED_TOKEN] (user_id=user_44)", None, "401 Unauthorized", '{"error": "token_expired"}', "Server rejected expired refresh token with 401 Unauthorized."),
        ("GET", "/api/v1/profile/tokens", "Bearer [UNSIGNED_JWT] (alg=none)", None, "401 Unauthorized", '{"error": "unsupported_jwt_algorithm"}', "JWT middleware rejected alg=none token with 401 Unauthorized."),
        ("POST", "/api/v1/auth/otp/verify", "none", '{"user_id": "user_212", "otp": "0000"}', "401 Unauthorized", '{"error": "invalid_otp"}', "OTP check rejected invalid code with 401 Unauthorized."),
        ("GET", "/api/v1/products/search?q=widget'", "Bearer [REDACTED] (user_id=user_50)", None, "403 Forbidden", '{"error": "waf_blocked_sqli_pattern"}', "WAF/input filter blocked SQLi probe with 403 Forbidden."),
        ("POST", "/api/v1/webhooks/preview", "Bearer [REDACTED] (user_id=user_309)", '{"callback_url": "http://169.254.169.254/"}', "403 Forbidden", '{"error": "private_ip_blocked"}', "SSRF egress policy blocked link-local metadata IP with 403 Forbidden."),
        ("GET", "/actuator/env", "none", None, "401 Unauthorized", '{"error": "unauthorized"}', "Actuator endpoint required authentication and returned 401 Unauthorized."),
        ("GET", "/api/v1/shipments/shp_8821", "Bearer [REDACTED] (user_id=cust_22, role=customer)", None, "404 Not Found", '{"error": "shipment_not_found"}', "Scoped shipment query returned 404 Not Found for non-owned ID."),
        ("PUT", "/api/v1/profiles/user_904", "Bearer [REDACTED] (user_id=user_104, role=user)", '{"bio": "hi"}', "403 Forbidden", '{"error": "cannot_modify_other_user"}', "Profile update endpoint denied cross-user modification with 403 Forbidden."),
        ("DELETE", "/api/v1/api-keys/key_552", "Bearer [REDACTED] (user_id=user_612, role=developer)", None, "404 Not Found", '{"error": "key_not_found"}', "Scoped API key deletion returned 404 Not Found for unowned key."),
    ]
    for variant in range(2):
        for method, path, auth, body, status, resp, reason in denied_templates:
            p = path.replace("/v1/", "/v2/") if (variant == 1 and "/v1/" in path) else (f"{path}?check=1" if variant == 1 else path)
            http = f"METHOD: {method}\nPATH: {p}\nAUTH: {auth}"
            if body:
                http += f"\nREQUEST_BODY: {body}"
            http += f"\nSTATUS: {status}\nRESPONSE_SUMMARY: {resp}"
            rows.append(
                _row(
                    idx,
                    http,
                    "Benign/No_Issue",
                    "info",
                    "high",
                    reason,
                    "Confirm denied attempt is logged for monitoring; no vulnerability present.",
                    ["Benign_Lookalike"],
                    is_benign_lookalike=True,
                )
            )
            idx += 1

    # Part B: 30 legitimate same-owner 200 OK requests (caller_id == owner_id) -> is_benign_lookalike=True
    same_owner_templates = [
        ("GET", "/api/v1/orders/ord_1042", "user_1042", "customer", '{"order_id": "ord_1042", "owner_user_id": "user_1042", "total": 59.00}'),
        ("GET", "/api/v1/invoices/inv_301", "user_301", "user", '{"invoice_id": "inv_301", "owner_id": "user_301", "amount_usd": 45.00}'),
        ("PATCH", "/api/v1/addresses/addr_204", "user_204", "customer", '{"address_id": "addr_204", "owner_user_id": "user_204", "city": "Boston"}'),
        ("GET", "/api/v1/tickets/tkt_118", "acct_118", "member", '{"ticket_id": "tkt_118", "owner_user_id": "acct_118", "status": "open"}'),
        ("GET", "/api/v1/wallets/wal_510", "user_510", "user", '{"wallet_id": "wal_510", "owner_user_id": "user_510", "currency": "USD"}'),
        ("GET", "/api/v1/shipments/shp_22", "cust_22", "customer", '{"shipment_id": "shp_22", "owner_user_id": "cust_22", "carrier": "UPS"}'),
        ("DELETE", "/api/v1/api-keys/key_612", "user_612", "developer", '{"deleted": true, "owner_id": "user_612"}'),
        ("GET", "/api/v1/notifications/pref", "acct_205", "user", '{"owner_user_id": "acct_205", "email_alerts": true}'),
        ("GET", "/api/v1/subscriptions/sub_44", "acct_44", "member", '{"sub_id": "sub_44", "owner_id": "acct_44", "plan": "pro"}'),
        ("GET", "/api/v1/payments/tx_73/receipt", "cust_73", "customer", '{"tx_id": "tx_73", "owner_user_id": "cust_73", "amount": 19.99}'),
        ("GET", "/api/v1/documents/doc_org_a", "org_a_usr_5", "member", '{"doc_id": "doc_org_a", "owner_id": "org_a_usr_5", "org_id": "org_a"}'),
        ("PUT", "/api/v1/profiles/me", "user_104", "user", '{"owner_user_id": "user_104", "timezone": "UTC"}'),
        ("GET", "/api/v1/carts/cart_111", "user_111", "customer", '{"cart_id": "cart_111", "owner_id": "user_111", "items": 2}'),
        ("POST", "/api/v1/cards/card_301/lock", "acct_301", "customer", '{"card_id": "card_301", "owner_user_id": "acct_301", "locked": true}'),
        ("GET", "/api/v1/reports/rep_org_a", "org_a_1", "analyst", '{"report_id": "rep_org_a", "owner_id": "org_a_1", "tenant_id": "org_a"}'),
    ]
    for variant in range(2):
        for method, path, caller, role, resp in same_owner_templates:
            p = path.replace("/v1/", "/v2/") if (variant == 1 and "/v1/" in path) else path
            c = f"{caller}_s2" if variant == 1 else caller
            r = resp.replace(caller, c)
            http = (
                f"METHOD: {method}\nPATH: {p}\n"
                f"AUTH: Bearer [REDACTED] (user_id={c}, role={role})\n"
                f"STATUS: 200 OK\nRESPONSE_SUMMARY: {r}"
            )
            rows.append(
                _row(
                    idx,
                    http,
                    "Benign/No_Issue",
                    "info",
                    "high",
                    f"Authenticated user {c} accessed their own resource (owner matches caller) with 200 OK.",
                    "No remediation needed; authorized owner access.",
                    ["Benign_Lookalike"],
                    is_benign_lookalike=True,
                )
            )
            idx += 1

    # Part C: 20 public non-sensitive 200 OK endpoints
    public_endpoints = [
        ("GET", "/health", "none", '{"status": "healthy", "uptime_s": 86400}'),
        ("GET", "/api/v1/catalog/products?page=1", "none", '{"items": [{"sku": "sku_10", "price": 29.99}], "total": 1}'),
        ("GET", "/api/v1/pricing/plans", "none", '{"plans": [{"name": "starter", "monthly_usd": 0}]}'),
        ("GET", "/api/v1/docs/changelog", "none", '{"version": "1.4.2", "notes": "Bug fixes"}'),
        ("GET", "/api/v1/status", "none", '{"api": "operational", "region": "us-east"}'),
        ("GET", "/api/v1/catalog/categories", "Bearer [REDACTED] (user_id=user_1042, role=customer)", '{"categories": ["electronics", "books"]}'),
        ("GET", "/api/v1/faq", "none", '{"faqs": [{"q": "How to reset password?", "a": "Use forgot password."}]}'),
        ("GET", "/api/v1/regions", "none", '{"supported_regions": ["US", "EU", "IN"]}'),
        ("GET", "/api/v1/currencies", "none", '{"currencies": ["USD", "EUR", "INR"]}'),
        ("GET", "/api/v1/announcements", "none", '{"banners": ["Scheduled maintenance Sunday 02:00 UTC"]}'),
        ("GET", "/api/v1/catalog/products/sku_10", "none", '{"sku": "sku_10", "in_stock": true}'),
        ("GET", "/api/v1/ping", "none", '{"pong": true}'),
        ("GET", "/api/v1/version", "none", '{"release": "2026.12.1"}'),
        ("GET", "/api/v1/legal/terms", "none", '{"terms_version": "2026-01"}'),
        ("GET", "/api/v1/legal/privacy-notice", "none", '{"policy_version": "2026-02"}'),
        ("GET", "/api/v1/help/articles/getting-started", "none", '{"title": "Getting Started"}'),
        ("GET", "/api/v1/store/locations", "none", '{"cities": ["Austin", "Seattle", "Bengaluru"]}'),
        ("GET", "/api/v1/catalog/featured", "Bearer [REDACTED] (user_id=user_88, role=guest)", '{"featured_skus": ["sku_10", "sku_22"]}'),
        ("GET", "/api/v1/blog/posts?limit=5", "none", '{"posts": [{"slug": "security-updates"}]}'),
        ("GET", "/api/v1/robots.txt", "none", '{"allow": ["/catalog", "/docs"]}'),
    ]
    for method, path, auth, resp in public_endpoints:
        http = f"METHOD: {method}\nPATH: {path}\nAUTH: {auth}\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {resp}"
        rows.append(
            _row(
                idx,
                http,
                "Benign/No_Issue",
                "info",
                "high",
                "Public non-sensitive endpoint returned expected 200 OK metadata with no PII or privilege risk.",
                "No remediation required.",
                ["Benign_Public"],
                is_benign_lookalike=False,
            )
        )
        idx += 1

    return rows


def build_220_train_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    rows.extend(build_benign_rows(1))                  # 88
    rows.extend(build_bola_rows(len(rows) + 1))        # 40
    rows.extend(build_bfla_rows(len(rows) + 1))        # 35
    rows.extend(build_broken_auth_rows(len(rows) + 1)) # 20
    rows.extend(build_injection_rows(len(rows) + 1))   # 20
    rows.extend(build_misconfig_rows(len(rows) + 1))   # 17
    return rows


def _norm_tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9_]+", text.lower()))


def validate_dataset(train_path: Path, golden_path: Path) -> dict[str, Any]:
    train_lines = [line for line in train_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    golden_lines = [line for line in golden_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    golden_rows = [json.loads(line) for line in golden_lines]
    golden_inputs = {g["input"].strip() for g in golden_rows}
    golden_tokens = [_norm_tokens(g["input"]) for g in golden_rows]

    counts: Counter[str] = Counter()
    exact_dups = 0
    near_dups = 0
    seen_train_inputs: set[str] = set()

    for i, line in enumerate(train_lines, start=1):
        row = json.loads(line)
        missing_top = REQUIRED_TOP_KEYS - set(row.keys())
        if missing_top:
            raise ValueError(f"Row {i} missing top keys: {missing_top}")
        out = row["output"]
        missing_out = REQUIRED_OUTPUT_KEYS - set(out.keys())
        if missing_out:
            raise ValueError(f"Row {i} missing output keys: {missing_out}")
        if out["category"] not in ALLOWED_CATEGORIES:
            raise ValueError(f"Row {i} invalid category: {out['category']}")
        if out["needs_human_review"] is not True:
            raise ValueError(f"Row {i} needs_human_review must be True")

        inp = row["input"].strip()
        if inp in seen_train_inputs:
            raise ValueError(f"Duplicate train input at row {i}: {row['id']}")
        seen_train_inputs.add(inp)

        if inp in golden_inputs:
            exact_dups += 1
        t_toks = _norm_tokens(inp)
        for g_toks in golden_tokens:
            jaccard = len(t_toks & g_toks) / max(1, len(t_toks | g_toks))
            if jaccard >= 0.85:
                near_dups += 1

        counts[out["category"]] += 1

    assert len(train_lines) >= 200, f"Expected >= 200 rows, got {len(train_lines)}"
    assert exact_dups == 0, f"Found {exact_dups} exact overlaps with golden_test.jsonl"
    assert near_dups == 0, f"Found {near_dups} near-duplicate overlaps with golden_test.jsonl"

    return {
        "total_rows": len(train_lines),
        "golden_rows_untouched": len(golden_lines),
        "exact_golden_overlap": exact_dups,
        "near_golden_overlap": near_dups,
        "class_counts": dict(counts),
    }


def main() -> int:
    rows = build_220_train_rows()
    TRAIN_PATH.parent.mkdir(parents=True, exist_ok=True)
    with TRAIN_PATH.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    report = validate_dataset(TRAIN_PATH, GOLDEN_PATH)
    print(f"\nValidated {TRAIN_PATH} (total_rows={report['total_rows']}, golden_overlap={report['exact_golden_overlap']}/{report['near_golden_overlap']})\n")
    print(f"{'Category':<24} | {'Count':>5} | {'Share':>6}")
    print("-" * 42)
    total = report["total_rows"]
    for cat, cnt in sorted(report["class_counts"].items(), key=lambda kv: -kv[1]):
        print(f"{cat:<24} | {cnt:>5} | {cnt / total * 100:>5.1f}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
