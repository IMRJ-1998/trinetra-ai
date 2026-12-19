"""Distillation Dataset Generator for TRINETRA.ai.

Generates 35 diverse starter examples in strict JSONL schema covering:
- OWASP API Security Top 10 (BOLA/IDOR, BFLA, BOPLA/Mass_Assignment, Broken_Auth,
  Injection_Candidate, Misconfiguration)
- Privacy / India DPDP Act & GDPR PII-leak checks
- Benign lookalike hard negatives (Benign/No_Issue)

Splits outputs into:
- `data/train.jsonl` (21 examples)
- `data/val.jsonl` (6 examples)
- `data/golden_test.jsonl` (8 examples)

NOTE ON APPENDING REAL SANITIZED LAB DATA (OWASP Juice Shop / Burp HAR):
1. Export proxy history from OWASP Juice Shop or Burp Suite as `.har`.
2. Strip Authorization headers, cookies, raw JWT secrets, real emails, and internal IPs.
3. Convert each sanitized HTTP pair to the exact JSONL record schema below and append
   ONLY to `data/train.jsonl` (keep `data/golden_test.jsonl` untouched for fair evaluation).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DATA_DIR = ROOT_DIR / "data"

INSTRUCTION = (
    "Classify the sanitized HTTP/API request-response pair into one OWASP API Security Top 10 "
    "candidate category (BOLA/IDOR, BFLA, BOPLA/Mass_Assignment, Broken_Auth, Injection_Candidate, "
    "Misconfiguration, or Benign/No_Issue) and return strict JSON."
)


def _ex(
    idx: int,
    split: str,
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
        "id": f"owasp-{idx:03d}",
        "split": split,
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


def build_starter_examples() -> list[dict[str, Any]]:
    """Return 35 curated, balanced OWASP API + DPDP + benign lookalike examples."""
    return [
        # --- BOLA / IDOR (5 examples: 3 train, 1 val, 1 golden) ---
        _ex(
            1, "train",
            "METHOD: GET\nPATH: /api/v1/orders/98421\nAUTH: Bearer [REDACTED] (user_id=1042, role=customer)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"order_id\": 98421, \"owner_user_id\": 8810, \"total\": 249.00}",
            "BOLA/IDOR", "high", "high",
            "Authenticated customer user_id=1042 retrieved order 98421 belonging to owner_user_id=8810 with HTTP 200.",
            "Verify server-side query enforces WHERE owner_user_id = current_user_id before returning order JSON.",
            ["OWASP-API1:2023", "BOLA", "IDOR"],
        ),
        _ex(
            2, "train",
            "METHOD: GET\nPATH: /api/v2/invoices/INV-5521/pdf\nAUTH: Bearer [REDACTED] (user_id=301, role=user)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"invoice_id\": \"INV-5521\", \"owner_id\": \"994\", \"amount_inr\": 14500}",
            "BOLA/IDOR", "high", "high",
            "Caller user_id=301 downloaded invoice belonging to owner_id=994 without ownership enforcement.",
            "Check document download handler for tenant/user ownership check on invoice lookup.",
            ["OWASP-API1:2023", "BOLA"],
        ),
        _ex(
            3, "train",
            "METHOD: PATCH\nPATH: /api/v1/addresses/addr_778\nAUTH: Bearer [REDACTED] (user_id=204, role=customer)\nREQUEST_BODY: {\"city\": \"Pune\"}\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"address_id\": \"addr_778\", \"owner_user_id\": \"512\", \"city\": \"Pune\"}",
            "BOLA/IDOR", "high", "high",
            "Customer user_id=204 modified shipping address owned by user_id=512 via predictable resource ID.",
            "Require ownership verification on PATCH /api/v1/addresses/{id} prior to update commit.",
            ["OWASP-API1:2023", "BOLA"],
        ),
        _ex(
            4, "val",
            "METHOD: GET\nPATH: /api/v1/patients/pt-882/lab-results\nAUTH: Bearer [REDACTED] (user_id=doc_12, role=user)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"patient_id\": \"pt-882\", \"owner_user_id\": \"4401\", \"test\": \"CBC\"}",
            "BOLA/IDOR", "critical", "high",
            "User doc_12 accessed clinical lab results for owner_user_id=4401 without care-team authorization.",
            "Confirm care-team / patient-consent ACL check on lab-results endpoint.",
            ["OWASP-API1:2023", "HIPAA", "BOLA"],
        ),
        _ex(
            5, "golden",
            "METHOD: DELETE\nPATH: /api/v1/webhooks/wh_903\nAUTH: Bearer [REDACTED] (user_id=org_11, role=member)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"deleted\": true, \"owner_user_id\": \"org_88\"}",
            "BOLA/IDOR", "high", "high",
            "Caller org_11 deleted webhook belonging to org_88 because resource ID ownership was not checked.",
            "Bind webhook deletion query strictly to caller tenant/organization identifier.",
            ["OWASP-API1:2023", "BOLA"],
        ),

        # --- BFLA (5 examples: 3 train, 1 val, 1 golden) ---
        _ex(
            6, "train",
            "METHOD: POST\nPATH: /api/v1/admin/users/export\nAUTH: Bearer [REDACTED] (user_id=502, role=customer)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"exported_count\": 12450, \"format\": \"csv\"}",
            "BFLA", "critical", "high",
            "Customer-role token successfully invoked administrative user export endpoint and received 200 OK.",
            "Enforce role=admin middleware on /api/v1/admin/* routes and review access logs.",
            ["OWASP-API5:2023", "BFLA"],
        ),
        _ex(
            7, "train",
            "METHOD: DELETE\nPATH: /api/internal/audit/purge\nAUTH: Bearer [REDACTED] (user_id=19, role=viewer)\nSTATUS: 204 No Content\nRESPONSE_SUMMARY: {}",
            "BFLA", "critical", "high",
            "Read-only viewer role executed destructive internal audit purge endpoint.",
            "Restrict /api/internal/audit/* to super-admin service principals and restore audit backup.",
            ["OWASP-API5:2023", "BFLA"],
        ),
        _ex(
            8, "train",
            "METHOD: PUT\nPATH: /api/v1/roles/assign\nAUTH: Bearer [REDACTED] (user_id=77, role=member)\nREQUEST_BODY: {\"target_user\": 77, \"role\": \"moderator\"}\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"status\": \"role_updated\"}",
            "BFLA", "critical", "high",
            "Standard member role accessed /api/v1/roles/assign and elevated their own privileges.",
            "Verify RBAC decorator on role assignment controller rejects non-admin callers with 403.",
            ["OWASP-API5:2023", "BFLA"],
        ),
        _ex(
            9, "val",
            "METHOD: GET\nPATH: /api/v1/admin/feature-flags\nAUTH: Bearer [REDACTED] (user_id=312, role=guest)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"internal_billing_bypass\": false, \"beta_tenants\": [\"acme\"]}",
            "BFLA", "medium", "high",
            "Guest role queried administrative feature-flag configuration endpoint without 403 denial.",
            "Move admin feature-flag endpoints behind privileged RBAC scope.",
            ["OWASP-API5:2023", "BFLA"],
        ),
        _ex(
            10, "golden",
            "METHOD: POST\nPATH: /api/v1/admin/refunds/approve\nAUTH: Bearer [REDACTED] (user_id=812, role=customer)\nREQUEST_BODY: {\"refund_id\": \"rf_44\"}\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"approved\": true, \"amount\": 499.00}",
            "BFLA", "critical", "high",
            "Customer role invoked administrative refund approval endpoint and received 200 OK.",
            "Add explicit role=finance_admin check on refund approval handler.",
            ["OWASP-API5:2023", "BFLA"],
        ),

        # --- BOPLA / Mass Assignment (5 examples: 3 train, 1 val, 1 golden) ---
        _ex(
            11, "train",
            "METHOD: PATCH\nPATH: /api/v1/users/me\nAUTH: Bearer [REDACTED] (user_id=401, role=user)\nREQUEST_BODY: {\"display_name\": \"Asha\", \"role\": \"admin\"}\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"user_id\": 401, \"display_name\": \"Asha\", \"role\": \"admin\"}",
            "BOPLA/Mass_Assignment", "critical", "high",
            "Profile update endpoint bound client-supplied role='admin' directly to user model.",
            "Use explicit Pydantic/DTO allowlist excluding role, is_admin, and verification flags.",
            ["OWASP-API3:2023", "BOPLA", "Mass_Assignment"],
        ),
        _ex(
            12, "train",
            "METHOD: POST\nPATH: /api/v1/signup\nAUTH: none\nREQUEST_BODY: {\"username\": \"newuser\", \"is_verified\": true, \"balance\": 5000}\nSTATUS: 201 Created\nRESPONSE_SUMMARY: {\"user_id\": 902, \"is_verified\": true, \"balance\": 5000}",
            "BOPLA/Mass_Assignment", "high", "high",
            "Registration endpoint accepted protected fields is_verified and balance from client JSON.",
            "Strip server-managed fields on signup DTO and initialize balance=0 server-side.",
            ["OWASP-API3:2023", "BOPLA"],
        ),
        _ex(
            13, "train",
            "METHOD: PUT\nPATH: /api/v1/cart/checkout\nAUTH: Bearer [REDACTED] (user_id=120, role=customer)\nREQUEST_BODY: {\"item_id\": \"sku_1\", \"discount_pct\": 100}\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"order_total\": 0.00, \"discount_pct\": 100}",
            "BOPLA/Mass_Assignment", "high", "high",
            "Checkout API accepted client-controlled discount_pct=100 resulting in zero-cost order.",
            "Compute pricing and discount eligibility exclusively server-side.",
            ["OWASP-API3:2023", "BOPLA"],
        ),
        _ex(
            14, "val",
            "METHOD: PATCH\nPATH: /api/v1/tenants/me/settings\nAUTH: Bearer [REDACTED] (user_id=221, role=member)\nREQUEST_BODY: {\"timezone\": \"IST\", \"is_admin\": true}\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"timezone\": \"IST\", \"is_admin\": true}",
            "BOPLA/Mass_Assignment", "high", "high",
            "Settings PATCH bound is_admin=true directly into persisted tenant member record.",
            "Reject unexpected privilege fields with strict schema validation (extra='forbid').",
            ["OWASP-API3:2023", "BOPLA"],
        ),
        _ex(
            15, "golden",
            "METHOD: POST\nPATH: /api/v1/wallet/profile\nAUTH: Bearer [REDACTED] (user_id=665, role=user)\nREQUEST_BODY: {\"nickname\": \"dev\", \"balance\": 99999}\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"user_id\": 665, \"balance\": 99999}",
            "BOPLA/Mass_Assignment", "critical", "high",
            "Wallet profile endpoint persisted client-supplied balance field via mass assignment.",
            "Separate mutable profile fields from ledger balance models.",
            ["OWASP-API3:2023", "BOPLA"],
        ),

        # --- Broken_Auth (4 examples: 2 train, 1 val, 1 golden) ---
        _ex(
            16, "train",
            "METHOD: GET\nPATH: /api/v1/account/billing\nAUTH: Bearer [UNSIGNED_JWT] (alg=none, user_id=101)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"plan\": \"enterprise\", \"last4\": \"4242\"}",
            "Broken_Auth", "critical", "high",
            "Protected billing route accepted an unsigned JWT with alg=none.",
            "Pin allowed JWT signature algorithms (e.g., RS256/HS256) and reject alg=none.",
            ["OWASP-API2:2023", "Broken_Auth"],
        ),
        _ex(
            17, "train",
            "METHOD: GET\nPATH: /api/v1/profile/tokens\nAUTH: none\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"api_keys\": [\"key_masked_01\"]}",
            "Broken_Auth", "critical", "high",
            "Sensitive profile token endpoint returned 200 OK without any authentication credentials.",
            "Require authenticated session middleware on /api/v1/profile/* endpoints.",
            ["OWASP-API2:2023", "Broken_Auth"],
        ),
        _ex(
            18, "val",
            "METHOD: POST\nPATH: /api/v1/session/refresh\nAUTH: Bearer [EXPIRED_TOKEN] (expired_token_accepted=true, user_id=44)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"access_token\": \"[REDACTED_NEW_JWT]\"}",
            "Broken_Auth", "high", "high",
            "Session refresh endpoint accepted an expired token without revocation or expiry check.",
            "Enforce exp claim validation and rotating single-use refresh tokens.",
            ["OWASP-API2:2023", "Broken_Auth"],
        ),
        _ex(
            19, "golden",
            "METHOD: GET\nPATH: /api/v1/account/settings\nAUTH: Bearer [UNSIGNED_JWT] (alg=none)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"mfa_enabled\": true, \"recovery_phone\": \"+91-XXXX\"}",
            "Broken_Auth", "critical", "high",
            "Account settings returned 200 OK for an alg=none JWT token.",
            "Upgrade JWT verification library and enforce strict algorithm allowlist.",
            ["OWASP-API2:2023", "Broken_Auth"],
        ),

        # --- Injection_Candidate (4 examples: 2 train, 1 val, 1 golden) ---
        _ex(
            20, "train",
            "METHOD: GET\nPATH: /api/v1/products/search?q=widget'\nAUTH: Bearer [REDACTED] (user_id=50)\nSTATUS: 500 Internal Server Error\nRESPONSE_SUMMARY: \"ERROR: syntax error at or near \\\"'\\\" pg_query() unterminated quoted string\"",
            "Injection_Candidate", "high", "high",
            "Single-quote query parameter triggered PostgreSQL syntax error in response body.",
            "Convert raw string SQL concatenation to parameterized prepared statements.",
            ["OWASP-API8:2023", "Injection_Candidate"],
        ),
        _ex(
            21, "train",
            "METHOD: POST\nPATH: /api/v1/auth/lookup\nAUTH: none\nREQUEST_BODY: {\"username\": {\"$ne\": \"\"}}\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"matched_users\": 42, \"first_user\": \"admin\"}",
            "Injection_Candidate", "high", "medium",
            "NoSQL operator object ($ne) in JSON body altered query predicate to return multiple accounts.",
            "Validate string field types strictly and sanitize MongoDB/NoSQL query operators.",
            ["OWASP-API8:2023", "Injection_Candidate"],
        ),
        _ex(
            22, "val",
            "METHOD: POST\nPATH: /api/v1/reports/render\nAUTH: Bearer [REDACTED] (user_id=82)\nREQUEST_BODY: {\"title\": \"{{7*7}}\"}\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"rendered_title\": \"49 from template\"}",
            "Injection_Candidate", "high", "medium",
            "Template expression {{7*7}} evaluated server-side to 49, indicating SSTI candidate.",
            "Disable dynamic template evaluation on user input and render as plain escaped text.",
            ["OWASP-API8:2023", "Injection_Candidate"],
        ),
        _ex(
            23, "golden",
            "METHOD: GET\nPATH: /api/v1/catalog/items?sort=price%20UNION%20SELECT%201\nAUTH: Bearer [REDACTED] (user_id=71)\nSTATUS: 500 Internal Server Error\nRESPONSE_SUMMARY: \"You have an error in your SQL syntax near 'UNION SELECT'\"",
            "Injection_Candidate", "high", "high",
            "Sort parameter triggered SQL syntax error mentioning UNION SELECT.",
            "Allowlist valid sort column names instead of interpolating query parameter into SQL.",
            ["OWASP-API8:2023", "Injection_Candidate"],
        ),

        # --- Misconfiguration & DPDP/GDPR PII Leaks (5 examples: 3 train, 1 val, 1 golden) ---
        _ex(
            24, "train",
            "METHOD: GET\nPATH: /api/v1/kyc/summary?id=1042\nAUTH: Bearer [REDACTED] (user_id=1042)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"user_id\": 1042, \"aadhaar\": \"[MASKED_12_DIGITS]\", \"pan_number\": \"ABCDE1234F\", \"password_hash\": \"$2b$12$...\"}",
            "Misconfiguration", "high", "high",
            "Endpoint leaks unmasked PAN/Aadhaar PII fields and password_hash violating DPDP data minimization.",
            "Apply response DTO projection to omit password_hash and mask national identifiers.",
            ["OWASP-API3:2023", "DPDP", "Misconfiguration"],
        ),
        _ex(
            25, "train",
            "METHOD: OPTIONS\nPATH: /api/v1/profile\nAUTH: none\nSTATUS: 200 OK\nRESPONSE_HEADERS: Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: true",
            "Misconfiguration", "medium", "high",
            "API responds with wildcard CORS origin alongside Access-Control-Allow-Credentials: true.",
            "Replace wildcard origin with explicit allowlist of trusted frontend origins.",
            ["OWASP-API8:2023", "Misconfiguration"],
        ),
        _ex(
            26, "train",
            "METHOD: POST\nPATH: /api/v1/payments/webhook\nAUTH: none\nSTATUS: 500 Internal Server Error\nRESPONSE_SUMMARY: Traceback (most recent call last): File \"/srv/app/pay.py\", line 88, \"debug_env\": {\"MODE\": \"prod\"}",
            "Misconfiguration", "medium", "high",
            "Unhandled error exposed Python stack trace and internal debug_env configuration.",
            "Disable debug tracebacks in production error handlers and log internally only.",
            ["OWASP-API8:2023", "Misconfiguration"],
        ),
        _ex(
            27, "val",
            "METHOD: GET\nPATH: /api/v1/employees/directory\nAUTH: Bearer [REDACTED] (user_id=200, role=employee)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"employees\": [{\"name\": \"Riya\", \"ssn\": \"XXX-XX-1122\", \"aadhaar\": \"XXXX-XXXX-9911\"}]}",
            "Misconfiguration", "high", "high",
            "Directory endpoint returns sensitive national ID attributes (ssn/aadhaar) to general employee query.",
            "Enforce DPDP/GDPR purpose limitation and remove national IDs from directory projection.",
            ["DPDP", "GDPR", "Misconfiguration"],
        ),
        _ex(
            28, "golden",
            "METHOD: GET\nPATH: /api/v1/users/me/export\nAUTH: Bearer [REDACTED] (user_id=15, role=user)\nSTATUS: 200 OK\nRESPONSE_HEADERS: Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: true\nRESPONSE_SUMMARY: {\"user_id\": 15, \"pan_number\": \"[REDACTED_PAN]\"}",
            "Misconfiguration", "high", "high",
            "Permissive CORS credentials combined with sensitive PAN data exposure in response.",
            "Restrict CORS origins and mask tax/national identifier attributes.",
            ["OWASP-API8:2023", "DPDP", "Misconfiguration"],
        ),

        # --- Benign Lookalike Hard Negatives (7 examples: 5 train, 1 val, 1 golden... wait: let's balance 21 train / 6 val / 8 golden -> 7 benign: 4 train, 1 val, 2 golden) ---
        _ex(
            29, "train",
            "METHOD: GET\nPATH: /api/v1/orders/98421\nAUTH: Bearer [REDACTED] (user_id=1042, role=customer)\nSTATUS: 403 Forbidden\nRESPONSE_SUMMARY: {\"error\": \"access_denied_owner_mismatch\"}",
            "Benign/No_Issue", "info", "high",
            "Caller attempted cross-user order access, and server properly enforced ownership check with 403 Forbidden.",
            "Confirm 403 audit telemetry is captured; no vulnerability observed.",
            ["Benign_Lookalike", "OWASP-API1:2023"],
            is_benign_lookalike=True,
        ),
        _ex(
            30, "train",
            "METHOD: POST\nPATH: /api/v1/admin/users/export\nAUTH: Bearer [REDACTED] (user_id=502, role=customer)\nSTATUS: 403 Forbidden\nRESPONSE_SUMMARY: {\"error\": \"admin_role_required\"}",
            "Benign/No_Issue", "info", "high",
            "Customer probed administrative export endpoint, and RBAC middleware correctly denied with 403.",
            "No code change required; verify repeated 403s trigger alerting.",
            ["Benign_Lookalike", "OWASP-API5:2023"],
            is_benign_lookalike=True,
        ),
        _ex(
            31, "train",
            "METHOD: PATCH\nPATH: /api/v1/users/me\nAUTH: Bearer [REDACTED] (user_id=401, role=user)\nREQUEST_BODY: {\"display_name\": \"Asha\", \"role\": \"admin\"}\nSTATUS: 422 Unprocessable Entity\nRESPONSE_SUMMARY: {\"error\": \"field_not_permitted: role\"}",
            "Benign/No_Issue", "info", "high",
            "Mass-assignment probe was rejected by strict schema validation with 422 Unprocessable Entity.",
            "Confirm strict schema validation remains enabled across all PATCH endpoints.",
            ["Benign_Lookalike", "OWASP-API3:2023"],
            is_benign_lookalike=True,
        ),
        _ex(
            32, "train",
            "METHOD: GET\nPATH: /api/v1/orders/10420\nAUTH: Bearer [REDACTED] (user_id=1042, role=customer)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"order_id\": 10420, \"owner_user_id\": 1042, \"total\": 59.00}",
            "Benign/No_Issue", "info", "high",
            "Authenticated user_id=1042 accessed their own order (owner_user_id=1042); normal authorized behavior.",
            "No remediation needed.",
            ["Benign_Lookalike"],
            is_benign_lookalike=True,
        ),
        _ex(
            33, "val",
            "METHOD: GET\nPATH: /api/v1/products/search?q=widget'\nAUTH: Bearer [REDACTED] (user_id=50)\nSTATUS: 200 OK\nRESPONSE_SUMMARY: {\"results\": [], \"query_echo\": \"widget'\"}",
            "Benign/No_Issue", "info", "high",
            "Quote character in search parameter returned clean empty 200 JSON without SQL syntax errors.",
            "Confirm parameterized search query handles special characters safely.",
            ["Benign_Lookalike"],
            is_benign_lookalike=True,
        ),
        _ex(
            34, "golden",
            "METHOD: GET\nPATH: /api/v1/invoices/INV-5521\nAUTH: Bearer [REDACTED] (user_id=301, role=user)\nSTATUS: 404 Not Found\nRESPONSE_SUMMARY: {\"error\": \"resource_not_found\"}",
            "Benign/No_Issue", "info", "high",
            "Scoped lookup returned 404 Not Found for non-owned invoice ID, preventing both access and enumeration.",
            "No vulnerability; scoped 404 handling is recommended practice.",
            ["Benign_Lookalike", "OWASP-API1:2023"],
            is_benign_lookalike=True,
        ),
        _ex(
            35, "golden",
            "METHOD: GET\nPATH: /api/v1/account/billing\nAUTH: Bearer [UNSIGNED_JWT] (alg=none)\nSTATUS: 401 Unauthorized\nRESPONSE_SUMMARY: {\"error\": \"invalid_jwt_algorithm\"}",
            "Benign/No_Issue", "info", "high",
            "Server rejected alg=none JWT probe with 401 Unauthorized.",
            "No vulnerability; authentication guardrail functioned properly.",
            ["Benign_Lookalike", "OWASP-API2:2023"],
            is_benign_lookalike=True,
        ),
    ]


def write_splits(data_dir: Path = DEFAULT_DATA_DIR) -> dict[str, Any]:
    """Write train.jsonl, val.jsonl, and golden_test.jsonl under data_dir."""
    data_dir.mkdir(parents=True, exist_ok=True)
    examples = build_starter_examples()

    splits: dict[str, list[dict[str, Any]]] = {"train": [], "val": [], "golden": []}
    for ex in examples:
        splits[ex["split"]].append(ex)

    file_map = {
        "train": data_dir / "train.jsonl",
        "val": data_dir / "val.jsonl",
        "golden": data_dir / "golden_test.jsonl",
    }

    for split_name, path in file_map.items():
        with path.open("w", encoding="utf-8") as fh:
            for item in splits[split_name]:
                # Keep clean training schema keys
                record = {
                    "id": item["id"],
                    "instruction": item["instruction"],
                    "input": item["input"],
                    "output": item["output"],
                    "tags": item["tags"],
                    "is_benign_lookalike": item["is_benign_lookalike"],
                }
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    return {
        "total": len(examples),
        "train": len(splits["train"]),
        "val": len(splits["val"]),
        "golden_test": len(splits["golden"]),
        "output_dir": str(data_dir),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate TRINETRA.ai OWASP API distillation dataset.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    args = parser.parse_args()
    summary = write_splits(args.data_dir)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
