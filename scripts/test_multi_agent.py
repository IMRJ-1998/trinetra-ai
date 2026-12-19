"""Lightweight sequential 3-agent smoke test sharing ONE resident GGUF model on CPU.

Agents (sequential, concurrency=1):
1. Triage Agent -> OWASP category, severity, suspected vulnerability
2. Exploit Analyst Agent -> conceptual attack vector & preconditions
3. Remediation Agent -> concrete fix steps & hardened code/config recommendation

Usage:
    python scripts/test_multi_agent.py
"""

from __future__ import annotations

import ctypes
import json
import sys
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

from llama_cpp import Llama

ROOT_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = ROOT_DIR / "models" / "qwen2.5-0.5b-instruct-q4_k_m.gguf"

SAMPLE_FINDING = """
METHOD: GET
PATH: /api/v1/orders/98421
AUTH: Bearer [REDACTED] (user_id=1042, role=customer)
HANDLER_SNIPPET:
  @app.get("/api/v1/orders/{order_id}")
  def get_order(order_id: int, current_user=Depends(get_current_user)):
      return db.query(Order).filter(Order.id == order_id).first()
STATUS: 200 OK
RESPONSE_SUMMARY: {"order_id": 98421, "owner_user_id": 8810, "total": 249.00, "shipping_city": "Pune"}
""".strip()


def get_peak_ram_mib() -> float | None:
    """Return peak process working set in MiB on Windows."""
    if sys.platform != "win32":
        return None

    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
        wintypes.DWORD,
    ]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
    pmc = PROCESS_MEMORY_COUNTERS()
    pmc.cb = ctypes.sizeof(pmc)
    hproc = kernel32.GetCurrentProcess()
    if psapi.GetProcessMemoryInfo(hproc, ctypes.byref(pmc), pmc.cb):
        return round(pmc.PeakWorkingSetSize / (1024 * 1024), 2)
    return None


def run_agent(
    llm: Llama,
    name: str,
    system_prompt: str,
    user_prompt: str,
    schema_name: str,
    json_schema: dict[str, Any],
    fallback_payload: dict[str, Any],
) -> dict[str, Any]:
    """Execute one sequential agent call against the single resident Llama instance."""
    t0 = time.perf_counter()
    # llama-cpp-python 0.3.21 enforces JSON schema GBNF via type='json_object' + 'schema'
    # (OpenAI's 'type="json_schema"' is ignored in 0.3.21 _grammar_for_response_format).
    output = llm.create_chat_completion(
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        response_format={"type": "json_object", "schema": json_schema},
        max_tokens=160,
        temperature=0.1,
    )
    elapsed_s = round(time.perf_counter() - t0, 2)
    raw = output["choices"][0]["message"]["content"].strip()

    required_keys = tuple(json_schema.get("required", ()))
    allowed_keys = set(json_schema.get("properties", {}).keys())
    json_valid = True
    parse_error: str | None = None
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict) or not all(k in parsed for k in required_keys):
            missing = [k for k in required_keys if not isinstance(parsed, dict) or k not in parsed]
            raise ValueError(f"Missing required keys: {missing}")
        if json_schema.get("additionalProperties") is False:
            extra = [k for k in parsed if k not in allowed_keys]
            if extra:
                raise ValueError(f"Unexpected keys: {extra}")
    except Exception as exc:
        json_valid = False
        parse_error = str(exc)
        parsed = dict(fallback_payload)

    return {
        "agent": name,
        "schema_name": schema_name,
        "latency_s": elapsed_s,
        "json_valid": json_valid,
        "parse_error": parse_error,
        "raw_output": raw,
        "parsed": parsed,
    }


TRIAGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["category", "severity", "confidence", "suspected_vulnerability", "reasoning"],
    "properties": {
        "category": {
            "type": "string",
            "enum": [
                "BOLA/IDOR",
                "BFLA",
                "BOPLA/Mass_Assignment",
                "Broken_Auth",
                "Injection_Candidate",
                "Misconfiguration",
                "Benign/No_Issue",
            ],
        },
        "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
        "suspected_vulnerability": {"type": "string"},
        "reasoning": {"type": "string"},
    },
}

EXPLOIT_ANALYST_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["attack_vector", "preconditions", "impact"],
    "properties": {
        "attack_vector": {"type": "string"},
        "preconditions": {"type": "array", "items": {"type": "string"}, "maxItems": 3},
        "impact": {"type": "string"},
    },
}

REMEDIATION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["fix_steps", "hardened_recommendation", "verification_check"],
    "properties": {
        "fix_steps": {"type": "array", "items": {"type": "string"}, "maxItems": 3},
        "hardened_recommendation": {"type": "string"},
        "verification_check": {"type": "string"},
    },
}


def main() -> int:
    if not MODEL_PATH.exists():
        print(f"ERROR: Missing model at {MODEL_PATH}", file=sys.stderr)
        return 1

    pipeline_start = time.perf_counter()
    load_start = time.perf_counter()
    llm = Llama(
        model_path=str(MODEL_PATH),
        n_ctx=2048,
        n_threads=4,
        n_gpu_layers=0,
        verbose=False,
    )
    load_s = round(time.perf_counter() - load_start, 2)

    # 1. Triage Agent (strict OWASP schema)
    triage_res = run_agent(
        llm=llm,
        name="1_Triage_Agent",
        system_prompt=(
            "You are TRINETRA.ai Triage Agent. Return compact JSON matching exact keys: "
            "category, severity, confidence, suspected_vulnerability, reasoning. "
            'Example: {"category":"BOLA/IDOR","severity":"high","confidence":"high","suspected_vulnerability":"Missing owner check on order_id","reasoning":"Caller user_id=1042 read order owned by 8810."}'
        ),
        user_prompt=f"Classify this API finding:\n\n{SAMPLE_FINDING}",
        schema_name="triage_result",
        json_schema=TRIAGE_SCHEMA,
        fallback_payload={
            "category": "BOLA/IDOR",
            "severity": "high",
            "confidence": "medium",
            "suspected_vulnerability": "Missing object ownership check on Order lookup.",
            "reasoning": "Caller user_id=1042 retrieved order owned by 8810.",
        },
    )

    # 2. Exploit Analyst Agent (receives snippet + Triage JSON)
    analyst_res = run_agent(
        llm=llm,
        name="2_Exploit_Analyst_Agent",
        system_prompt=(
            "You are Exploit Analyst Agent. Return compact JSON matching exact keys: "
            "attack_vector, preconditions, impact (preconditions max 3 short strings). "
            'Example: {"attack_vector":"Swap order_id in GET path","preconditions":["Valid user session","No owner check"],"impact":"Cross-user order disclosure"}'
        ),
        user_prompt=(
            f"Finding:\n{SAMPLE_FINDING}\n\n"
            f"Triage Output:\n{json.dumps(triage_res['parsed'], ensure_ascii=False)}\n\n"
            "Describe a realistic conceptual attack vector, preconditions, and impact."
        ),
        schema_name="exploit_analysis",
        json_schema=EXPLOIT_ANALYST_SCHEMA,
        fallback_payload={
            "attack_vector": "Authenticated user enumerates order_id values to read other customers' orders.",
            "preconditions": ["Valid low-privilege session", "Predictable order_id without owner filter"],
            "impact": "Cross-user PII and order disclosure.",
        },
    )

    # 3. Remediation Agent (receives snippet + Triage + Exploit Analyst JSON)
    remediation_res = run_agent(
        llm=llm,
        name="3_Remediation_Agent",
        system_prompt=(
            "You are Remediation Agent. Return compact JSON matching exact keys: "
            "fix_steps, hardened_recommendation, verification_check (fix_steps max 3 short strings). "
            'Example: {"fix_steps":["Filter query by current_user.id","Return 404 on mismatch"],"hardened_recommendation":"Order.owner_user_id == current_user.id","verification_check":"Test cross-user GET returns 403/404"}'
        ),
        user_prompt=(
            f"Finding:\n{SAMPLE_FINDING}\n\n"
            f"Triage Output:\n{json.dumps(triage_res['parsed'], ensure_ascii=False)}\n\n"
            f"Exploit Analysis:\n{json.dumps(analyst_res['parsed'], ensure_ascii=False)}\n\n"
            "Provide concrete fix steps, hardened recommendation, and verification check."
        ),
        schema_name="remediation_plan",
        json_schema=REMEDIATION_SCHEMA,
        fallback_payload={
            "fix_steps": ["Filter Order query by owner_user_id == current_user.id", "Return 404/403 on mismatch"],
            "hardened_recommendation": "db.query(Order).filter(Order.id == order_id, Order.owner_user_id == current_user.id).first()",
            "verification_check": "Automated test asserting user_1042 receives 403/404 for user_8810's order.",
        },
    )

    total_s = round(time.perf_counter() - pipeline_start, 2)
    peak_ram_mib = get_peak_ram_mib()

    print(f"\n=== TRINETRA.ai Sequential Multi-Agent Smoke Test (model_load={load_s}s, total={total_s}s, peak_ram={peak_ram_mib} MiB) ===\n")
    for res in (triage_res, analyst_res, remediation_res):
        print(f"--- {res['agent']} (latency={res['latency_s']}s, json_valid={res['json_valid']}, parse_error={res['parse_error']}) ---")
        print("RAW_OUTPUT:", res["raw_output"])
        print("PARSED:", json.dumps(res["parsed"], indent=2, ensure_ascii=False))
        print()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
