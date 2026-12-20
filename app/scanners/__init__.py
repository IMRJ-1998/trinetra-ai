"""Modular passive and opt-in active scanner plugins for TRINETRA.ai."""

from app.scanners.base import Finding, ScanProfile, ScannerPlugin
from app.scanners.cookie_cors import CookieCorsScanner
from app.scanners.external_cli import ExternalCliAdapter, parse_nuclei_jsonl, parse_zap_json
from app.scanners.http_passive import (
    HttpPassiveScanner,
    audited_http_get,
    collect_injection_findings,
    extract_captured_evidence,
    fetch_target_readonly,
)
from app.scanners.tls_check import TlsCheckScanner

__all__ = [
    "CookieCorsScanner",
    "ExternalCliAdapter",
    "Finding",
    "HttpPassiveScanner",
    "ScanProfile",
    "ScannerPlugin",
    "TlsCheckScanner",
    "audited_http_get",
    "collect_injection_findings",
    "extract_captured_evidence",
    "fetch_target_readonly",
    "parse_nuclei_jsonl",
    "parse_zap_json",
]
