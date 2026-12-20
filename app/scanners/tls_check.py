"""Passive TLS certificate, protocol version, and HTTP->HTTPS redirect collector."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from app import scope, untrusted
from app.scanners.base import Finding, ScanProfile
from app.scanners.http_passive import audited_http_get


class TlsCheckScanner:
    """Checks TLS protocol version, certificate expiry, and HTTP-to-HTTPS redirect hygiene."""

    name: str = "tls_check"
    profile: ScanProfile = "passive"

    @staticmethod
    def _inspect_tls(host: str, port: int, timeout_s: float = 3.0) -> dict[str, Any]:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout_s) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                version = tls_sock.version() or "unknown"
                cert = tls_sock.getpeercert() or {}
        not_after = cert.get("notAfter")
        days_left: int | None = None
        if not_after:
            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = int((exp_dt - datetime.now(timezone.utc)).total_seconds() // 86400)
        return {
            "tls_version": version,
            "not_after": not_after or "",
            "days_remaining": days_left,
            "subject": cert.get("subject", ()),
            "issuer": cert.get("issuer", ()),
        }

    @staticmethod
    def _inspect_redirect_chain(url: str, timeout_s: float = 3.0) -> tuple[list[str], str | None]:
        chain: list[str] = []
        current = url
        refused_reason: str | None = None
        hop = 0
        with httpx.Client(timeout=timeout_s, follow_redirects=False, verify=False) as client:
            for _ in range(scope.MAX_REDIRECTS + 2):
                resp = audited_http_get(
                    client,
                    current,
                    headers={"User-Agent": "TRINETRA-TLSCheck/1.0 (read-only)"},
                )
                chain.append(f"{resp.status_code} {current}")
                loc = resp.headers.get("location")
                if not loc or resp.status_code not in (301, 302, 303, 307, 308):
                    break
                hop += 1
                dec = scope.check_redirect(current, loc, hop)
                if not dec.allowed:
                    refused_reason = dec.reason
                    chain.append(f"REFUSED {urljoin(current, loc)} ({dec.reason})")
                    break
                current = urljoin(current, loc)
        return chain, refused_reason

    def collect(self, target_url: str, context: dict[str, Any] | None = None) -> list[Finding]:
        ctx = context or {}
        parsed = urlparse(target_url)
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname or ""
        if not host:
            return []

        findings: list[Finding] = []
        probe_res = ctx.get("probe_res") or {}

        if scheme == "http":
            chain = ctx.get("redirect_chain")
            refused_reason = str(probe_res.get("redirect_refused_reason") or "") if probe_res.get("redirect_refused") else None
            if chain is None:
                if probe_res.get("redirect_chain"):
                    chain = list(probe_res["redirect_chain"])
                elif ctx.get("allow_network", True):
                    if probe_res.get("redirect_location"):
                        dec = scope.check_redirect(target_url, str(probe_res["redirect_location"]), 1)
                        if not dec.allowed:
                            refused_reason = dec.reason
                            chain = [f"{probe_res.get('status_code', 302)} {target_url}", f"REFUSED {probe_res['redirect_location']} ({dec.reason})"]
                        else:
                            chain = [f"{probe_res.get('status_code', 302)} {target_url}", f"-> {probe_res['redirect_location']}"]
                    elif probe_res.get("status_code") == 200:
                        chain = [f"200 {target_url}"]
                    else:
                        try:
                            chain, refused_reason = self._inspect_redirect_chain(target_url)
                        except httpx.HTTPError:
                            chain = []

            if refused_reason:
                findings.append(
                    Finding(
                        id="SCOPE-01",
                        title="Redirect to out-of-scope host refused",
                        category="Redirect to out-of-scope host refused",
                        severity="info",
                        route="scope_gate",
                        evidence_summary=untrusted.clean_remote_text(f"Redirect refused: {refused_reason}", 200),
                        raw_evidence={"url": target_url, "redirect_chain": chain or [], "reason": refused_reason},
                        remediation=["Ensure HTTP redirects remain within verified assessment scope."],
                        verification_check="Confirm 3xx Location targets remain inside authorized scope.",
                        url=target_url,
                        http_status=probe_res.get("status_code", "-"),
                        confidence="high",
                        reasoning=refused_reason,
                    )
                )
                return findings

            upgrades_to_https = any("https://" in str(step).lower() for step in (chain or ()))
            if not upgrades_to_https:
                findings.append(
                    Finding(
                        id="TLS-01",
                        title="Unencrypted Plaintext HTTP Without HTTPS Redirect",
                        category="Misconfiguration",
                        severity="low",
                        route="scanner_passive",
                        evidence_summary=f"Target {target_url} served over plaintext HTTP (redirect chain: {chain or ['none']}).",
                        raw_evidence={"url": target_url, "scheme": scheme, "redirect_chain": chain or []},
                        remediation=[
                            "Redirect all HTTP requests permanently (301/308) to HTTPS.",
                            "Enable Strict-Transport-Security once HTTPS is enforced.",
                        ],
                        verification_check="Verify HTTP GET returns 301/308 Location: https://... and HSTS is present.",
                        url=target_url,
                        http_status=probe_res.get("status_code", "-"),
                        confidence="high",
                        reasoning="Endpoint uses unencrypted http:// without upgrading to https://.",
                    )
                )
            return findings

        if scheme != "https":
            return []

        port = parsed.port or 443
        tls_info = ctx.get("tls_info")
        if tls_info is None and ctx.get("allow_network", True):
            try:
                tls_info = self._inspect_tls(host, port)
            except Exception as exc:
                return [
                    Finding(
                        id="TLS-00",
                        title="TLS Inspection Incomplete",
                        category="Benign/No_Issue",
                        severity="info",
                        route="scanner_passive",
                        evidence_summary=f"TLS handshake metadata unavailable ({type(exc).__name__}: {exc}).",
                        raw_evidence={"url": target_url, "error": str(exc)},
                        remediation=["Verify TLS connectivity manually if certificate validation is in scope."],
                        verification_check="Run openssl s_client or browser TLS inspection against host:port.",
                        url=target_url,
                        http_status=probe_res.get("status_code", "-"),
                        confidence="low",
                        reasoning="TLS handshake could not be inspected from passive collector.",
                    )
                ]

        if not tls_info:
            return []

        version = str(tls_info.get("tls_version") or "")
        days_left = tls_info.get("days_remaining")

        if version in ("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"):
            findings.append(
                Finding(
                    id="TLS-02",
                    title=f"Deprecated TLS Protocol Negotiated ({version})",
                    category="Misconfiguration",
                    severity="medium",
                    route="scanner_passive",
                    evidence_summary=f"Host {host}:{port} negotiated legacy {version} (cert days left: {days_left}).",
                    raw_evidence={"url": target_url, "tls": tls_info},
                    remediation=["Disable TLS 1.0/1.1 and restrict server ciphers to TLS 1.2 and TLS 1.3."],
                    verification_check="Verify TLS 1.0/1.1 handshakes fail and TLS 1.2/1.3 succeeds.",
                    url=target_url,
                    http_status=probe_res.get("status_code", "-"),
                    confidence="high",
                    reasoning=f"Server negotiated deprecated protocol {version}.",
                )
            )

        if isinstance(days_left, int) and days_left < 0:
            findings.append(
                Finding(
                    id="TLS-03",
                    title="Expired TLS Certificate",
                    category="Misconfiguration",
                    severity="high",
                    route="scanner_passive",
                    evidence_summary=f"Certificate for {host} expired {abs(days_left)} day(s) ago ({tls_info.get('not_after')}).",
                    raw_evidence={"url": target_url, "tls": tls_info},
                    remediation=["Renew and deploy a valid TLS certificate immediately."],
                    verification_check="Confirm certificate notAfter date is in the future with valid chain.",
                    url=target_url,
                    http_status=probe_res.get("status_code", "-"),
                    confidence="high",
                    reasoning="Presented TLS certificate is past its notAfter expiration timestamp.",
                )
            )
        elif isinstance(days_left, int) and days_left <= 14:
            findings.append(
                Finding(
                    id="TLS-04",
                    title="TLS Certificate Nearing Expiration",
                    category="Misconfiguration",
                    severity="low",
                    route="scanner_passive",
                    evidence_summary=f"Certificate for {host} expires in {days_left} day(s) ({tls_info.get('not_after')}).",
                    raw_evidence={"url": target_url, "tls": tls_info},
                    remediation=["Renew TLS certificate before expiration and automate ACME renewal."],
                    verification_check="Confirm renewed certificate shows >30 days validity remaining.",
                    url=target_url,
                    http_status=probe_res.get("status_code", "-"),
                    confidence="high",
                    reasoning=f"TLS certificate validity window has <=14 days remaining ({days_left}d).",
                )
            )

        return findings
