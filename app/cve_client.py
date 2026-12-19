"""Read-Only CVE Intelligence Bridge for mukul975/cve-mcp-server.

Provides strictly read-only threat intelligence helpers:
- triage_cve(cve_id)
- lookup_cve(cve_id)
- get_epss_score(cve_id)
- check_kev(cve_id)

When `CVE_MCP_ENABLED=true` and the isolated `mcp_servers/cve-mcp-server`
venv/script is present, communicates over MCP stdio JSON-RPC. Otherwise falls
back gracefully to deterministic offline intelligence metadata without ever
blocking or executing exploit payloads.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from app.config import get_settings

CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

# Offline read-only seed cache for common benchmark CVEs when MCP server isn't running
OFFLINE_CVE_DB: dict[str, dict[str, Any]] = {
    "CVE-2024-3094": {
        "cve_id": "CVE-2024-3094",
        "severity": "CRITICAL",
        "cvss_score": 10.0,
        "epss_score": 0.94,
        "in_kev": True,
        "summary": "Upstream xz/liblzma supply-chain backdoor affecting SSH authentication in specific Linux builds.",
        "remediation": "Downgrade or upgrade xz-utils to verified clean upstream distribution packages.",
    },
    "CVE-2023-44487": {
        "cve_id": "CVE-2023-44487",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "epss_score": 0.97,
        "in_kev": True,
        "summary": "HTTP/2 Rapid Reset denial-of-service vulnerability in HTTP/2 server implementations.",
        "remediation": "Apply vendor HTTP/2 stream reset rate limits and server patches.",
    },
    "CVE-2021-44228": {
        "cve_id": "CVE-2021-44228",
        "severity": "CRITICAL",
        "cvss_score": 10.0,
        "epss_score": 0.98,
        "in_kev": True,
        "summary": "Apache Log4j2 JNDI lookup improper input validation leading to remote code execution.",
        "remediation": "Upgrade Log4j2 to 2.17.1+ and disable message lookup substitution.",
    },
}


def validate_cve_id(cve_id: str) -> str:
    """Validate and normalize a CVE identifier."""
    normalized = cve_id.strip().upper()
    if not CVE_ID_PATTERN.match(normalized):
        raise ValueError(f"Invalid CVE identifier format: {cve_id!r}")
    return normalized


class ReadOnlyCVEClient:
    """Strictly read-only wrapper around mukul975/cve-mcp-server with offline fallback."""

    ALLOWED_TOOLS = frozenset({"triage_cve", "lookup_cve", "get_epss_score", "check_kev"})

    def __init__(
        self,
        enabled: bool | None = None,
        mcp_cmd: str | None = None,
        mcp_script: str | None = None,
    ) -> None:
        settings = get_settings()
        self.enabled = settings.cve_mcp_enabled if enabled is None else enabled
        self.mcp_cmd = mcp_cmd or settings.cve_mcp_cmd
        self.mcp_script = mcp_script or settings.cve_mcp_script
        self.nvd_api_key = settings.nvd_api_key
        self.github_token = settings.github_token

    def _can_invoke_mcp(self) -> bool:
        return bool(self.enabled and Path(self.mcp_cmd).exists() and Path(self.mcp_script).exists())

    def _call_mcp_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
        """Invoke a read-only MCP tool over stdio JSON-RPC if server is configured."""
        if tool_name not in self.ALLOWED_TOOLS:
            raise PermissionError(f"Tool {tool_name!r} is not in read-only allowlist.")
        if not self._can_invoke_mcp():
            return None

        env = os.environ.copy()
        if self.nvd_api_key:
            env["NVD_API_KEY"] = self.nvd_api_key
        if self.github_token:
            env["GITHUB_TOKEN"] = self.github_token

        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "trinetra-cve-bridge", "version": "1.0.0"},
            },
        }
        call_req = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        stdin_payload = json.dumps(init_req) + "\n" + json.dumps(call_req) + "\n"

        try:
            proc = subprocess.run(
                [self.mcp_cmd, self.mcp_script],
                input=stdin_payload,
                capture_output=True,
                text=True,
                timeout=8.0,
                env=env,
                check=False,
            )
            for line in reversed(proc.stdout.splitlines()):
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if msg.get("id") == 2 and "result" in msg:
                    return {"source": "cve-mcp-server", "data": msg["result"]}
        except (subprocess.SubprocessError, OSError):
            return None
        return None

    def lookup_cve(self, cve_id: str) -> dict[str, Any]:
        cid = validate_cve_id(cve_id)
        mcp_res = self._call_mcp_tool("lookup_cve", {"cve_id": cid})
        if mcp_res is not None:
            return {"cve_id": cid, "read_only": True, **mcp_res}

        cached = OFFLINE_CVE_DB.get(cid)
        if cached:
            return {"source": "offline_fallback", "read_only": True, "data": cached}
        return {
            "source": "offline_fallback",
            "read_only": True,
            "data": {
                "cve_id": cid,
                "severity": "UNKNOWN",
                "summary": "CVE MCP server not active; start mcp_servers/cve-mcp-server for live NVD/OSV lookup.",
            },
        }

    def get_epss_score(self, cve_id: str) -> dict[str, Any]:
        cid = validate_cve_id(cve_id)
        mcp_res = self._call_mcp_tool("get_epss_score", {"cve_id": cid})
        if mcp_res is not None:
            return {"cve_id": cid, "read_only": True, **mcp_res}

        cached = OFFLINE_CVE_DB.get(cid)
        return {
            "source": "offline_fallback",
            "read_only": True,
            "data": {
                "cve_id": cid,
                "epss_score": cached["epss_score"] if cached else None,
            },
        }

    def check_kev(self, cve_id: str) -> dict[str, Any]:
        cid = validate_cve_id(cve_id)
        mcp_res = self._call_mcp_tool("check_kev", {"cve_id": cid})
        if mcp_res is not None:
            return {"cve_id": cid, "read_only": True, **mcp_res}

        cached = OFFLINE_CVE_DB.get(cid)
        return {
            "source": "offline_fallback",
            "read_only": True,
            "data": {
                "cve_id": cid,
                "in_kev": cached["in_kev"] if cached else False,
            },
        }

    def triage_cve(self, cve_id: str) -> dict[str, Any]:
        cid = validate_cve_id(cve_id)
        mcp_res = self._call_mcp_tool("triage_cve", {"cve_id": cid})
        if mcp_res is not None:
            return {"cve_id": cid, "read_only": True, **mcp_res}

        lookup = self.lookup_cve(cid)["data"]
        epss = self.get_epss_score(cid)["data"]
        kev = self.check_kev(cid)["data"]
        return {
            "source": "offline_fallback",
            "read_only": True,
            "data": {
                "cve_id": cid,
                "severity": lookup.get("severity", "UNKNOWN"),
                "cvss_score": lookup.get("cvss_score"),
                "epss_score": epss.get("epss_score"),
                "in_kev": kev.get("in_kev", False),
                "summary": lookup.get("summary", ""),
                "remediation": lookup.get("remediation", "Verify affected component version and patch."),
            },
        }
