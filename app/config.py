"""Centralized configuration for TRINETRA.ai loaded from environment variables."""

from __future__ import annotations

import os
from pathlib import Path
from pydantic import BaseModel
from dotenv import load_dotenv

# Load .env if present without overriding explicit environment variables
load_dotenv(override=False)

ROOT_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseModel):
    """Runtime settings for TRINETRA.ai (CPU-only, local-first)."""

    model_path: Path = Path(os.getenv("MODEL_PATH", str(ROOT_DIR / "models" / "qwen2.5-0.5b-instruct-q4_k_m.gguf")))
    llm_threads: int = int(os.getenv("LLM_THREADS", "4"))
    llm_ctx_size: int = int(os.getenv("LLM_CTX_SIZE", "1024"))
    llm_mock_fallback: bool = os.getenv("LLM_MOCK_FALLBACK", "true").lower() in ("1", "true", "yes")

    skills_db_path: Path = Path(os.getenv("SKILLS_DB_PATH", str(ROOT_DIR / "data" / "skills.db")))
    audit_db_path: Path = Path(os.getenv("AUDIT_DB_PATH", str(ROOT_DIR / "data" / "audit_trail.db")))
    ato_db_path: Path = Path(os.getenv("ATO_DB_PATH", str(ROOT_DIR / "data" / "ato_memory.db")))
    reports_dir: Path = Path(os.getenv("REPORTS_DIR", str(ROOT_DIR / "reports")))

    cve_mcp_enabled: bool = os.getenv("CVE_MCP_ENABLED", "false").lower() in ("1", "true", "yes")
    cve_mcp_cmd: str = os.getenv("CVE_MCP_CMD", str(ROOT_DIR / "mcp_servers" / "cve-mcp-server" / ".venv" / "Scripts" / "python.exe"))
    cve_mcp_script: str = os.getenv("CVE_MCP_SCRIPT", str(ROOT_DIR / "mcp_servers" / "cve-mcp-server" / "server.py"))
    nvd_api_key: str = os.getenv("NVD_API_KEY", "")
    github_token: str = os.getenv("GITHUB_TOKEN", "")

    meko_enabled: bool = os.getenv("MEKO_ENABLED", "false").lower() in ("1", "true", "yes")
    meko_api_url: str = os.getenv("MEKO_API_URL", "http://127.0.0.1:8787")
    meko_api_key: str = os.getenv("MEKO_API_KEY", "")
    meko_timeout_seconds: float = float(os.getenv("MEKO_TIMEOUT_SECONDS", "1.5"))
    meko_cb_threshold: int = int(os.getenv("MEKO_CIRCUIT_BREAKER_THRESHOLD", "3"))
    meko_cb_cooldown_sec: float = float(os.getenv("MEKO_CIRCUIT_BREAKER_COOLDOWN_SEC", "30"))
    meko_async_flush: bool = os.getenv("MEKO_ASYNC_FLUSH", "false").lower() in ("1", "true", "yes")


def get_settings() -> Settings:
    """Return fresh settings reflecting current environment variables."""
    return Settings(
        model_path=Path(os.getenv("MODEL_PATH", str(ROOT_DIR / "models" / "qwen2.5-0.5b-instruct-q4_k_m.gguf"))),
        llm_threads=int(os.getenv("LLM_THREADS", "4")),
        llm_ctx_size=int(os.getenv("LLM_CTX_SIZE", "1024")),
        llm_mock_fallback=os.getenv("LLM_MOCK_FALLBACK", "true").lower() in ("1", "true", "yes"),
        skills_db_path=Path(os.getenv("SKILLS_DB_PATH", str(ROOT_DIR / "data" / "skills.db"))),
        audit_db_path=Path(os.getenv("AUDIT_DB_PATH", str(ROOT_DIR / "data" / "audit_trail.db"))),
        ato_db_path=Path(os.getenv("ATO_DB_PATH", str(ROOT_DIR / "data" / "ato_memory.db"))),
        reports_dir=Path(os.getenv("REPORTS_DIR", str(ROOT_DIR / "reports"))),
        cve_mcp_enabled=os.getenv("CVE_MCP_ENABLED", "false").lower() in ("1", "true", "yes"),
        cve_mcp_cmd=os.getenv("CVE_MCP_CMD", str(ROOT_DIR / "mcp_servers" / "cve-mcp-server" / ".venv" / "Scripts" / "python.exe")),
        cve_mcp_script=os.getenv("CVE_MCP_SCRIPT", str(ROOT_DIR / "mcp_servers" / "cve-mcp-server" / "server.py")),
        nvd_api_key=os.getenv("NVD_API_KEY", ""),
        github_token=os.getenv("GITHUB_TOKEN", ""),
        meko_enabled=os.getenv("MEKO_ENABLED", "false").lower() in ("1", "true", "yes"),
        meko_api_url=os.getenv("MEKO_API_URL", "http://127.0.0.1:8787"),
        meko_api_key=os.getenv("MEKO_API_KEY", ""),
        meko_timeout_seconds=float(os.getenv("MEKO_TIMEOUT_SECONDS", "1.5")),
        meko_cb_threshold=int(os.getenv("MEKO_CIRCUIT_BREAKER_THRESHOLD", "3")),
        meko_cb_cooldown_sec=float(os.getenv("MEKO_CIRCUIT_BREAKER_COOLDOWN_SEC", "30")),
        meko_async_flush=os.getenv("MEKO_ASYNC_FLUSH", "false").lower() in ("1", "true", "yes"),
    )
