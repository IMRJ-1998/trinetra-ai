"""Clone the 5 community cybersecurity skill repositories and cve-mcp-server.

Usage:
    python scripts/setup_repos.py [--dry-run] [--skip-mcp-venv]
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SKILLS_REPO_DIR = ROOT_DIR / "skills_repo"
MCP_SERVERS_DIR = ROOT_DIR / "mcp_servers"

SKILL_REPOS: dict[str, str] = {
    "anthropic-cybersecurity-skills": "https://github.com/mukul975/anthropic-cybersecurity-skills.git",
    "trailofbits-skills": "https://github.com/trailofbits/skills.git",
    "Privacy-Data-Protection-Skills": "https://github.com/mukul975/Privacy-Data-Protection-Skills.git",
    "Claude-Red": "https://github.com/SnailSploit/Claude-Red.git",
    "reverse-skill": "https://github.com/zhaoxuya520/reverse-skill.git",
}

CVE_MCP_REPO = ("cve-mcp-server", "https://github.com/mukul975/cve-mcp-server.git")


def run_cmd(cmd: list[str], cwd: Path | None = None, dry_run: bool = False) -> int:
    """Execute a subprocess command and stream status."""
    printable = " ".join(cmd)
    print(f"[setup] $ {printable}" + (f" (cwd={cwd})" if cwd else ""))
    if dry_run:
        return 0
    proc = subprocess.run(cmd, cwd=str(cwd) if cwd else None, check=False)
    return proc.returncode


def clone_or_update(name: str, url: str, target_root: Path, dry_run: bool = False) -> Path:
    """Shallow-clone a repository or pull updates if already present."""
    dest = target_root / name
    target_root.mkdir(parents=True, exist_ok=True)
    if (dest / ".git").exists():
        print(f"[setup] Updating existing repo: {dest}")
        run_cmd(["git", "-C", str(dest), "pull", "--ff-only"], dry_run=dry_run)
    else:
        print(f"[setup] Shallow cloning {url} -> {dest}")
        rc = run_cmd(["git", "clone", "--depth", "1", url, str(dest)], dry_run=dry_run)
        if rc != 0:
            print(f"[setup] WARNING: git clone returned {rc} for {url}", file=sys.stderr)
    return dest


def setup_cve_mcp_venv(mcp_dir: Path, dry_run: bool = False) -> None:
    """Create an isolated virtual environment inside mcp_servers/cve-mcp-server."""
    venv_dir = mcp_dir / ".venv"
    if not dry_run and not venv_dir.exists():
        print(f"[setup] Creating isolated venv at {venv_dir}")
        rc = run_cmd([sys.executable, "-m", "venv", str(venv_dir)], dry_run=dry_run)
        if rc != 0:
            print("[setup] WARNING: Failed to create venv for cve-mcp-server", file=sys.stderr)
            return

    if os.name == "nt":
        pip_bin = venv_dir / "Scripts" / "pip.exe"
        py_bin = venv_dir / "Scripts" / "python.exe"
    else:
        pip_bin = venv_dir / "bin" / "pip"
        py_bin = venv_dir / "bin" / "python"

    req_file = mcp_dir / "requirements.txt"
    pyproject_file = mcp_dir / "pyproject.toml"
    if dry_run:
        print(f"[setup] Would install dependencies into {venv_dir}")
        return

    if req_file.exists():
        run_cmd([str(py_bin), "-m", "pip", "install", "--upgrade", "pip"], dry_run=dry_run)
        run_cmd([str(pip_bin), "install", "-r", str(req_file)], dry_run=dry_run)
    elif pyproject_file.exists():
        run_cmd([str(py_bin), "-m", "pip", "install", "--upgrade", "pip"], dry_run=dry_run)
        run_cmd([str(pip_bin), "install", "-e", str(mcp_dir)], dry_run=dry_run)
    else:
        print(f"[setup] No requirements.txt or pyproject.toml found in {mcp_dir}; venv created empty.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Clone TRINETRA.ai skill repos and cve-mcp-server.")
    parser.add_argument("--dry-run", action="store_true", help="Print planned commands without executing.")
    parser.add_argument("--skip-mcp-venv", action="store_true", help="Skip creating isolated venv for cve-mcp-server.")
    args = parser.parse_args()

    for repo_name, repo_url in SKILL_REPOS.items():
        clone_or_update(repo_name, repo_url, SKILLS_REPO_DIR, dry_run=args.dry_run)

    mcp_name, mcp_url = CVE_MCP_REPO
    mcp_dir = clone_or_update(mcp_name, mcp_url, MCP_SERVERS_DIR, dry_run=args.dry_run)
    if not args.skip_mcp_venv:
        setup_cve_mcp_venv(mcp_dir, dry_run=args.dry_run)

    print("[setup] Complete. Next step: python scripts/index_skills.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
