"""Render copy-pasteable Human & Agent handover cards."""

from __future__ import annotations

import json
from typing import Optional

import re

from . import PRODUCT_NAME, PRODUCT_URL, __version__


def _sanitize_note(note: str) -> str:
    """Strip newlines and control characters from --note to prevent handover card injection."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(note or ""))
    return re.sub(r"\s+", " ", cleaned).strip()[:200]


def render_human_handover(
    base_url: str,
    username: str,
    password: str,
    target: str,
    expires_at: str,
    profile: str = "readonly",
    workdir: Optional[str] = None,
    note: str = "",
) -> str:
    web_ssh_url = f"{base_url.rstrip('/')}/@warpgate"
    scope = f"{profile} ({workdir})" if workdir else profile
    clean_note = _sanitize_note(note)
    purpose = f"\nPurpose      : {clean_note}" if clean_note else ""
    return f"""============================================================
  {PRODUCT_NAME} — Temporary Contractor Access Pass (Web SSH)
============================================================
Web SSH URL  : {web_ssh_url}
Username     : {username}
Password     : {password}
Target Host  : {target}
Sandbox      : {scope}
Auto-Expires : {expires_at} (UTC){purpose}

How to connect:
  1. Open the Web SSH URL in your browser and sign in.
  2. Click target '{target}' to open the browser terminal.
  3. Notice: All commands and terminal output are recorded for security audit.

Secured by {PRODUCT_NAME} ({PRODUCT_URL})
============================================================"""


def render_agent_handover(
    host: str,
    ssh_port: int,
    username: str,
    password: str,
    target: str,
    expires_at: str,
    profile: str = "readonly",
    workdir: Optional[str] = None,
    router_url: str = "",
    router_token: str = "",
    note: str = "",
    direct_transport: bool = False,
    ssh_key_b64: str = "",
) -> str:
    ssh_cmd = f"ssh -p {ssh_port} {username}:{target}@{host}"
    mcp_env = {
        "OPSAIRLOCK_HOST": host,
        "OPSAIRLOCK_SSH_PORT": str(ssh_port),
        "OPSAIRLOCK_USER": username,
        "OPSAIRLOCK_TARGET": target,
    }
    if router_url and router_token:
        mcp_env["OPSAIRLOCK_ROUTER_URL"] = router_url
        mcp_env["OPSAIRLOCK_ROUTER_TOKEN"] = router_token
    if direct_transport:
        mcp_env["OPSAIRLOCK_TRANSPORT"] = "ssh"
    if ssh_key_b64:
        mcp_env["OPSAIRLOCK_SSH_KEY_B64"] = ssh_key_b64

    mcp_block = json.dumps(
        {"mcpServers": {"opsairlock": {"command": "uvx", "args": ["--from", f"opsairlock=={__version__}", "opsairlock-mcp"], "env": mcp_env}}},
        indent=2,
    )
    is_router_mode = (not direct_transport) and bool(router_url and router_token) and host.startswith("s-") and host.endswith(".opsairlock.com")
    if is_router_mode:
        options_section = (
            "MCP Server Config (Cursor / Claude Code / Trae / .mcp.json — Zero-Port HTTPS 443):\n"
            f"{mcp_block}"
        )
    else:
        options_section = (
            f"Option 1 — Standard SSH (Claude Code / Codex / CLI Agents):\n  {ssh_cmd}\n\n"
            f"Option 2 — MCP Server Config (Claude Desktop / Cursor / .mcp.json):\n{mcp_block}"
        )
    scope = f"{profile} ({workdir})" if workdir else profile
    clean_note = _sanitize_note(note)
    purpose = f"\nPurpose      : {clean_note}" if clean_note else ""
    password_line = f"\nPassword     : {password}" if (not is_router_mode and password) else ""
    if direct_transport and not (router_url and router_token):
        notice_line = "Notice: Free-port direct SSH mode (no Slack HITL Router); OS sandbox and Warpgate session recording are active."
    else:
        notice_line = "Notice: High-risk commands trigger human approval (or fail closed) and all actions are audited."
    return f"""============================================================
  {PRODUCT_NAME} — Temporary AI Agent Access Pass
============================================================
Username     : {username}{password_line}
Target Host  : {target}
Sandbox      : {scope}
Auto-Expires : {expires_at} (UTC){purpose}

{options_section}

{notice_line}
Secured by {PRODUCT_NAME} ({PRODUCT_URL})
============================================================"""
