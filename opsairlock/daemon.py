"""Outbound-only control-plane worker executing Slack-dispatched OpsAirlock commands."""

from __future__ import annotations

import base64
import io
import json
import subprocess
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .ws_codec import client_ws_handshake, relay_ws_pair
from contextlib import redirect_stdout
from typing import Callable, Dict, List, Optional

from . import __version__
from .approval import ApprovalClient, build_tls_context
from .audit_engine import classify_command
from .sandbox import sanitize_os_username
from .ttl import GrantRegistry, parse_iso_utc, utc_now

ALLOWED_REMOTE_ACTIONS = {"status", "doctor", "audit", "grant", "revoke"}


def execute_remote_action(
    action: str,
    args: List[str],
    cli_runner: Callable[[List[str]], int],
) -> Dict[str, str]:
    """Execute a whitelisted OpsAirlock CLI action locally and capture sanitized stdout."""
    act = action.strip().lower()
    if act not in ALLOWED_REMOTE_ACTIONS:
        return {"status": "FAILED", "result_text": f"Rejected unsupported remote action: {act}"}
    buf = io.StringIO()
    try:
        with redirect_stdout(buf):
            rc = cli_runner([act] + list(args))
        out = buf.getvalue().strip() or f"Command '{act}' finished (rc={rc})."
        return {"status": "COMPLETED" if rc == 0 else "FAILED", "result_text": out[:3500]}
    except SystemExit as exc:
        out = buf.getvalue().strip() or f"Command '{act}' exited with code {exc.code}."
        return {"status": "COMPLETED" if exc.code == 0 else "FAILED", "result_text": out[:3500]}
    except Exception as exc:
        return {"status": "FAILED", "result_text": f"Execution error: {exc}"}



def execute_mcp_command(
    args: List[str],
    registry: Optional[GrantRegistry] = None,
    command_runner: Optional[Callable[[str, str, int], Dict[str, object]]] = None,
    approval_client: Optional[ApprovalClient] = None,
) -> Dict[str, str]:
    """Execute a router-dispatched MCP command strictly inside an active, non-expired sandboxed agent user."""
    if len(args) < 3:
        payload = {"exit_code": 2, "stdout": "", "stderr": "Malformed mcp_exec arguments."}
        return {"status": "FAILED", "result_text": json.dumps(payload)}

    actor = str(args[0]).strip()
    try:
        timeout = max(1, min(int(args[1]), 120))
    except ValueError:
        timeout = 30
    command = str(args[2])

    reg = registry or GrantRegistry()
    grants = reg.list_active()
    active_grant = None
    now = utc_now()
    for g in grants:
        if g.get("username") == actor and g.get("status") == "active":
            try:
                if parse_iso_utc(str(g["expires_at"])) > now:
                    active_grant = g
                    break
            except Exception:
                continue

    if not active_grant:
        payload = {
            "exit_code": 126,
            "stdout": "",
            "stderr": f"OpsAirlock: agent grant '{actor}' is expired, revoked, or not found on this host.",
        }
        return {"status": "FAILED", "result_text": json.dumps(payload)}

    # Server-side HITL enforcement: never trust the MCP client alone for CRITICAL commands.
    approval_id = str(args[3]).strip() if len(args) >= 4 else ""
    hits = classify_command(command)
    critical_hits = [h for h in hits if h["severity"] == "CRITICAL"]
    if critical_hits:
        verified = bool(
            approval_id
            and approval_client is not None
            and approval_client.verify_approval(approval_id, actor=actor, command=command)
        )
        if not verified:
            rules = ", ".join(h["rule_id"] for h in critical_hits)
            payload = {
                "exit_code": 126,
                "stdout": "",
                "stderr": f"Blocked by OpsAirlock daemon HITL guardrail ({rules}): verified approval_id required.",
            }
            return {"status": "FAILED", "result_text": json.dumps(payload)}

    os_user = sanitize_os_username(actor)
    if command_runner is not None:
        res = command_runner(os_user, command, timeout)
        rc = int(res.get("exit_code", 1))
        out = str(res.get("stdout", ""))[:16000]
        err = str(res.get("stderr", ""))[:8000]
        payload = {"exit_code": rc, "stdout": out, "stderr": err}
        return {"status": "COMPLETED" if rc == 0 else "FAILED", "result_text": json.dumps(payload)}

    try:
        proc = subprocess.run(
            ["sudo", "-n", "-u", os_user, "--", "bash", "-lc", command],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        payload = {
            "exit_code": proc.returncode,
            "stdout": proc.stdout[:16000],
            "stderr": proc.stderr[:8000],
        }
        return {"status": "COMPLETED" if proc.returncode == 0 else "FAILED", "result_text": json.dumps(payload)}
    except subprocess.TimeoutExpired:
        payload = {"exit_code": 124, "stdout": "", "stderr": f"Command timed out after {timeout}s."}
        return {"status": "FAILED", "result_text": json.dumps(payload)}
    except Exception as exc:
        payload = {"exit_code": 1, "stdout": "", "stderr": f"Sandbox execution failed: {exc}"}
        return {"status": "FAILED", "result_text": json.dumps(payload)}


def _build_safe_local_url(local_base_url: str, path: str) -> str:
    """Strictly anchor proxy path to local_base_url; blocks @host, //host, absolute URLs, and CRLF."""
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise ValueError(f"Blocked unsafe proxy path: {path!r}")
    if any(ch in path for ch in ("\r", "\n", "\\")):
        raise ValueError(f"Blocked control/backslash char in proxy path: {path!r}")
    base_parsed = urllib.parse.urlparse(local_base_url)
    target_url = f"{local_base_url.rstrip('/')}{path}"
    target_parsed = urllib.parse.urlparse(target_url)
    if (
        target_parsed.scheme != base_parsed.scheme
        or target_parsed.hostname != base_parsed.hostname
        or target_parsed.port != base_parsed.port
        or target_parsed.username is not None
        or target_parsed.password is not None
    ):
        raise ValueError(f"Blocked SSRF attempt via proxy path: {path!r}")
    return target_url


def _bridge_ws_stream(client: ApprovalClient, local_base_url: str, item: Dict[str, object]) -> None:
    stream_id = str(item["stream_id"])
    ws_path = str(item.get("path", "/"))
    try:
        _build_safe_local_url(local_base_url, ws_path)
    except ValueError:
        return
    ws_headers = dict(item.get("headers") or {})  # type: ignore[arg-type]

    local_parsed = urllib.parse.urlparse(local_base_url)
    local_host = local_parsed.hostname or "127.0.0.1"
    local_port = local_parsed.port or (443 if local_parsed.scheme == "https" else 80)

    router_parsed = urllib.parse.urlparse(client.router_url)
    router_host = router_parsed.hostname or "router.opsairlock.com"
    router_port = router_parsed.port or (443 if router_parsed.scheme == "https" else 80)

    local_sock = None
    router_sock = None
    try:
        raw_local = socket.create_connection((local_host, local_port), timeout=10)
        if local_parsed.scheme == "https":
            lctx = ssl.create_default_context()
            lctx.check_hostname = False
            lctx.verify_mode = ssl.CERT_NONE
            local_sock = lctx.wrap_socket(raw_local, server_hostname=local_host)
        else:
            local_sock = raw_local
        l_code, _ = client_ws_handshake(local_sock, f"{local_host}:{local_port}", ws_path, extra_headers=ws_headers)
        if l_code != 101:
            return

        raw_router = socket.create_connection((router_host, router_port), timeout=10)
        if router_parsed.scheme == "https":
            rctx = build_tls_context()
            router_sock = rctx.wrap_socket(raw_router, server_hostname=router_host)
        else:
            router_sock = raw_router
        r_headers = {
            "Authorization": f"Bearer {client.router_token}",
            "User-Agent": f"OpsAirlock-CLI/{__version__}",
        }
        r_code, _ = client_ws_handshake(
            router_sock,
            router_host if router_port in (80, 443) else f"{router_host}:{router_port}",
            f"/api/v1/ws-bridge/{stream_id}",
            extra_headers=r_headers,
        )
        if r_code != 101:
            return

        local_sock.settimeout(None)
        router_sock.settimeout(None)
        relay_ws_pair(router_sock, local_sock, mask_to_a=True, mask_to_b=True)
    except OSError:
        pass
    finally:
        for s in (local_sock, router_sock):
            if s:
                try:
                    s.close()
                except OSError:
                    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _rewrite_headers(resp_headers: Dict[str, str], local_base_url: str, external_host: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    local_netloc = urllib.parse.urlparse(local_base_url).netloc
    for k, v in resp_headers.items():
        if k.lower() == "location" and external_host and local_netloc in v:
            v = v.replace(f"https://{local_netloc}", f"https://{external_host}").replace(f"http://{local_netloc}", f"https://{external_host}")
        out[k] = v
    return out


def _proxy_one_request(client: ApprovalClient, local_base_url: str, external_host: str = "") -> bool:
    item = client.poll_next_proxy_request()
    if not item:
        return False
    if item.get("type") == "ws_stream":
        threading.Thread(target=_bridge_ws_stream, args=(client, local_base_url, item), daemon=True).start()
        return True
    req_id = str(item["req_id"])
    method = str(item.get("method", "GET"))
    path = str(item.get("path", "/"))
    headers = dict(item.get("headers") or {})
    if external_host:
        headers["X-Forwarded-Proto"] = "https"
        headers["X-Forwarded-Host"] = external_host
    body = base64.b64decode(item.get("body_b64", "")) if item.get("body_b64") else None

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
    try:
        safe_url = _build_safe_local_url(local_base_url, path)
    except ValueError as exc:
        client.post_proxy_response(req_id, 400, {"Content-Type": "text/plain"}, base64.b64encode(str(exc).encode("utf-8")).decode("ascii"))
        return True
    req = urllib.request.Request(safe_url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=12) as resp:
            raw = resp.read()
            hdrs = _rewrite_headers(dict(resp.headers.items()), local_base_url, external_host)
            client.post_proxy_response(req_id, resp.status, hdrs, base64.b64encode(raw).decode("ascii"))
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        hdrs = _rewrite_headers(dict(exc.headers.items()), local_base_url, external_host)
        client.post_proxy_response(req_id, exc.code, hdrs, base64.b64encode(raw).decode("ascii"))
    except OSError as exc:
        client.post_proxy_response(req_id, 502, {"Content-Type": "text/plain"}, base64.b64encode(str(exc).encode("utf-8")).decode("ascii"))
    return True


def run_daemon_loop(
    client: ApprovalClient,
    cli_runner: Callable[[List[str]], int],
    poll_interval: float = 1.0,
    once: bool = False,
    local_base_url: str = "https://127.0.0.1:8888",
    external_host: str = "",
) -> int:
    """Poll Approval Router for Slack management commands and post results back."""
    if not client.is_configured:
        raise RuntimeError("No Approval Router connected. Run 'opsairlock connect' first.")
    processed = 0
    if not once:
        def _proxy_bg() -> None:
            while True:
                try:
                    _proxy_one_request(client, local_base_url, external_host=external_host)
                except Exception:
                    time.sleep(2.0)
        threading.Thread(target=_proxy_bg, daemon=True).start()

    while True:
        cmd = client.poll_next_command()
        if cmd:
            cmd_id = str(cmd["cmd_id"])
            action = str(cmd.get("action", ""))
            args = list(cmd.get("args") or [])
            if action.strip().lower() == "mcp_exec":
                res = execute_mcp_command(args, approval_client=client)
            else:
                res = execute_remote_action(action, args, cli_runner=cli_runner)
            client.post_command_result(cmd_id, res["status"], res["result_text"])
            processed += 1
        if once:
            return processed
        time.sleep(poll_interval)
