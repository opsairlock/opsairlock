"""Outbound-only control-plane worker executing Slack-dispatched OpsAirlock commands."""

from __future__ import annotations

import base64
import io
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
from .approval import ApprovalClient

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



def _bridge_ws_stream(client: ApprovalClient, local_base_url: str, item: Dict[str, object]) -> None:
    stream_id = str(item["stream_id"])
    ws_path = str(item.get("path", "/"))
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
            rctx = ssl.create_default_context()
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
    req = urllib.request.Request(f"{local_base_url.rstrip('/')}{path}", data=body, headers=headers, method=method)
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
    poll_interval: float = 2.0,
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
            res = execute_remote_action(action, args, cli_runner=cli_runner)
            client.post_command_result(cmd_id, res["status"], res["result_text"])
            processed += 1
        if once:
            return processed
        time.sleep(poll_interval)
