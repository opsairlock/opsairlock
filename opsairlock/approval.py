"""Outbound-only Human-in-the-Loop (HITL) approval & pairing client for OpsAirlock Router."""

from __future__ import annotations

import http.client
import io
import json
import os
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional

from . import DEFAULT_ROUTER_URL, __version__


OS_CA_BUNDLE_CANDIDATES = (
    "/etc/ssl/cert.pem",                  # macOS / Alpine / OpenBSD
    "/private/etc/ssl/cert.pem",          # macOS fallback
    "/etc/ssl/certs/ca-certificates.crt", # Debian / Ubuntu / Alpine
    "/etc/pki/tls/certs/ca-bundle.crt",   # RHEL / CentOS / Fedora / Rocky
    "/etc/ssl/certs/ca-bundle.crt",       # Fedora / Amazon Linux
    "/etc/ssl/ca-bundle.pem",             # SUSE / openSUSE
    "/usr/local/share/certs/ca-root-nss.crt",  # FreeBSD
)


def build_tls_context(extra_candidates: Optional[List[str]] = None) -> ssl.SSLContext:
    """Create a verified SSLContext that works out of the box on macOS, Windows, and Linux.

    Handles standalone Python builds (such as uv/uvx on macOS or minimal Linux) whose
    compiled-in OpenSSL CA path is missing, without requiring third-party packages.
    """
    ctx = ssl.create_default_context()
    try:
        loaded = int(ctx.cert_store_stats().get("x509_ca", 0))
    except Exception:
        loaded = 0

    if loaded > 0:
        return ctx

    # Windows native certificate store fallback
    if sys.platform == "win32":
        try:
            ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
            if int(ctx.cert_store_stats().get("x509_ca", 0)) > 0:
                return ctx
        except Exception:
            pass

    # macOS & Linux standard OS CA bundle locations
    candidates = list(extra_candidates or []) + list(OS_CA_BUNDLE_CANDIDATES)
    for ca_path in candidates:
        if ca_path and os.path.isfile(ca_path):
            try:
                ctx.load_verify_locations(cafile=ca_path)
                if int(ctx.cert_store_stats().get("x509_ca", 0)) > 0:
                    return ctx
            except Exception:
                continue

    # Optional certifi fallback if present in host environment
    try:
        import certifi  # type: ignore
        ctx.load_verify_locations(cafile=certifi.where())
    except Exception:
        pass

    return ctx


class ApprovalClient:
    """Submits lightweight approval tickets to OpsAirlock Approval Router and polls verdict."""

    def __init__(
        self,
        router_url: Optional[str] = None,
        router_token: Optional[str] = None,
        server_label: Optional[str] = None,
        poll_interval: float = 2.0,
        timeout_seconds: float = 120.0,
    ) -> None:
        def _clean(val: str) -> str:
            return val.strip(" \t\r\n`\"'<>")

        self.router_url = _clean(
            router_url if router_url is not None else os.environ.get("OPSAIRLOCK_ROUTER_URL", "")
        ).rstrip("/")
        self.router_token = _clean(
            router_token if router_token is not None else os.environ.get("OPSAIRLOCK_ROUTER_TOKEN", "")
        )
        self.server_label = _clean(server_label or os.environ.get("OPSAIRLOCK_TARGET", "prod-server"))
        self.poll_interval = poll_interval
        self.timeout_seconds = timeout_seconds
        self._tls = threading.local()
        self._ssl_ctx: Optional[ssl.SSLContext] = None

    @property
    def is_configured(self) -> bool:
        return bool(self.router_url and self.router_token)

    def _validate_router_url_scheme(self) -> None:
        parsed = urllib.parse.urlparse(self.router_url)
        host = (parsed.hostname or "").lower()
        is_local = host in ("127.0.0.1", "localhost", "::1")
        if parsed.scheme != "https" and not (parsed.scheme == "http" and is_local):
            raise ValueError(
                f"Refusing to connect to non-HTTPS remote router URL: {self.router_url!r}"
            )

    def _get_ssl_context(self) -> ssl.SSLContext:
        if self._ssl_ctx is None:
            self._ssl_ctx = build_tls_context()
        return self._ssl_ctx

    def _close_thread_conn(self) -> None:
        conn = getattr(self._tls, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        self._tls.conn = None
        self._tls.conn_key = None

    def _get_thread_conn(
        self, parsed: urllib.parse.ParseResult, timeout: float
    ) -> http.client.HTTPConnection:
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        key = (parsed.scheme, host, port)
        conn = getattr(self._tls, "conn", None)
        if conn is not None and getattr(self._tls, "conn_key", None) == key:
            conn.timeout = timeout
            if getattr(conn, "sock", None) is not None:
                try:
                    conn.sock.settimeout(timeout)
                except OSError:
                    self._close_thread_conn()
                    conn = None
        else:
            self._close_thread_conn()
            conn = None

        if conn is None:
            if parsed.scheme == "https":
                conn = http.client.HTTPSConnection(
                    host, port, timeout=timeout, context=self._get_ssl_context()
                )
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout)
            self._tls.conn = conn
            self._tls.conn_key = key
        return conn

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        with_auth: bool = True,
        extra_headers: Optional[Dict[str, str]] = None,
        timeout: float = 15.0,
    ) -> Dict[str, Any]:
        self._validate_router_url_scheme()
        parsed = urllib.parse.urlparse(self.router_url)
        base_path = parsed.path.rstrip("/")
        full_path = f"{base_path}{path}" if base_path else path
        url = f"{self.router_url}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers: Dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": f"OpsAirlock-CLI/{__version__}",
            "Connection": "keep-alive",
        }
        if with_auth and self.router_token:
            headers["Authorization"] = f"Bearer {self.router_token}"
        if extra_headers:
            headers.update(extra_headers)
        if data is not None:
            headers["Content-Type"] = "application/json"

        last_exc: Optional[BaseException] = None
        for attempt in range(2):
            conn = self._get_thread_conn(parsed, timeout=timeout)
            try:
                conn.request(method, full_path, body=data, headers=headers)
                resp = conn.getresponse()
                raw_bytes = resp.read()
                status = resp.status
                reason = resp.reason
                resp_headers = resp.headers
                should_close = bool(
                    getattr(resp, "will_close", False)
                    or str(resp.getheader("Connection", "") or "").strip().lower() == "close"
                )
                if should_close:
                    self._close_thread_conn()
                if status >= 400:
                    raise urllib.error.HTTPError(
                        url, status, reason, resp_headers, io.BytesIO(raw_bytes)
                    )
                raw = raw_bytes.decode("utf-8").strip()
                return json.loads(raw) if raw else {}
            except urllib.error.HTTPError:
                raise
            except (
                http.client.RemoteDisconnected,
                http.client.BadStatusLine,
                BrokenPipeError,
                ConnectionResetError,
                ConnectionAbortedError,
            ) as exc:
                self._close_thread_conn()
                last_exc = exc
                if attempt == 0:
                    continue
                raise urllib.error.URLError(exc) from exc
            except (http.client.HTTPException, OSError) as exc:
                self._close_thread_conn()
                last_exc = exc
                raise urllib.error.URLError(exc) from exc
        raise urllib.error.URLError(last_exc or OSError("HTTP request failed"))

    def start_pairing(
        self,
        channel_type: str = "slack",
        on_pair_url: Optional[Callable[[Dict[str, Any]], None]] = None,
        host_summary: str = "",
        allow_remote_deploy: bool = False,
        allowed_workdirs: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Initiate zero-ID pairing via clickable URL / QR page and poll for issued token."""
        if not self.router_url:
            self.router_url = DEFAULT_ROUTER_URL
        pair_body: Dict[str, Any] = {
            "server_label": self.server_label,
            "channel_type": channel_type,
            "allow_remote_deploy": bool(allow_remote_deploy),
            "allowed_workdirs": list(allowed_workdirs or []),
        }
        if host_summary:
            pair_body["host_summary"] = host_summary
        started = self._request(
            "POST",
            "/api/v1/pair/start",
            pair_body,
            with_auth=False,
        )
        if on_pair_url is not None:
            on_pair_url(started)

        pair_code = started.get("pair_code")
        if not pair_code:
            raise RuntimeError("Router did not return a pair_code.")

        deadline = time.monotonic() + self.timeout_seconds
        while time.monotonic() < deadline:
            poll_secret = str(started.get("poll_secret", "") or "")
            extra_hdrs = {"X-Pair-Secret": poll_secret} if poll_secret else None
            state = self._request("GET", f"/api/v1/pair/{pair_code}", with_auth=False, extra_headers=extra_hdrs)
            status = str(state.get("status", "PENDING")).upper()
            if status == "COMPLETED" and state.get("token"):
                return state
            if status == "EXPIRED":
                raise RuntimeError("Pairing code expired. Please run 'opsairlock connect' again.")
            time.sleep(self.poll_interval)
        raise TimeoutError("Pairing timed out waiting for Slack/Telegram confirmation.")

    def request_approval(
        self,
        actor: str,
        channel: str,
        command: str,
        rule_ids: List[str],
        severity: str,
    ) -> Dict[str, Any]:
        """Request human approval for a high-risk command. Fails closed if router is absent or unreachable."""
        if not self.is_configured:
            return {
                "verdict": "DENIED_NO_ROUTER",
                "approved": False,
                "reason": "Blocked by Fail-Closed policy (no OpsAirlock Approval Router connected).",
            }

        try:
            created = self._request(
                "POST",
                "/api/v1/approvals",
                {
                    "server_label": self.server_label,
                    "actor": actor,
                    "channel": channel,
                    "command": command,
                    "rule_ids": rule_ids,
                    "severity": severity,
                },
            )
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return {
                "verdict": "DENIED_ROUTER_ERROR",
                "approved": False,
                "reason": f"Approval Router unreachable (Fail-Closed): {exc}",
            }

        req_id = created.get("request_id")
        if not req_id:
            return {
                "verdict": "DENIED_ROUTER_ERROR",
                "approved": False,
                "reason": "Approval Router returned no request_id (Fail-Closed).",
            }

        deadline = time.monotonic() + self.timeout_seconds
        while time.monotonic() < deadline:
            try:
                state = self._request("GET", f"/api/v1/approvals/{req_id}")
            except (urllib.error.URLError, OSError, ValueError) as exc:
                return {
                    "verdict": "DENIED_ROUTER_ERROR",
                    "approved": False,
                    "request_id": req_id,
                    "reason": f"Approval Router poll error (Fail-Closed): {exc}",
                }

            status = str(state.get("status", "PENDING")).upper()
            if status == "APPROVED":
                return {
                    "verdict": "APPROVED",
                    "approved": True,
                    "request_id": req_id,
                    "decided_by": state.get("decided_by"),
                }
            if status in ("DENIED", "EXPIRED"):
                return {
                    "verdict": status,
                    "approved": False,
                    "request_id": req_id,
                    "decided_by": state.get("decided_by"),
                    "reason": f"Command {status.lower()} by server owner.",
                }
            time.sleep(self.poll_interval)

        return {
            "verdict": "TIMED_OUT",
            "approved": False,
            "request_id": req_id,
            "reason": f"Approval request {req_id} timed out after {int(self.timeout_seconds)}s (Fail-Closed).",
        }

    def send_digest(self, report: Dict[str, Any]) -> Dict[str, Any]:
        """Push sanitized audit digest metadata (zero raw stdout/secrets) to Approval Router."""
        if not self.is_configured:
            return {"sent": False, "reason": "No Approval Router connected."}
        payload = {
            "server_label": self.server_label,
            "overall_status": report.get("overall_status", "GREEN"),
            "summary": report.get("summary", {}),
            "flagged_rules": sorted({f.get("rule_id", "") for f in report.get("findings", []) if f.get("rule_id")}),
            "replay_urls": [s.get("replay_url", "") for s in report.get("sessions", []) if s.get("replay_url")][:5],
        }
        return self._request("POST", "/api/v1/digest", payload)

    def poll_next_command(
        self,
        wait: int = 0,
        host_summary: str = "",
        allow_remote_deploy: Optional[bool] = None,
        allowed_workdirs: Optional[List[str]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Poll next Slack-dispatched management command from Approval Router (supports Long-Polling)."""
        if not self.is_configured:
            return None
        wait_clamped = max(0, min(int(wait or 0), 20))
        path = f"/api/v1/commands/next?wait={wait_clamped}" if wait_clamped > 0 else "/api/v1/commands/next"
        extra: Dict[str, str] = {}
        if host_summary:
            extra["X-OpsAirlock-Host-Summary"] = host_summary
        if allow_remote_deploy is not None:
            extra["X-OpsAirlock-Allow-Remote-Deploy"] = "1" if allow_remote_deploy else "0"
        if allowed_workdirs is not None:
            extra["X-OpsAirlock-Allowed-Workdirs"] = ",".join(allowed_workdirs)
        req_timeout = max(15.0, float(wait_clamped) + 10.0)
        res = self._request("GET", path, extra_headers=(extra or None), timeout=req_timeout)
        return res.get("command")

    def sync_capabilities(
        self,
        host_summary: str = "",
        allow_remote_deploy: bool = False,
        allowed_workdirs: Optional[List[str]] = None,
    ) -> bool:
        """Immediately push node capability state to Approval Router without popping commands."""
        if not self.is_configured:
            return False
        extra: Dict[str, str] = {
            "X-OpsAirlock-Sync-Only": "1",
            "X-OpsAirlock-Allow-Remote-Deploy": "1" if allow_remote_deploy else "0",
            "X-OpsAirlock-Allowed-Workdirs": ",".join(allowed_workdirs or []),
        }
        if host_summary:
            extra["X-OpsAirlock-Host-Summary"] = host_summary
        try:
            self._request("GET", "/api/v1/commands/next?wait=0", extra_headers=extra, timeout=10.0)
            return True
        except Exception:
            return False

    def post_command_result(self, cmd_id: str, status: str, result_text: str) -> Dict[str, Any]:
        """Return sanitized command execution result to Approval Router."""
        return self._request(
            "POST",
            f"/api/v1/commands/{cmd_id}/result",
            {"status": status, "result_text": result_text},
        )

    def poll_next_proxy_request(self) -> Optional[Dict[str, Any]]:
        """Poll next incoming subdomain HTTP request for zero-config Web SSH tunneling."""
        if not self.is_configured:
            return None
        res = self._request("GET", "/api/v1/proxy/next")
        return res.get("request")

    def post_proxy_response(self, req_id: str, status: int, headers: Dict[str, str], body_b64: str) -> Dict[str, Any]:
        """Return local Warpgate HTTP response back through the zero-config subdomain tunnel."""
        return self._request(
            "POST",
            f"/api/v1/proxy/{req_id}/response",
            {"status": status, "headers": headers, "body_b64": body_b64},
        )

    def verify_approval(self, approval_id: str, actor: str, command: str) -> bool:
        """Verify with Approval Router that approval_id is APPROVED and bound to exact (actor, command)."""
        if not self.is_configured or not approval_id:
            return False
        try:
            state = self._request("GET", f"/api/v1/approvals/{approval_id}", with_auth=True)
        except Exception:
            return False
        if str(state.get("status", "")).upper() != "APPROVED":
            return False
        if str(state.get("actor", "")) != actor:
            return False
        if str(state.get("command", "")) != command:
            return False
        return True

    def consume_approval(self, approval_id: str, actor: str, command: str) -> bool:
        """Atomically consume an APPROVED ticket on the Router (single-use across daemon restarts)."""
        if not self.is_configured or not approval_id:
            return False
        try:
            res = self._request(
                "POST",
                f"/api/v1/approvals/{approval_id}/consume",
                payload={"actor": actor, "command": command},
                with_auth=True,
            )
            return bool(res.get("consumed"))
        except urllib.error.HTTPError:
            return False
        except Exception:
            return False

    def revoke_agent_tokens(self, actor: str = "", revoke_all: bool = False) -> int:
        """Revoke minted oat_* agent tokens on the Router during opsairlock revoke."""
        if not self.is_configured:
            return 0
        res = self._request(
            "POST",
            "/api/v1/agent-tokens/revoke",
            payload={"actor": actor, "all": bool(revoke_all)},
            with_auth=True,
        )
        return int(res.get("revoked", 0))

    def mint_agent_token_details(self, actor: str, expires_at: str) -> Optional[Dict[str, Any]]:
        """Mint a least-privilege agent-scoped token (oat_*) and return Router's authoritative expires_at."""
        if not self.is_configured:
            return None
        try:
            res = self._request(
                "POST",
                "/api/v1/agent-tokens",
                payload={"actor": actor, "expires_at": expires_at},
                with_auth=True,
            )
            tok = str(res.get("agent_token", "")).strip()
            if not tok:
                return None
            return {
                "agent_token": tok,
                "expires_at": str(res.get("expires_at") or expires_at).strip(),
                "ttl_clamped": bool(res.get("ttl_clamped", False)),
            }
        except Exception:
            return None

    def mint_agent_token(self, actor: str, expires_at: str) -> Optional[str]:
        """Mint a least-privilege agent-scoped token (oat_*) so AI agents never receive the admin router token."""
        details = self.mint_agent_token_details(actor=actor, expires_at=expires_at)
        return str(details["agent_token"]) if details else None

    def _dispatch_mcp_via_router(
        self,
        body: Dict[str, Any],
        timeout: int = 30,
        poll_interval: float = 0.5,
        wait: int = 15,
    ) -> Dict[str, Any]:
        """Internal helper to submit /api/v1/mcp/exec and long-poll until completion."""
        if not self.is_configured:
            return {
                "exit_code": 126,
                "stdout": "",
                "stderr": "OpsAirlock Router is not configured.",
            }
        try:
            created = self._request(
                "POST",
                "/api/v1/mcp/exec",
                payload=body,
                with_auth=True,
            )
        except Exception as exc:
            return {
                "exit_code": 1,
                "stdout": "",
                "stderr": f"Failed to submit MCP command to Router: {exc}",
            }

        exec_id = str(created.get("exec_id", ""))
        host_summary = str(created.get("host_summary", "") or "")
        if not exec_id:
            return {
                "exit_code": 1,
                "stdout": "",
                "stderr": "Router did not return an exec_id.",
            }

        wait_cap = max(0, min(int(wait or 0), 20))
        deadline = time.monotonic() + max(15.0, float(timeout) + 15.0)
        while time.monotonic() < deadline:
            remaining = max(0.0, deadline - time.monotonic())
            step_wait = min(wait_cap, int(remaining)) if wait_cap > 0 else 0
            poll_path = f"/api/v1/mcp/exec/{exec_id}?wait={step_wait}" if step_wait > 0 else f"/api/v1/mcp/exec/{exec_id}"
            req_timeout = max(15.0, float(step_wait) + 10.0)
            try:
                status_resp = self._request("GET", poll_path, with_auth=True, timeout=req_timeout)
            except Exception as exc:
                return {
                    "exit_code": 1,
                    "stdout": "",
                    "stderr": f"Router poll error while waiting for MCP output: {exc}",
                }
            if status_resp.get("host_summary"):
                host_summary = str(status_resp.get("host_summary", ""))
            st = str(status_resp.get("status", "PENDING")).upper()
            if st in ("COMPLETED", "FAILED"):
                queue_ms = status_resp.get("queue_ms")
                raw_text = str(status_resp.get("result_text", "") or "")
                try:
                    parsed = json.loads(raw_text)
                    if isinstance(parsed, dict):
                        out: Dict[str, Any] = dict(parsed)
                        if "exit_code" in out and out["exit_code"] is not None:
                            out["exit_code"] = int(out["exit_code"])
                        if "stdout" in out:
                            out["stdout"] = str(out["stdout"])
                        if "stderr" in out:
                            out["stderr"] = str(out["stderr"])
                        if queue_ms is not None:
                            out["queue_ms"] = int(queue_ms)
                        if host_summary:
                            out["host_summary"] = host_summary
                        if out.get("approval_required") and isinstance(out.get("rule_ids"), list):
                            out["rule_ids"] = [str(r) for r in out["rule_ids"]]
                        return out
                except json.JSONDecodeError:
                    pass
                out_fallback: Dict[str, Any] = {
                    "exit_code": 0 if st == "COMPLETED" else 1,
                    "stdout": raw_text if st == "COMPLETED" else "",
                    "stderr": "" if st == "COMPLETED" else raw_text,
                }
                if queue_ms is not None:
                    out_fallback["queue_ms"] = int(queue_ms)
                if host_summary:
                    out_fallback["host_summary"] = host_summary
                return out_fallback
            if step_wait <= 0:
                time.sleep(poll_interval)

        return {
            "exit_code": 124,
            "stdout": "",
            "stderr": f"Timed out waiting for VPS daemon to execute command ({timeout}s). Ensure opsairlock-daemon is running.",
        }

    def execute_via_router(
        self,
        actor: str,
        command: str,
        timeout: int = 30,
        poll_interval: float = 0.5,
        approval_id: str = "",
        wait: int = 15,
    ) -> Dict[str, Any]:
        """Dispatch a sandboxed MCP shell command over HTTPS 443 via Approval Router."""
        body: Dict[str, Any] = {
            "action": "mcp_exec",
            "actor": actor,
            "command": command,
            "timeout": int(timeout),
        }
        if approval_id:
            body["approval_id"] = approval_id
        return self._dispatch_mcp_via_router(
            body=body, timeout=timeout, poll_interval=poll_interval, wait=wait
        )

    def start_job_via_router(
        self,
        actor: str,
        command: str,
        max_duration_sec: int = 300,
        approval_id: str = "",
        wait: int = 15,
    ) -> Dict[str, Any]:
        """Dispatch a detached background job (start_job) over HTTPS 443 via Approval Router."""
        body: Dict[str, Any] = {
            "action": "mcp_start_job",
            "actor": actor,
            "command": command,
            "max_duration_sec": max(10, min(int(max_duration_sec), 1800)),
        }
        if approval_id:
            body["approval_id"] = approval_id
        return self._dispatch_mcp_via_router(body=body, timeout=30, wait=wait)

    def poll_job_via_router(
        self,
        actor: str,
        job_id: str,
        tail_lines: int = 50,
        wait: int = 15,
    ) -> Dict[str, Any]:
        """Poll a detached background job (poll_job) over HTTPS 443 via Approval Router."""
        body: Dict[str, Any] = {
            "action": "mcp_poll_job",
            "actor": actor,
            "job_id": str(job_id).strip(),
            "tail_lines": max(1, min(int(tail_lines or 50), 200)),
        }
        return self._dispatch_mcp_via_router(body=body, timeout=30, wait=wait)
