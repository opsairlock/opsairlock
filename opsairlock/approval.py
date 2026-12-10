"""Outbound-only Human-in-the-Loop (HITL) approval & pairing client for OpsAirlock Router."""

from __future__ import annotations

import json
import os
import ssl
import sys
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

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        with_auth: bool = True,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        self._validate_router_url_scheme()
        url = f"{self.router_url}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers: Dict[str, str] = {"Accept": "application/json", "User-Agent": f"OpsAirlock-CLI/{__version__}"}
        if with_auth and self.router_token:
            headers["Authorization"] = f"Bearer {self.router_token}"
        if extra_headers:
            headers.update(extra_headers)
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=15, context=build_tls_context()) as resp:
            raw = resp.read().decode("utf-8").strip()
            return json.loads(raw) if raw else {}

    def start_pairing(
        self,
        channel_type: str = "slack",
        on_pair_url: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """Initiate zero-ID pairing via clickable URL / QR page and poll for issued token."""
        if not self.router_url:
            self.router_url = DEFAULT_ROUTER_URL
        started = self._request(
            "POST",
            "/api/v1/pair/start",
            {"server_label": self.server_label, "channel_type": channel_type},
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

    def poll_next_command(self) -> Optional[Dict[str, Any]]:
        """Poll next Slack-dispatched management command from Approval Router."""
        if not self.is_configured:
            return None
        res = self._request("GET", "/api/v1/commands/next")
        return res.get("command")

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

    def execute_via_router(
        self,
        actor: str,
        command: str,
        timeout: int = 30,
        poll_interval: float = 0.5,
        approval_id: str = "",
    ) -> Dict[str, Any]:
        """Dispatch a sandboxed MCP shell command over HTTPS 443 via Approval Router."""
        if not self.is_configured:
            return {
                "exit_code": 126,
                "stdout": "",
                "stderr": "OpsAirlock Router is not configured.",
            }
        try:
            body: Dict[str, Any] = {"actor": actor, "command": command, "timeout": int(timeout)}
            if approval_id:
                body["approval_id"] = approval_id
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
        if not exec_id:
            return {
                "exit_code": 1,
                "stdout": "",
                "stderr": "Router did not return an exec_id.",
            }

        deadline = time.monotonic() + max(15.0, float(timeout) + 15.0)
        while time.monotonic() < deadline:
            try:
                status_resp = self._request("GET", f"/api/v1/mcp/exec/{exec_id}", with_auth=True)
            except Exception as exc:
                return {
                    "exit_code": 1,
                    "stdout": "",
                    "stderr": f"Router poll error while waiting for MCP output: {exc}",
                }
            st = str(status_resp.get("status", "PENDING")).upper()
            if st in ("COMPLETED", "FAILED"):
                raw_text = str(status_resp.get("result_text", "") or "")
                try:
                    parsed = json.loads(raw_text)
                    if isinstance(parsed, dict) and "exit_code" in parsed:
                        out: Dict[str, Any] = {
                            "exit_code": int(parsed.get("exit_code", 0)),
                            "stdout": str(parsed.get("stdout", "")),
                            "stderr": str(parsed.get("stderr", "")),
                        }
                        if parsed.get("approval_required"):
                            out["approval_required"] = True
                            if isinstance(parsed.get("rule_ids"), list):
                                out["rule_ids"] = [str(r) for r in parsed["rule_ids"]]
                        return out
                except json.JSONDecodeError:
                    pass
                return {
                    "exit_code": 0 if st == "COMPLETED" else 1,
                    "stdout": raw_text if st == "COMPLETED" else "",
                    "stderr": "" if st == "COMPLETED" else raw_text,
                }
            time.sleep(poll_interval)

        return {
            "exit_code": 124,
            "stdout": "",
            "stderr": f"Timed out waiting for VPS daemon to execute command ({timeout}s). Ensure opsairlock-daemon is running.",
        }
