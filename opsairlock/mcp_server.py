"""Zero-dependency stdio JSON-RPC 2.0 MCP Server for OpsAirlock with HITL Guardrail."""

from __future__ import annotations

import atexit
import base64
import json
import re
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, IO, List, Optional

from . import __version__
from .approval import ApprovalClient
from .audit_engine import classify_command
from .config import mcp_audit_log_path, write_secret_file
from .ttl import iso_utc, utc_now

MCP_PROTOCOL_VERSION = "2024-11-05"


class OpsAirlockMCPServer:
    """Routes AI Agent tool calls through pre-execution guardrails, HITL approval, and Agent SSH."""

    def __init__(
        self,
        host: Optional[str] = None,
        ssh_port: Optional[int] = None,
        user: Optional[str] = None,
        target: Optional[str] = None,
        audit_log: Optional[Path] = None,
        dry_run: Optional[bool] = None,
        approval_client: Optional[ApprovalClient] = None,
    ) -> None:
        def _clean(val: str) -> str:
            return val.strip(" \t\r\n`\"'<>")

        self.host = _clean(host or os.environ.get("OPSAIRLOCK_HOST", "localhost"))
        self.ssh_port = ssh_port or int(_clean(os.environ.get("OPSAIRLOCK_SSH_PORT", "2222")) or "2222")
        self.user = _clean(user or os.environ.get("OPSAIRLOCK_USER", "agent-ops"))
        self.target = _clean(target or os.environ.get("OPSAIRLOCK_TARGET", "prod-server"))
        self.transport = _clean(os.environ.get("OPSAIRLOCK_TRANSPORT", "auto")).lower()
        self.ssh_key_path = _clean(os.environ.get("OPSAIRLOCK_SSH_KEY_PATH", ""))
        self.ssh_key_b64 = _clean(os.environ.get("OPSAIRLOCK_SSH_KEY_B64", ""))
        self.audit_log = audit_log or mcp_audit_log_path()
        self.approval_client = approval_client or ApprovalClient(server_label=self.target)
        if dry_run is None:
            self.dry_run = os.environ.get("OPSAIRLOCK_DRY_RUN", "0") == "1"
        else:
            self.dry_run = dry_run

    def _resolve_ssh_key_path(self) -> Optional[str]:
        """Return an explicit SSH private key path for direct_ssh (-i / IdentitiesOnly=yes)."""
        if self.ssh_key_path:
            expanded = str(Path(self.ssh_key_path).expanduser())
            if os.path.isfile(expanded):
                return expanded
        if self.ssh_key_b64:
            cached = getattr(self, "_ephemeral_key_file", None)
            if isinstance(cached, Path) and cached.is_file():
                return str(cached)
            try:
                raw_key = base64.b64decode(self.ssh_key_b64.encode("ascii"))
            except Exception:
                return None
            safe_user = re.sub(r"[^a-zA-Z0-9._-]", "_", self.user or "agent")[:48]
            keys_dir = self.audit_log.parent / "keys"
            keys_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(keys_dir, 0o700)
            except OSError:
                pass
            now_ts = time.time()
            try:
                for old_kf in keys_dir.glob("*.key"):
                    try:
                        if old_kf.is_file() and (now_ts - old_kf.stat().st_mtime) > 43200:
                            old_kf.unlink()
                    except OSError:
                        pass
            except OSError:
                pass
            key_file = keys_dir / f"{safe_user}.{os.getpid()}.key"
            write_secret_file(key_file, raw_key)
            if not getattr(self, "_ephemeral_key_cleanup_registered", False):
                def _cleanup_key(kp: Path = key_file) -> None:
                    try:
                        if kp.exists():
                            kp.unlink()
                    except OSError:
                        pass
                atexit.register(_cleanup_key)
                self._ephemeral_key_cleanup_registered = True
            self._ephemeral_key_file = key_file
            return str(key_file)
        return None

    def _build_direct_ssh_cmd(self, command: str) -> List[str]:
        for field_name, val in (("user", self.user), ("target", self.target), ("host", self.host)):
            s = str(val or "")
            if not s or s.startswith("-") or any(c.isspace() or ord(c) < 32 for c in s):
                raise ValueError(f"Unsafe SSH {field_name} value (option injection blocked): {s!r}")
        cmd = [
            "ssh",
            "-p",
            str(self.ssh_port),
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={self.audit_log.parent / 'known_hosts'}",
            "-o",
            "BatchMode=yes",
        ]
        key_path = self._resolve_ssh_key_path()
        if key_path:
            cmd.extend(["-i", key_path, "-o", "IdentitiesOnly=yes"])
        cmd.extend(["--", f"{self.user}:{self.target}@{self.host}", command])
        return cmd

    def _append_audit_entry(
        self,
        audit_id: str,
        command: str,
        exit_code: int,
        duration_ms: int,
        verdict: str = "ALLOWED",
        rule_ids: Optional[List[str]] = None,
    ) -> None:
        self.audit_log.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp": iso_utc(utc_now()),
            "audit_id": audit_id,
            "session_id": f"mcp-{audit_id}",
            "actor": self.user,
            "channel": "AGENT_MCP",
            "host": self.host,
            "target": self.target,
            "command": command,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
            "verdict": verdict,
            "rule_ids": rule_ids or [],
        }
        write_secret_file(self.audit_log, json.dumps(entry) + "\n", append=True)

    def execute_remote_command(self, command: str, timeout: int = 30) -> Dict[str, Any]:
        audit_id = secrets.token_hex(6)
        start = time.monotonic()

        # Pre-execution risk classification & HITL approval / Fail-Closed gate
        hits = classify_command(command)
        critical_hits = [h for h in hits if h["severity"] == "CRITICAL"]
        if (
            not self.dry_run
            and not critical_hits
            and os.environ.get("OPSAIRLOCK_MCP_BLOCK_SECRET_ACCESS", "1") == "1"
            and any(h.get("rule_id") == "SECRET_ACCESS" for h in hits)
        ):
            critical_hits = [{"rule_id": "SECRET_ACCESS", "severity": "CRITICAL"}]
        rule_ids = [h["rule_id"] for h in hits]
        verdict = "ALLOWED"
        approval_id = ""

        is_local_direct_ssh = (self.transport == "ssh") and (not self.approval_client.is_configured)
        if critical_hits:
            if is_local_direct_ssh:
                # Free-port direct SSH mode (no Router/Slack configured): rely on OS sandbox + Warpgate recording
                verdict = "ALLOWED_LOCAL_SANDBOX"
            else:
                decision = self.approval_client.request_approval(
                    actor=self.user,
                    channel="AGENT_MCP",
                    command=command,
                    rule_ids=[h["rule_id"] for h in critical_hits],
                    severity="CRITICAL",
                )
                verdict = str(decision.get("verdict", "DENIED"))
                if not decision.get("approved"):
                    duration_ms = int((time.monotonic() - start) * 1000)
                    self._append_audit_entry(
                        audit_id, command, exit_code=126, duration_ms=duration_ms,
                        verdict=verdict, rule_ids=rule_ids,
                    )
                    return {
                        "audit_id": audit_id,
                        "exit_code": 126,
                        "verdict": verdict,
                        "stdout": "",
                        "stderr": decision.get("reason", "Blocked by OpsAirlock guardrail."),
                    }
                approval_id = str(decision.get("request_id", "") or "")

        transport_used = "dry_run" if self.dry_run else "direct_ssh"
        extra_meta: Dict[str, Any] = {}
        if self.dry_run:
            stdout = f"[dry-run] {self.user}:{self.target}@{self.host}:{self.ssh_port} $ {command}\n"
            stderr = ""
            exit_code = 0
        elif self.approval_client.is_configured and self.transport != "ssh":
            transport_used = "router_https_443"
            exec_kwargs = {"actor": self.user, "command": command, "timeout": timeout}
            if approval_id:
                exec_kwargs["approval_id"] = approval_id
            r_res = self.approval_client.execute_via_router(**exec_kwargs)
            if not approval_id and r_res.get("approval_required"):
                policy_rules = [str(r) for r in (r_res.get("rule_ids") or ["POLICY_REQUIRED"])]
                for pr in policy_rules:
                    if pr not in rule_ids:
                        rule_ids.append(pr)
                decision = self.approval_client.request_approval(
                    actor=self.user,
                    channel="AGENT_MCP",
                    command=command,
                    rule_ids=policy_rules,
                    severity="CRITICAL",
                )
                verdict = str(decision.get("verdict", "DENIED"))
                if not decision.get("approved"):
                    duration_ms = int((time.monotonic() - start) * 1000)
                    self._append_audit_entry(
                        audit_id, command, exit_code=126, duration_ms=duration_ms,
                        verdict=verdict, rule_ids=rule_ids,
                    )
                    return {
                        "audit_id": audit_id,
                        "exit_code": 126,
                        "verdict": verdict,
                        "stdout": "",
                        "stderr": decision.get("reason", "Blocked by OpsAirlock daemon policy guardrail."),
                    }
                approval_id = str(decision.get("request_id", "") or "")
                exec_kwargs["approval_id"] = approval_id
                r_res = self.approval_client.execute_via_router(**exec_kwargs)
            stdout = str(r_res.get("stdout", ""))
            stderr = str(r_res.get("stderr", ""))
            exit_code = int(r_res.get("exit_code", 1))
            for mk in ("queue_ms", "exec_ms", "host_summary"):
                if r_res.get(mk) is not None and r_res.get(mk) != "":
                    extra_meta[mk] = r_res[mk]
        else:
            ssh_cmd = self._build_direct_ssh_cmd(command)
            try:
                proc = subprocess.run(
                    ssh_cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                stdout = proc.stdout
                stderr = proc.stderr
                exit_code = proc.returncode
            except subprocess.TimeoutExpired:
                stdout = ""
                stderr = f"Command timed out after {timeout}s."
                exit_code = 124
            except OSError as exc:
                stdout = ""
                stderr = f"SSH transport error: {exc}"
                exit_code = 127

        duration_ms = int((time.monotonic() - start) * 1000)
        self._append_audit_entry(
            audit_id, command, exit_code, duration_ms, verdict=verdict, rule_ids=rule_ids
        )
        out_dict: Dict[str, Any] = {
            "audit_id": audit_id,
            "exit_code": exit_code,
            "verdict": verdict,
            "transport": transport_used,
            "stdout": stdout,
            "stderr": stderr,
        }
        out_dict.update(extra_meta)
        return out_dict

    def start_job(self, command: str, max_duration_sec: int = 300) -> Dict[str, Any]:
        audit_id = secrets.token_hex(6)
        start = time.monotonic()
        max_dur = max(10, min(int(max_duration_sec or 300), 1800))

        hits = classify_command(command)
        critical_hits = [h for h in hits if h["severity"] == "CRITICAL"]
        if (
            not self.dry_run
            and not critical_hits
            and os.environ.get("OPSAIRLOCK_MCP_BLOCK_SECRET_ACCESS", "1") == "1"
            and any(h.get("rule_id") == "SECRET_ACCESS" for h in hits)
        ):
            critical_hits = [{"rule_id": "SECRET_ACCESS", "severity": "CRITICAL"}]
        rule_ids = [h["rule_id"] for h in hits]
        verdict = "ALLOWED"
        approval_id = ""

        if critical_hits and not self.dry_run:
            decision = self.approval_client.request_approval(
                actor=self.user,
                channel="AGENT_MCP",
                command=command,
                rule_ids=[h["rule_id"] for h in critical_hits],
                severity="CRITICAL",
            )
            verdict = str(decision.get("verdict", "DENIED"))
            if not decision.get("approved"):
                duration_ms = int((time.monotonic() - start) * 1000)
                self._append_audit_entry(
                    audit_id, f"[start_job] {command}", exit_code=126, duration_ms=duration_ms,
                    verdict=verdict, rule_ids=rule_ids,
                )
                return {
                    "audit_id": audit_id,
                    "exit_code": 126,
                    "verdict": verdict,
                    "stderr": decision.get("reason", "Blocked by OpsAirlock guardrail."),
                }
            approval_id = str(decision.get("request_id", "") or "")

        if self.dry_run:
            res: Dict[str, Any] = {
                "audit_id": audit_id,
                "exit_code": 0,
                "verdict": verdict,
                "transport": "dry_run",
                "job_id": f"job_{secrets.token_hex(6)}",
                "status": "running",
                "effective_timeout_sec": max_dur,
            }
            self._append_audit_entry(audit_id, f"[start_job] {command}", 0, int((time.monotonic() - start) * 1000), verdict=verdict, rule_ids=rule_ids)
            return res

        if not (self.approval_client.is_configured and self.transport != "ssh"):
            return {
                "audit_id": audit_id,
                "exit_code": 126,
                "verdict": "DENIED_UNSUPPORTED_TRANSPORT",
                "stderr": "start_job requires router_https_443 transport.",
            }

        r_res = self.approval_client.start_job_via_router(
            actor=self.user,
            command=command,
            max_duration_sec=max_dur,
            approval_id=approval_id,
        )
        if not approval_id and r_res.get("approval_required"):
            policy_rules = [str(r) for r in (r_res.get("rule_ids") or ["POLICY_REQUIRED"])]
            for pr in policy_rules:
                if pr not in rule_ids:
                    rule_ids.append(pr)
            decision = self.approval_client.request_approval(
                actor=self.user,
                channel="AGENT_MCP",
                command=command,
                rule_ids=policy_rules,
                severity="CRITICAL",
            )
            verdict = str(decision.get("verdict", "DENIED"))
            if not decision.get("approved"):
                duration_ms = int((time.monotonic() - start) * 1000)
                self._append_audit_entry(
                    audit_id, f"[start_job] {command}", exit_code=126, duration_ms=duration_ms,
                    verdict=verdict, rule_ids=rule_ids,
                )
                return {
                    "audit_id": audit_id,
                    "exit_code": 126,
                    "verdict": verdict,
                    "stderr": decision.get("reason", "Blocked by OpsAirlock daemon policy guardrail."),
                }
            approval_id = str(decision.get("request_id", "") or "")
            r_res = self.approval_client.start_job_via_router(
                actor=self.user,
                command=command,
                max_duration_sec=max_dur,
                approval_id=approval_id,
            )

        rc = int(r_res.get("exit_code", 0) if r_res.get("exit_code") is not None else 0)
        duration_ms = int((time.monotonic() - start) * 1000)
        self._append_audit_entry(
            audit_id, f"[start_job:{r_res.get('job_id', '-')}] {command}", rc, duration_ms,
            verdict=verdict, rule_ids=rule_ids,
        )
        out = dict(r_res)
        out["audit_id"] = audit_id
        out["exit_code"] = rc
        out["verdict"] = verdict
        out["transport"] = "router_https_443"
        return out

    def poll_job(self, job_id: str, tail_lines: int = 50, wait_sec: int = 0) -> Dict[str, Any]:
        from .jobs import JOB_ID_RE
        jid = str(job_id or "").strip()
        if not JOB_ID_RE.fullmatch(jid):
            return {
                "exit_code": 2,
                "error_code": "INVALID_JOB_ID",
                "stderr": f"Invalid job_id format: {job_id!r}",
            }
        tail_n = max(1, min(int(tail_lines or 50), 200))
        wait_s = max(0, min(int(wait_sec or 0), 60))
        if self.dry_run:
            return {
                "job_id": jid,
                "status": "exited",
                "exit_code": 0,
                "elapsed_sec": 0,
                "tail_output": "[dry-run]",
                "log_truncated": False,
                "transport": "dry_run",
            }
        if not (self.approval_client.is_configured and self.transport != "ssh"):
            return {
                "exit_code": 126,
                "stderr": "poll_job requires router_https_443 transport.",
            }
        deadline = time.monotonic() + wait_s if wait_s > 0 else 0.0
        while True:
            r_res = self.approval_client.poll_job_via_router(
                actor=self.user, job_id=jid, tail_lines=tail_n
            )
            out = dict(r_res)
            out["transport"] = "router_https_443"
            if wait_s <= 0:
                return out
            if "error_code" in out:
                return out
            status = out.get("status")
            if status is None and int(out.get("exit_code", 0) or 0) != 0:
                return out
            if status != "running":
                return out
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return out
            time.sleep(min(5.0, max(0.2, remaining)))

    def handle_request(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(request, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object."},
            }
        req_id = request.get("id")
        method = request.get("method", "")
        raw_params = request.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object."},
            }
        params = raw_params or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "opsairlock-mcp",
                        "version": __version__,
                    },
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "airlock_exec",
                            "description": (
                                "Execute a shell command on the remote server through "
                                "OpsAirlock pre-execution guardrails, HITL approval, and audited SSH."
                            ),
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "command": {
                                        "type": "string",
                                        "description": "Shell command to run on the target host.",
                                    },
                                    "timeout": {
                                        "type": "integer",
                                        "description": "Execution timeout in seconds (1..120, default 30).",
                                        "default": 30,
                                    },
                                },
                                "required": ["command"],
                            },
                        },
                        {
                            "name": "airlock_status",
                            "description": (
                                "Inspect current OpsAirlock MCP session boundary, router status, and audit log path."
                            ),
                            "inputSchema": {"type": "object", "properties": {}},
                        },
                        {
                            "name": "start_job",
                            "description": (
                                "Start a detached long-running background shell job inside the sandboxed remote host "
                                "(through the same HITL guardrail as airlock_exec; max 2 concurrent jobs)."
                            ),
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "command": {
                                        "type": "string",
                                        "description": "Shell command to run asynchronously in the background.",
                                    },
                                    "max_duration_sec": {
                                        "type": "integer",
                                        "description": "Maximum job runtime in seconds (clamped to 10..1800, default 300).",
                                        "default": 300,
                                    },
                                },
                                "required": ["command"],
                            },
                        },
                        {
                            "name": "poll_job",
                            "description": (
                                "Read-only poll of a background job's status, exit code, elapsed time, and log tail."
                            ),
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "job_id": {
                                        "type": "string",
                                        "description": "Job ID returned by start_job (format: job_<12 hex chars>).",
                                    },
                                    "tail_lines": {
                                        "type": "integer",
                                        "description": "Number of trailing log lines to return (1..200, default 50).",
                                        "default": 50,
                                    },
                                    "wait_sec": {
                                        "type": "integer",
                                        "description": "Optional local long-poll wait in seconds (0..60, default 0). Polls until the job exits or wait_sec elapses.",
                                        "default": 0,
                                    },
                                },
                                "required": ["job_id"],
                            },
                        },
                    ]
                },
            }

        if method == "tools/call":
            tool_name = params.get("name")
            raw_args = params.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid arguments: expected JSON object."},
                }
            args = raw_args or {}
            if tool_name == "airlock_status":
                status_payload = {
                    "host": self.host,
                    "ssh_port": self.ssh_port,
                    "user": self.user,
                    "target": self.target,
                    "router_configured": self.approval_client.is_configured,
                    "transport": "router_https_443" if (self.approval_client.is_configured and self.transport != "ssh") else "direct_ssh",
                    "ssh_key_configured": bool(self._resolve_ssh_key_path()),
                    "audit_log_path": str(self.audit_log),
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(status_payload, indent=2)}]
                    },
                }
            if tool_name == "airlock_exec":
                command = str(args.get("command", "")).strip()
                if not command:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Missing required argument 'command'."},
                    }
                try:
                    timeout = max(1, min(120, int(args.get("timeout", 30))))
                except (TypeError, ValueError):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid 'timeout': must be an integer between 1 and 120."},
                    }
                exec_res = self.execute_remote_command(command, timeout=timeout)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(exec_res, indent=2)}],
                        "isError": exec_res["exit_code"] != 0,
                    },
                }
            if tool_name == "start_job":
                command = str(args.get("command", "")).strip()
                if not command:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Missing required argument 'command'."},
                    }
                try:
                    max_dur = max(10, min(1800, int(args.get("max_duration_sec", 300))))
                except (TypeError, ValueError):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid 'max_duration_sec': must be an integer between 10 and 1800."},
                    }
                job_res = self.start_job(command, max_duration_sec=max_dur)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(job_res, indent=2)}],
                        "isError": int(job_res.get("exit_code", 0) or 0) != 0,
                    },
                }
            if tool_name == "poll_job":
                job_id = str(args.get("job_id", "")).strip()
                if not job_id:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Missing required argument 'job_id'."},
                    }
                try:
                    tail_lines = max(1, min(200, int(args.get("tail_lines", 50))))
                except (TypeError, ValueError):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid 'tail_lines': must be an integer between 1 and 200."},
                    }
                try:
                    wait_sec = max(0, min(60, int(args.get("wait_sec", 0))))
                except (TypeError, ValueError):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid 'wait_sec': must be an integer between 0 and 60."},
                    }
                poll_res = self.poll_job(job_id, tail_lines=tail_lines, wait_sec=wait_sec)
                is_err = "error_code" in poll_res or (poll_res.get("status") is None and int(poll_res.get("exit_code", 0) or 0) != 0)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(poll_res, indent=2)}],
                        "isError": is_err,
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(
        self,
        stdin: Optional[IO[str]] = None,
        stdout: Optional[IO[str]] = None,
    ) -> None:
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
                out_stream.write(json.dumps(err) + "\n")
                out_stream.flush()
                continue
            resp = self.handle_request(req)
            if resp is not None:
                out_stream.write(json.dumps(resp) + "\n")
                out_stream.flush()


def main(argv: Optional[List[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if any(flag in ("--version", "-V") for flag in args):
        print(f"opsairlock-mcp {__version__}")
        return 0
    server = OpsAirlockMCPServer()
    server.serve_stdio()
    return 0
