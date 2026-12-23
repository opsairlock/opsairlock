"""Outbound-only control-plane worker executing Slack-dispatched OpsAirlock commands."""

from __future__ import annotations

import base64
from collections import OrderedDict
import io
import json
import os
import signal
import posixpath
import secrets
import subprocess
import socket
import sys
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .ws_codec import client_ws_handshake, relay_ws_pair
from contextlib import redirect_stderr, redirect_stdout
from typing import Any, Callable, Dict, List, Optional

from . import __version__
from .approval import ApprovalClient, build_tls_context
from .audit_engine import classify_command
from .config import mcp_audit_log_path, write_secret_file
from .sandbox import sanitize_os_username
from .ttl import GrantRegistry, iso_utc, parse_iso_utc, utc_now

ALLOWED_REMOTE_ACTIONS = {"status", "doctor", "audit", "grant", "revoke"}
_MAX_CONSUMED_APPROVAL_CACHE = 4096
_CONSUMED_APPROVAL_IDS: "OrderedDict[str, float]" = OrderedDict()
_CONSUMED_APPROVAL_LOCK = threading.Lock()
_WS_BRIDGE_SEMAPHORE = threading.Semaphore(32)
_MCP_EXEC_SEMAPHORE = threading.Semaphore(4)
_HTTP_PROXY_SEMAPHORE = threading.Semaphore(8)
_CLI_RUNNER_LOCK = threading.Lock()


def _append_daemon_mcp_audit(
    actor: str,
    command: str,
    exit_code: int,
    duration_ms: int,
    verdict: str,
    rule_ids: Optional[List[str]] = None,
    target: str = "",
) -> None:
    """Persist VPS-side tamper-resistant JSONL audit record for every router-dispatched mcp_exec."""
    try:
        audit_id = secrets.token_hex(6)
        entry = {
            "timestamp": iso_utc(utc_now()),
            "audit_id": audit_id,
            "session_id": f"mcp-vps-{audit_id}",
            "actor": actor,
            "channel": "AGENT_MCP_ROUTER",
            "host": "localhost",
            "target": target or os.environ.get("OPSAIRLOCK_TARGET", "prod-server"),
            "command": command,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
            "verdict": verdict,
            "rule_ids": rule_ids or [],
        }
        write_secret_file(mcp_audit_log_path(), json.dumps(entry) + "\n", append=True)
    except OSError:
        pass


def execute_remote_action(
    action: str,
    args: List[str],
    cli_runner: Callable[[List[str]], int],
) -> Dict[str, str]:
    """Execute a whitelisted OpsAirlock CLI action locally and capture sanitized stdout."""
    act = action.strip().lower()
    if act not in ALLOWED_REMOTE_ACTIONS:
        return {"status": "FAILED", "result_text": f"Rejected unsupported remote action: {act}"}
    if act == "audit":
        allowed_audit_flags = {"--since", "--user", "--format", "--notify", "--dry-run"}
        for a in args:
            a_s = str(a).strip()
            if a_s.startswith("-"):
                flag_name = a_s.split("=", 1)[0]
                if flag_name not in allowed_audit_flags:
                    return {"status": "FAILED", "result_text": f"Rejected unsafe remote audit flag: {a_s}"}
    if act == "grant":
        from .config import (
            REMOTE_DEPLOY_DISABLED_ERROR_CODE,
            REMOTE_DEPLOY_DISABLED_MESSAGE,
            get_home,
            load_env,
            resolve_allow_remote_deploy,
        )
        env_local = load_env(get_home())
        allow_remote_deploy, rd_source = resolve_allow_remote_deploy(env_local)
        if rd_source == "env_override_invalid":
            print(
                "[opsairlock-daemon] WARNING: invalid OPSAIRLOCK_ALLOW_REMOTE_DEPLOY env value; failing closed (disabled).",
                file=sys.stderr,
            )
        allowed_workdirs_raw = (
            os.environ.get("OPSAIRLOCK_ALLOWED_WORKDIRS")
            or env_local.get("OPSAIRLOCK_ALLOWED_WORKDIRS")
            or ""
        ).strip()
        allowed_workdirs = [os.path.realpath(w.strip()).rstrip("/") for w in allowed_workdirs_raw.split(",") if w.strip()]
        args_list = [str(a).strip() for a in args]
        for idx_a, a_s in enumerate(args_list):
            if not allow_remote_deploy:
                if (
                    a_s == "--service"
                    or a_s.startswith("--service=")
                    or (a_s == "--profile" and idx_a + 1 < len(args_list) and args_list[idx_a + 1].lower() == "deploy")
                    or a_s.lower() == "--profile=deploy"
                ):
                    return {
                        "status": "FAILED",
                        "error_code": REMOTE_DEPLOY_DISABLED_ERROR_CODE,
                        "result_text": f"{REMOTE_DEPLOY_DISABLED_ERROR_CODE}: {REMOTE_DEPLOY_DISABLED_MESSAGE}",
                    }
            require_wd_wl = (
                os.environ.get("OPSAIRLOCK_REQUIRE_ALLOWED_WORKDIRS")
                or env_local.get("OPSAIRLOCK_REQUIRE_ALLOWED_WORKDIRS")
                or "1"
            ).strip() == "1"
            if require_wd_wl and not allowed_workdirs:
                if a_s == "--workdir" or a_s.startswith("--workdir="):
                    return {"status": "FAILED", "result_text": "Rejected remote --workdir grant: OPSAIRLOCK_REQUIRE_ALLOWED_WORKDIRS=1 requires OPSAIRLOCK_ALLOWED_WORKDIRS to be configured."}
            if allowed_workdirs:
                wd_val = ""
                if a_s == "--workdir" and idx_a + 1 < len(args_list):
                    wd_val = args_list[idx_a + 1]
                elif a_s.startswith("--workdir="):
                    wd_val = a_s.split("=", 1)[1]
                if wd_val:
                    wd_norm = os.path.realpath(wd_val).rstrip("/")
                    if not any(wd_norm == pfx or wd_norm.startswith(pfx + "/") for pfx in allowed_workdirs):
                        return {"status": "FAILED", "result_text": f"Rejected remote --workdir {wd_norm!r}: outside OPSAIRLOCK_ALLOWED_WORKDIRS."}
    buf = io.StringIO()
    with _CLI_RUNNER_LOCK:
        prev_dispatch = os.environ.get("OPSAIRLOCK_SLACK_DISPATCH")
        os.environ["OPSAIRLOCK_SLACK_DISPATCH"] = "1"
        try:
            with redirect_stdout(buf), redirect_stderr(buf):
                rc = cli_runner([act] + list(args))
            out = buf.getvalue().strip() or f"Command '{act}' finished (rc={rc})."
            return {"status": "COMPLETED" if rc == 0 else "FAILED", "result_text": out[:3500]}
        except SystemExit as exc:
            out = buf.getvalue().strip() or f"Command '{act}' exited with code {exc.code}."
            return {"status": "COMPLETED" if exc.code == 0 else "FAILED", "result_text": out[:3500]}
        except Exception as exc:
            return {"status": "FAILED", "result_text": f"Execution error: {exc}"}
        finally:
            if prev_dispatch is None:
                os.environ.pop("OPSAIRLOCK_SLACK_DISPATCH", None)
            else:
                os.environ["OPSAIRLOCK_SLACK_DISPATCH"] = prev_dispatch




def _resolve_sandbox_initial_cwd(active_grant: Optional[Dict[str, Any]]) -> str:
    """Resolve deterministic initial working directory inside the sandboxed user shell."""
    if not isinstance(active_grant, dict):
        return "/tmp"
    profile = str(active_grant.get("profile") or "").strip().lower()
    workdir = str(active_grant.get("workdir") or "").strip()
    if workdir and os.path.isabs(workdir):
        if profile == "deploy":
            return os.path.join(workdir, "workspace")
        if profile == "workspace":
            return workdir
    return "/tmp"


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

    start = time.monotonic()
    actor = str(args[0]).strip()
    try:
        timeout = max(1, min(int(args[1]), 120))
    except ValueError:
        timeout = 30
    command = str(args[2])
    hits = classify_command(command)
    critical_hits = [h for h in hits if h["severity"] == "CRITICAL"]
    rule_ids = [h["rule_id"] for h in hits]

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
        _append_daemon_mcp_audit(
            actor, command, 126, int((time.monotonic() - start) * 1000),
            verdict="DENIED_EXPIRED_GRANT", rule_ids=rule_ids,
        )
        payload = {
            "exit_code": 126,
            "stdout": "",
            "stderr": f"OpsAirlock: agent grant '{actor}' is expired, revoked, or not found on this host.",
        }
        return {"status": "FAILED", "result_text": json.dumps(payload)}

    grant_target = str(active_grant.get("target", ""))
    # Server-side HITL enforcement: never trust the MCP client alone for CRITICAL commands.
    approval_id = str(args[3]).strip() if len(args) >= 4 else ""
    verdict = "ALLOWED"
    approval_mode = os.environ.get("OPSAIRLOCK_MCP_APPROVAL_MODE", "risk").strip().lower()
    allowed_prefixes_raw = os.environ.get("OPSAIRLOCK_MCP_ALLOWED_PREFIXES", "").strip()
    if approval_mode == "all" and not critical_hits:
        critical_hits = [{"rule_id": "POLICY_APPROVE_ALL", "severity": "CRITICAL"}]
        rule_ids = list(rule_ids) + ["POLICY_APPROVE_ALL"]
    elif allowed_prefixes_raw and not critical_hits:
        prefixes = [px.strip() for px in allowed_prefixes_raw.split(",") if px.strip()]
        cmd_strip = command.strip()
        has_shell_meta = any(tok in cmd_strip for tok in (";", "&", "|", "`", "$(", "$", "*", "?", "[", "\n", "\r", ">", "<", "\x00"))
        if prefixes and (has_shell_meta or not any(cmd_strip == px or cmd_strip.startswith(px + " ") for px in prefixes)):
            critical_hits = [{"rule_id": "POLICY_OUTSIDE_WHITELIST", "severity": "CRITICAL"}]
            rule_ids = list(rule_ids) + ["POLICY_OUTSIDE_WHITELIST"]
    if not critical_hits and os.environ.get("OPSAIRLOCK_MCP_BLOCK_SECRET_ACCESS", "1") == "1":
        if any(h.get("rule_id") == "SECRET_ACCESS" for h in hits):
            critical_hits = [{"rule_id": "SECRET_ACCESS", "severity": "CRITICAL"}]
    if critical_hits:
        with _CONSUMED_APPROVAL_LOCK:
            already_used = bool(approval_id and approval_id in _CONSUMED_APPROVAL_IDS)
        if already_used:
            _append_daemon_mcp_audit(
                actor, command, 126, int((time.monotonic() - start) * 1000),
                verdict="DENIED_REPLAY", rule_ids=rule_ids, target=grant_target,
            )
            payload = {
                "exit_code": 126,
                "stdout": "",
                "stderr": f"Blocked by OpsAirlock daemon HITL guardrail: approval_id '{approval_id}' already consumed (replay blocked).",
            }
            return {"status": "FAILED", "result_text": json.dumps(payload)}
        consume_fn = getattr(approval_client, "consume_approval", None)
        if callable(consume_fn):
            verified = bool(approval_id and consume_fn(approval_id, actor=actor, command=command))
        else:
            verified = bool(
                approval_id
                and approval_client is not None
                and approval_client.verify_approval(approval_id, actor=actor, command=command)
            )
        if not verified:
            _append_daemon_mcp_audit(
                actor, command, 126, int((time.monotonic() - start) * 1000),
                verdict="DENIED_HITL", rule_ids=rule_ids, target=grant_target,
            )
            rules = ", ".join(h["rule_id"] for h in critical_hits)
            payload = {
                "exit_code": 126,
                "stdout": "",
                "stderr": f"Blocked by OpsAirlock daemon HITL guardrail ({rules}): verified approval_id required.",
                "approval_required": True,
                "rule_ids": [h["rule_id"] for h in critical_hits],
            }
            return {"status": "FAILED", "result_text": json.dumps(payload)}
        verdict = "APPROVED"
        with _CONSUMED_APPROVAL_LOCK:
            _CONSUMED_APPROVAL_IDS[approval_id] = time.monotonic()
            while len(_CONSUMED_APPROVAL_IDS) > _MAX_CONSUMED_APPROVAL_CACHE:
                _CONSUMED_APPROVAL_IDS.popitem(last=False)

    os_user = sanitize_os_username(actor)
    if command_runner is not None:
        res = command_runner(os_user, command, timeout)
        rc = int(res.get("exit_code", 1))
        out = str(res.get("stdout", ""))[:16000]
        err = str(res.get("stderr", ""))[:8000]
        _append_daemon_mcp_audit(
            actor, command, rc, int((time.monotonic() - start) * 1000),
            verdict=verdict, rule_ids=rule_ids, target=grant_target,
        )
        exec_ms = max(0, int((time.monotonic() - start) * 1000))
        payload = {"exit_code": rc, "stdout": out, "stderr": err, "exec_ms": exec_ms}
        return {"status": "COMPLETED" if rc == 0 else "FAILED", "result_text": json.dumps(payload)}

    try:
        # Enforce timeout INSIDE the os_user UID boundary so non-root daemon never attempts
        # SIGKILL against setuid-root sudo (which raises EPERM and deadlocks Popen.__exit__.wait).
        sandbox_cwd = _resolve_sandbox_initial_cwd(active_grant)
        wrapper_script = f'cd -- "$2" 2>/dev/null || cd /tmp; exec timeout -k 5 {int(timeout)} /bin/bash --noprofile --norc -c "$1"'
        proc = subprocess.run(
            ["sudo", "-n", "-u", os_user, "--", "/bin/bash", "--noprofile", "--norc", "-c", wrapper_script, "--", command, sandbox_cwd],
            cwd="/tmp",
            capture_output=True,
            text=True,
            timeout=timeout + 15,
        )
        elapsed_s = time.monotonic() - start
        rc = proc.returncode
        stdout_txt = proc.stdout[:16000]
        stderr_txt = proc.stderr[:8000]
        if rc == 124 or (rc == 137 and elapsed_s >= float(timeout)):
            rc = 124
            if not stderr_txt.strip():
                stderr_txt = f"Command timed out after {timeout}s."
        _append_daemon_mcp_audit(
            actor, command, rc, int(elapsed_s * 1000),
            verdict=verdict, rule_ids=rule_ids, target=grant_target,
        )
        payload = {
            "exit_code": rc,
            "stdout": stdout_txt,
            "stderr": stderr_txt,
            "exec_ms": max(0, int(elapsed_s * 1000)),
        }
        return {"status": "COMPLETED" if rc == 0 else "FAILED", "result_text": json.dumps(payload)}
    except subprocess.TimeoutExpired:
        _append_daemon_mcp_audit(
            actor, command, 124, int((time.monotonic() - start) * 1000),
            verdict=verdict, rule_ids=rule_ids, target=grant_target,
        )
        payload = {"exit_code": 124, "stdout": "", "stderr": f"Command timed out after {timeout}s."}
        return {"status": "FAILED", "result_text": json.dumps(payload)}
    except Exception as exc:
        _append_daemon_mcp_audit(
            actor, command, 1, int((time.monotonic() - start) * 1000),
            verdict=verdict, rule_ids=rule_ids, target=grant_target,
        )
        payload = {"exit_code": 1, "stdout": "", "stderr": f"Sandbox execution failed: {exc}"}
        return {"status": "FAILED", "result_text": json.dumps(payload)}



def _run_jobs_cli_as_user(os_user: str, sub_args: List[str], timeout: int = 20) -> Dict[str, Any]:
    """Invoke opsairlock.jobs inside os_user UID boundary using the existing hardened bash sudoers rule."""
    import getpass
    try:
        current_user = getpass.getuser()
    except Exception:
        current_user = ""
    bash_script = 'py="$1"; shift; exec "$py" -m opsairlock.jobs "$@"'
    if current_user == os_user:
        cmd = [sys.executable, "-m", "opsairlock.jobs"] + sub_args
    else:
        cmd = [
            "sudo", "-n", "-u", os_user, "--",
            "/bin/bash", "--noprofile", "--norc", "-c", bash_script, "--",
            sys.executable,
        ] + sub_args
    proc = subprocess.run(cmd, cwd="/tmp", capture_output=True, text=True, timeout=timeout, check=False)
    raw = (proc.stdout or "").strip()
    if raw:
        try:
            parsed = json.loads(raw.splitlines()[-1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    err_detail = (proc.stderr or raw or f"opsairlock.jobs exited with code {proc.returncode}").strip()
    return {"exit_code": proc.returncode or 1, "stderr": err_detail[:4000]}


def _find_active_grant(actor: str, registry: Optional[GrantRegistry] = None) -> Optional[Dict[str, Any]]:
    reg = registry or GrantRegistry()
    now = utc_now()
    for g in reg.list_active():
        if g.get("username") == actor and g.get("status") == "active":
            try:
                if parse_iso_utc(str(g["expires_at"])) > now:
                    return g
            except Exception:
                continue
    return None


def _enforce_server_hitl(
    actor: str,
    command: str,
    approval_id: str,
    grant_target: str,
    start: float,
    approval_client: Optional[ApprovalClient],
) -> tuple[Optional[Dict[str, str]], str, List[str]]:
    """Shared server-side HITL check for mcp_exec and mcp_start_job."""
    hits = classify_command(command)
    critical_hits = [h for h in hits if h["severity"] == "CRITICAL"]
    rule_ids = [h["rule_id"] for h in hits]
    verdict = "ALLOWED"
    approval_mode = os.environ.get("OPSAIRLOCK_MCP_APPROVAL_MODE", "risk").strip().lower()
    allowed_prefixes_raw = os.environ.get("OPSAIRLOCK_MCP_ALLOWED_PREFIXES", "").strip()
    if approval_mode == "all" and not critical_hits:
        critical_hits = [{"rule_id": "POLICY_APPROVE_ALL", "severity": "CRITICAL"}]
        rule_ids = list(rule_ids) + ["POLICY_APPROVE_ALL"]
    elif allowed_prefixes_raw and not critical_hits:
        prefixes = [px.strip() for px in allowed_prefixes_raw.split(",") if px.strip()]
        cmd_strip = command.strip()
        has_shell_meta = any(tok in cmd_strip for tok in (";", "&", "|", "`", "$(", "$", "*", "?", "[", "\n", "\r", ">", "<", "\x00"))
        if prefixes and (has_shell_meta or not any(cmd_strip == px or cmd_strip.startswith(px + " ") for px in prefixes)):
            critical_hits = [{"rule_id": "POLICY_OUTSIDE_WHITELIST", "severity": "CRITICAL"}]
            rule_ids = list(rule_ids) + ["POLICY_OUTSIDE_WHITELIST"]
    if not critical_hits and os.environ.get("OPSAIRLOCK_MCP_BLOCK_SECRET_ACCESS", "1") == "1":
        if any(h.get("rule_id") == "SECRET_ACCESS" for h in hits):
            critical_hits = [{"rule_id": "SECRET_ACCESS", "severity": "CRITICAL"}]
    if critical_hits:
        with _CONSUMED_APPROVAL_LOCK:
            already_used = bool(approval_id and approval_id in _CONSUMED_APPROVAL_IDS)
        if already_used:
            _append_daemon_mcp_audit(
                actor, command, 126, int((time.monotonic() - start) * 1000),
                verdict="DENIED_REPLAY", rule_ids=rule_ids, target=grant_target,
            )
            payload = {
                "exit_code": 126,
                "stdout": "",
                "stderr": f"Blocked by OpsAirlock daemon HITL guardrail: approval_id '{approval_id}' already consumed (replay blocked).",
            }
            return {"status": "FAILED", "result_text": json.dumps(payload)}, "DENIED_REPLAY", rule_ids
        consume_fn = getattr(approval_client, "consume_approval", None)
        if callable(consume_fn):
            verified = bool(approval_id and consume_fn(approval_id, actor=actor, command=command))
        else:
            verified = bool(
                approval_id
                and approval_client is not None
                and approval_client.verify_approval(approval_id, actor=actor, command=command)
            )
        if not verified:
            _append_daemon_mcp_audit(
                actor, command, 126, int((time.monotonic() - start) * 1000),
                verdict="DENIED_HITL", rule_ids=rule_ids, target=grant_target,
            )
            rules = ", ".join(h["rule_id"] for h in critical_hits)
            payload = {
                "exit_code": 126,
                "stdout": "",
                "stderr": f"Blocked by OpsAirlock daemon HITL guardrail ({rules}): verified approval_id required.",
                "approval_required": True,
                "rule_ids": [h["rule_id"] for h in critical_hits],
            }
            return {"status": "FAILED", "result_text": json.dumps(payload)}, "DENIED_HITL", rule_ids
        verdict = "APPROVED"
        with _CONSUMED_APPROVAL_LOCK:
            _CONSUMED_APPROVAL_IDS[approval_id] = time.monotonic()
            while len(_CONSUMED_APPROVAL_IDS) > _MAX_CONSUMED_APPROVAL_CACHE:
                _CONSUMED_APPROVAL_IDS.popitem(last=False)
    return None, verdict, rule_ids


def execute_mcp_start_job(
    args: List[str],
    registry: Optional[GrantRegistry] = None,
    job_runner: Optional[Callable[[str, str, str, int], Dict[str, Any]]] = None,
    approval_client: Optional[ApprovalClient] = None,
) -> Dict[str, str]:
    """Start a detached background job inside an active, non-expired sandboxed agent user."""
    if len(args) < 3:
        payload = {"exit_code": 2, "stderr": "Malformed mcp_start_job arguments."}
        return {"status": "FAILED", "result_text": json.dumps(payload)}

    start = time.monotonic()
    actor = str(args[0]).strip()
    try:
        max_duration_sec = max(10, min(int(args[1]), 1800))
    except ValueError:
        max_duration_sec = 300
    command = str(args[2])
    approval_id = str(args[3]).strip() if len(args) >= 4 else ""

    active_grant = _find_active_grant(actor, registry=registry)
    if not active_grant:
        _append_daemon_mcp_audit(
            actor, f"[start_job] {command}", 126, int((time.monotonic() - start) * 1000),
            verdict="DENIED_EXPIRED_GRANT",
        )
        payload = {
            "exit_code": 126,
            "stderr": f"OpsAirlock: agent grant '{actor}' is expired, revoked, or not found on this host.",
        }
        return {"status": "FAILED", "result_text": json.dumps(payload)}

    grant_target = str(active_grant.get("target", ""))
    blocked, verdict, rule_ids = _enforce_server_hitl(
        actor=actor,
        command=command,
        approval_id=approval_id,
        grant_target=grant_target,
        start=start,
        approval_client=approval_client,
    )
    if blocked is not None:
        return blocked

    grant_remaining_sec = max(
        1, int((parse_iso_utc(str(active_grant["expires_at"])) - utc_now()).total_seconds())
    )
    effective_timeout_sec = max(1, min(max_duration_sec, grant_remaining_sec))
    os_user = sanitize_os_username(actor)

    if job_runner is not None:
        res = job_runner(os_user, actor, command, effective_timeout_sec)
    else:
        res = _run_jobs_cli_as_user(
            os_user,
            [
                "start",
                "--os-user", os_user,
                "--actor", actor,
                "--timeout", str(effective_timeout_sec),
                "--command", command,
            ],
        )

    rc = int(res.get("exit_code", 0) if res.get("exit_code") is not None else 0)
    exec_ms = max(0, int((time.monotonic() - start) * 1000))
    res["exec_ms"] = exec_ms
    _append_daemon_mcp_audit(
        actor, f"[start_job:{res.get('job_id', '-')}] {command}", rc, exec_ms,
        verdict=verdict, rule_ids=rule_ids, target=grant_target,
    )
    return {"status": "COMPLETED" if rc == 0 else "FAILED", "result_text": json.dumps(res)}


def execute_mcp_poll_job(
    args: List[str],
    registry: Optional[GrantRegistry] = None,
    job_poller: Optional[Callable[[str, str, str, int], Dict[str, Any]]] = None,
) -> Dict[str, str]:
    """Poll a detached background job strictly within the caller's active sandboxed actor boundary."""
    if len(args) < 2:
        payload = {"exit_code": 2, "stderr": "Malformed mcp_poll_job arguments."}
        return {"status": "FAILED", "result_text": json.dumps(payload)}

    start = time.monotonic()
    actor = str(args[0]).strip()
    job_id = str(args[1]).strip()
    try:
        tail_lines = max(1, min(int(args[2]) if len(args) >= 3 else 50, 200))
    except ValueError:
        tail_lines = 50

    from .jobs import JOB_ID_RE
    if not JOB_ID_RE.fullmatch(job_id):
        payload = {"exit_code": 2, "error_code": "INVALID_JOB_ID", "stderr": f"Invalid job_id format: {job_id!r}"}
        return {"status": "FAILED", "result_text": json.dumps(payload)}

    active_grant = _find_active_grant(actor, registry=registry)
    if not active_grant:
        payload = {
            "exit_code": 126,
            "stderr": f"OpsAirlock: agent grant '{actor}' is expired, revoked, or not found on this host.",
        }
        return {"status": "FAILED", "result_text": json.dumps(payload)}

    os_user = sanitize_os_username(actor)
    if job_poller is not None:
        res = job_poller(os_user, actor, job_id, tail_lines)
    else:
        res = _run_jobs_cli_as_user(
            os_user,
            [
                "poll",
                "--os-user", os_user,
                "--actor", actor,
                "--job-id", job_id,
                "--tail-lines", str(tail_lines),
            ],
        )

    res["exec_ms"] = max(0, int((time.monotonic() - start) * 1000))
    ok = "error_code" not in res and not (res.get("status") is None and int(res.get("exit_code", 0) or 0) != 0)
    return {"status": "COMPLETED" if ok else "FAILED", "result_text": json.dumps(res)}

def _build_safe_local_url(local_base_url: str, path: str, allow_admin: bool = False) -> str:
    """Strictly anchor proxy path to local_base_url; blocks @host, //host, CRLF, and /@warpgate/admin."""
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise ValueError(f"Blocked unsafe proxy path: {path!r}")
    if any(ch in path for ch in ("\r", "\n", "\\")):
        raise ValueError(f"Blocked control/backslash char in proxy path: {path!r}")
    if not allow_admin and os.environ.get("OPSAIRLOCK_ALLOW_PROXY_ADMIN", "0") != "1":
        raw_p = urllib.parse.urlparse(path).path or "/"
        if ";" in raw_p or "%25" in raw_p.lower():
            raise ValueError("Blocked ambiguous proxy path (semicolon or double-encoding) for Warpgate Admin protection")
        decoded = raw_p
        for _ in range(3):
            nxt = urllib.parse.unquote(decoded)
            if nxt == decoded:
                break
            decoded = nxt
        norm = posixpath.normpath(decoded).lower()
        if norm == "/@warpgate/admin" or norm.startswith("/@warpgate/admin/") or "/@warpgate/admin" in decoded.lower():
            raise ValueError("Blocked access to Warpgate Admin console via public subdomain proxy")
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


def _bridge_ws_stream(
    client: ApprovalClient,
    local_base_url: str,
    item: Dict[str, object],
    external_host: str = "",
) -> None:
    if not _WS_BRIDGE_SEMAPHORE.acquire(blocking=False):
        return
    try:
        _bridge_ws_stream_inner(client, local_base_url, item, external_host=external_host)
    finally:
        _WS_BRIDGE_SEMAPHORE.release()


def _bridge_ws_stream_inner(
    client: ApprovalClient,
    local_base_url: str,
    item: Dict[str, object],
    external_host: str = "",
) -> None:
    import re as _re
    stream_id = str(item.get("stream_id", ""))
    if not _re.fullmatch(r"ws_[a-f0-9]{8,32}", stream_id):
        return
    ws_path = str(item.get("path", "/"))
    try:
        _build_safe_local_url(local_base_url, ws_path)
    except ValueError:
        return
    raw_headers = dict(item.get("headers") or {})  # type: ignore[arg-type]
    ws_headers = {
        k: v for k, v in raw_headers.items()
        if str(k).lower() not in ("host", "x-forwarded-host", "x-forwarded-proto", "sec-websocket-extensions")
    }
    if external_host:
        ws_headers["X-Forwarded-Proto"] = "https"
        ws_headers["X-Forwarded-Host"] = external_host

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
            from .config import build_local_warpgate_tls_context
            lctx = build_local_warpgate_tls_context()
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

        relay_ws_pair(router_sock, local_sock, mask_to_a=True, mask_to_b=True, idle_timeout=1800.0)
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


def _rewrite_headers(resp_headers: Any, local_base_url: str, external_host: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    seen_lower: Dict[str, str] = {}
    local_netloc = urllib.parse.urlparse(local_base_url).netloc
    items = resp_headers.items() if hasattr(resp_headers, "items") else list(resp_headers or [])
    for k, raw_v in items:
        vals = raw_v if isinstance(raw_v, list) else [raw_v]
        lk = str(k).lower()
        canonical_k = seen_lower.setdefault(lk, str(k))
        for item in vals:
            v = str(item)
            if lk == "location" and external_host and local_netloc in v:
                v = v.replace(f"https://{local_netloc}", f"https://{external_host}").replace(f"http://{local_netloc}", f"https://{external_host}")
            if canonical_k not in out:
                out[canonical_k] = v
            else:
                cur = out[canonical_k]
                if isinstance(cur, list):
                    cur.append(v)
                else:
                    out[canonical_k] = [cur, v]
    return out


def _handle_http_proxy_item(client: ApprovalClient, local_base_url: str, external_host: str, item: Dict[str, object]) -> None:
    try:
        req_id = str(item["req_id"])
        method = str(item.get("method", "GET"))
        path = str(item.get("path", "/"))
        raw_hdrs = dict(item.get("headers") or {})  # type: ignore[arg-type]
        headers = {k: v for k, v in raw_hdrs.items() if str(k).lower() not in ("x-forwarded-proto", "x-forwarded-host")}
        if external_host:
            headers["X-Forwarded-Proto"] = "https"
            headers["X-Forwarded-Host"] = external_host
        try:
            body = base64.b64decode(item.get("body_b64", ""), validate=True) if item.get("body_b64") else None  # type: ignore[arg-type]
        except (ValueError, TypeError) as exc:
            client.post_proxy_response(req_id, 400, {"Content-Type": "text/plain"}, base64.b64encode(f"Invalid base64 body: {exc}".encode("utf-8")).decode("ascii"))
            return

        from .config import build_local_warpgate_tls_context
        ctx = build_local_warpgate_tls_context()
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
        try:
            safe_url = _build_safe_local_url(local_base_url, path)
        except ValueError as exc:
            code = 403 if "Admin" in str(exc) else 400
            client.post_proxy_response(req_id, code, {"Content-Type": "text/plain"}, base64.b64encode(str(exc).encode("utf-8")).decode("ascii"))
            return
        req = urllib.request.Request(safe_url, data=body, headers=headers, method=method)
        try:
            with opener.open(req, timeout=12) as resp:
                max_resp_bytes = min(
                    16 * 1024 * 1024,
                    max(65536, int(os.environ.get("OPSAIRLOCK_MAX_PROXY_RESP_BYTES", str(4 * 1024 * 1024)))),
                )
                raw = resp.read(max_resp_bytes)
                hdrs = _rewrite_headers(resp.headers, local_base_url, external_host)
                client.post_proxy_response(req_id, resp.status, hdrs, base64.b64encode(raw).decode("ascii"))
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read(2 * 1024 * 1024)
                hdrs = _rewrite_headers(exc.headers, local_base_url, external_host)
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            client.post_proxy_response(req_id, exc.code, hdrs, base64.b64encode(raw).decode("ascii"))
        except OSError as exc:
            client.post_proxy_response(req_id, 502, {"Content-Type": "text/plain"}, base64.b64encode(str(exc).encode("utf-8")).decode("ascii"))
    finally:
        _HTTP_PROXY_SEMAPHORE.release()


def _has_active_human_grant(registry: Optional[GrantRegistry] = None) -> bool:
    """Return True if at least one active, non-expired human Web SSH grant exists locally."""
    reg = registry or GrantRegistry()
    now = utc_now()
    for g in reg.list_active():
        if str(g.get("mode", "")).strip().lower() != "human":
            continue
        if str(g.get("status", "")).strip().lower() != "active":
            continue
        try:
            if parse_iso_utc(str(g.get("expires_at", ""))) > now:
                return True
        except Exception:
            continue
    return False


def _proxy_one_request(client: ApprovalClient, local_base_url: str, external_host: str = "", async_http: bool = False) -> bool:
    item = client.poll_next_proxy_request()
    if not item:
        return False
    if item.get("type") == "ws_stream":
        threading.Thread(target=_bridge_ws_stream, args=(client, local_base_url, item, external_host), daemon=True).start()
        return True
    if not _HTTP_PROXY_SEMAPHORE.acquire(blocking=not async_http):
        req_id = str(item.get("req_id", ""))
        if req_id:
            client.post_proxy_response(req_id, 503, {"Content-Type": "text/plain"}, base64.b64encode(b"Proxy concurrency limit reached").decode("ascii"))
        return True
    if async_http:
        threading.Thread(
            target=_handle_http_proxy_item,
            args=(client, local_base_url, external_host, item),
            daemon=True,
        ).start()
        return True
    _handle_http_proxy_item(client, local_base_url, external_host, item)
    return True


def run_daemon_loop(
    client: ApprovalClient,
    cli_runner: Callable[[List[str]], int],
    poll_interval: float = 1.0,
    once: bool = False,
    local_base_url: str = "https://127.0.0.1:8888",
    external_host: str = "",
    host_summary: str = "",
    wait_seconds: int = 15,
) -> int:
    """Poll Approval Router for Slack management commands and post results back."""
    if not client.is_configured:
        raise RuntimeError("No Approval Router connected. Run 'opsairlock connect' first.")
    processed = 0
    proxy_wake_ev = threading.Event()
    if not once:
        def _proxy_bg() -> None:
            idle_streak = 0
            while True:
                try:
                    if not _has_active_human_grant():
                        idle_streak = 0
                        proxy_wake_ev.wait(timeout=2.0)
                        proxy_wake_ev.clear()
                        continue
                    handled = _proxy_one_request(client, local_base_url, external_host=external_host, async_http=True)
                    if handled:
                        idle_streak = 0
                    else:
                        idle_streak += 1
                        if idle_streak >= 15:
                            proxy_wake_ev.wait(timeout=0.5)
                            proxy_wake_ev.clear()
                except Exception:
                    idle_streak = 0
                    proxy_wake_ev.wait(timeout=2.0)
                    proxy_wake_ev.clear()
        threading.Thread(target=_proxy_bg, daemon=True).start()

    def _dispatch_mcp_action(act_name: str, c_args: List[str]) -> Dict[str, str]:
        if act_name == "mcp_start_job":
            return execute_mcp_start_job(c_args, approval_client=client)
        if act_name == "mcp_poll_job":
            return execute_mcp_poll_job(c_args)
        return execute_mcp_command(c_args, approval_client=client)

    def _run_mcp_async(c_id: str, act_name: str, c_args: List[str]) -> None:
        try:
            res = _dispatch_mcp_action(act_name, c_args)
            client.post_command_result(c_id, res["status"], res["result_text"])
        except Exception as exc:
            err_payload = json.dumps({"exit_code": 1, "stdout": "", "stderr": f"Daemon MCP worker error: {exc}"})
            try:
                client.post_command_result(c_id, "FAILED", err_payload)
            except Exception:
                pass
        finally:
            _MCP_EXEC_SEMAPHORE.release()

    if not once:
        def _expired_sweep_bg() -> None:
            while True:
                try:
                    if GrantRegistry().list_expired():
                        with _CLI_RUNNER_LOCK:
                            cli_runner(["revoke", "--expired"])
                except Exception:
                    pass
                time.sleep(60.0)
        threading.Thread(target=_expired_sweep_bg, daemon=True).start()

    from .config import get_home, load_env, resolve_allow_remote_deploy, resolve_allowed_workdirs

    def _current_capabilities() -> tuple[bool, List[str]]:
        env_now = load_env(get_home())
        val, src = resolve_allow_remote_deploy(env_now)
        if src == "env_override_invalid":
            print(
                "[opsairlock-daemon] WARNING: invalid OPSAIRLOCK_ALLOW_REMOTE_DEPLOY env value; failing closed (disabled).",
                file=sys.stderr,
            )
        return val, resolve_allowed_workdirs(env_now)

    reload_ev = threading.Event()
    if not once:
        def _capability_sync_bg() -> None:
            while True:
                reload_ev.wait()
                reload_ev.clear()
                try:
                    allow_rd, allowed_wds = _current_capabilities()
                    sync_fn = getattr(client, "sync_capabilities", None)
                    if callable(sync_fn):
                        try:
                            sync_fn(
                                host_summary=host_summary,
                                allow_remote_deploy=allow_rd,
                                allowed_workdirs=allowed_wds,
                            )
                        except TypeError:
                            sync_fn(host_summary=host_summary, allow_remote_deploy=allow_rd)
                except Exception:
                    pass
        threading.Thread(target=_capability_sync_bg, daemon=True).start()
        if hasattr(signal, "SIGHUP") and threading.current_thread() is threading.main_thread():
            def _on_sighup(_signum: int, _frame: Any) -> None:
                reload_ev.set()
            try:
                signal.signal(signal.SIGHUP, _on_sighup)
            except (ValueError, OSError):
                pass

    consecutive_errors = 0
    effective_wait = 0 if once else max(0, min(int(wait_seconds or 0), 20))
    while True:
        poll_t0 = time.monotonic()
        allow_rd_now, allowed_wds_now = _current_capabilities()
        try:
            try:
                cmd = client.poll_next_command(
                    wait=effective_wait,
                    host_summary=host_summary,
                    allow_remote_deploy=allow_rd_now,
                    allowed_workdirs=allowed_wds_now,
                )
            except TypeError:
                try:
                    cmd = client.poll_next_command(
                        wait=effective_wait,
                        host_summary=host_summary,
                        allow_remote_deploy=allow_rd_now,
                    )
                except TypeError:
                    try:
                        cmd = client.poll_next_command(wait=effective_wait, host_summary=host_summary)
                    except TypeError:
                        cmd = client.poll_next_command()
            consecutive_errors = 0
        except Exception as exc:
            consecutive_errors += 1
            print(f"[opsairlock-daemon] poll_next_command error (attempt {consecutive_errors}): {exc}", file=sys.stderr)
            if once:
                return processed
            time.sleep(min(30.0, max(poll_interval, 1.0) * min(consecutive_errors, 8)))
            continue

        if cmd:
            cmd_id = str(cmd["cmd_id"])
            action = str(cmd.get("action", ""))
            act_lower = action.strip().lower()
            args = list(cmd.get("args") or [])
            try:
                if act_lower in ("mcp_exec", "mcp_start_job", "mcp_poll_job"):
                    if once:
                        res = _dispatch_mcp_action(act_lower, args)
                        client.post_command_result(cmd_id, res["status"], res["result_text"])
                    else:
                        if _MCP_EXEC_SEMAPHORE.acquire(blocking=False):
                            threading.Thread(
                                target=_run_mcp_async, args=(cmd_id, act_lower, args), daemon=True
                            ).start()
                        else:
                            busy_payload = json.dumps({
                                "exit_code": 126,
                                "stdout": "",
                                "stderr": "OpsAirlock daemon busy: max concurrent MCP commands reached.",
                            })
                            client.post_command_result(cmd_id, "FAILED", busy_payload)
                else:
                    res = execute_remote_action(action, args, cli_runner=cli_runner)
                    client.post_command_result(cmd_id, res["status"], res["result_text"])
                    if act_lower == "grant" and res.get("status") == "COMPLETED":
                        proxy_wake_ev.set()
                processed += 1
            except Exception as exc:
                print(f"[opsairlock-daemon] command {cmd_id} ({action}) error: {exc}", file=sys.stderr)
        if once:
            return processed
        # If Long-Poll actually waited on server or just processed a command, reconnect immediately.
        if not cmd and (effective_wait <= 0 or (time.monotonic() - poll_t0) < 0.5):
            time.sleep(poll_interval)
