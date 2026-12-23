"""OpsAirlock main CLI entrypoint."""

from __future__ import annotations

import argparse
import base64
import tempfile
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import DEFAULT_ROUTER_URL, PRODUCT_NAME, UPSTREAM_WARPGATE_IMAGE, __version__
from .approval import ApprovalClient
from .daemon import run_daemon_loop
from .audit_engine import (
    build_audit_report,
    load_mcp_jsonl,
    render_json,
    render_markdown,
    render_terminal,
)
from .config import (
    validate_uninstall_home,
    DEFAULT_AGENT_SSH_PORT,
    DEFAULT_TARGET_NAME,
    build_base_url,
    detect_caddy,
    detect_current_user,
    detect_local_ip,
    generate_encryption_key_b64,
    generate_password,
    get_home,
    install_authorized_key,
    load_env,
    local_api_base_url,
    mcp_audit_log_path,
    patch_warpgate_yaml,
    write_runtime_files,
)
from .config import render_systemd_daemon_unit, save_env
from .doctor import check_sshd_listening, render_doctor, run_doctor
from .runtime import (
    collect_host_summary,
    RUNTIME_MODES,
    DaemonManager,
    LoopbackSshdManager,
    get_runtime,
    maybe_sudo,
    resolve_loopback_port,
    resolve_runtime_mode,
)
from .sandbox import TEMP_SANDBOX_USER_RE, VALID_PROFILES, apply_sandbox_plan, audit_deploy_compose_risks, build_sandbox_plan, list_os_sandbox_users, sanitize_os_username, teardown_sandbox_user
from .handover import render_agent_handover, render_human_handover
from .ttl import utc_now, parse_iso, GrantRegistry, parse_ttl, remove_auto_revoke_cron, schedule_auto_revoke
from .warpgate_api import WarpgateClient


def _wait_until_ready(local_base_url: str, timeout_seconds: int = 20) -> bool:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    url = f"{local_base_url.rstrip('/')}/@warpgate"
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, context=ctx, timeout=2):
                return True
        except urllib.error.HTTPError:
            return True
        except OSError:
            time.sleep(1)
    return False


def _sync_warpgate_yaml(
    home: Path,
    env: Dict[str, str],
    enable_agent_ssh: Optional[bool] = None,
) -> None:
    cfg_path = home / "warpgate-data" / "warpgate.yaml"
    if not cfg_path.exists():
        return
    runtime_mode = resolve_runtime_mode(None, env)
    proxy_mode = str(env.get("PROXY_MODE", "router")).strip().lower() or "router"
    listen_port = env.get("LISTEN_PORT", "8888")
    agent_ssh_port = env.get("AGENT_SSH_PORT", str(DEFAULT_AGENT_SSH_PORT))
    listen_addr = None
    ssh_listen_addr = None
    if runtime_mode == "native":
        bind_ip = "0.0.0.0" if proxy_mode == "standalone" else "127.0.0.1"
        listen_addr = f"{bind_ip}:{listen_port}"
        ssh_bind = "127.0.0.1" if proxy_mode == "router" else "0.0.0.0"
        ssh_listen_addr = f"{ssh_bind}:{agent_ssh_port}"
    try:
        raw = cfg_path.read_text(encoding="utf-8")
        patched = patch_warpgate_yaml(
            raw,
            external_host=env["EXTERNAL_HOST"],
            external_port=int(env["EXTERNAL_PORT"]),
            trust_x_forwarded=(proxy_mode in ("router", "caddy") or env.get("EXTERNAL_HOST", "").endswith(".opsairlock.com")),
            enable_agent_ssh=enable_agent_ssh,
            listen_addr=listen_addr,
            ssh_listen_addr=ssh_listen_addr,
        )
        cfg_path.write_text(patched, encoding="utf-8")
    except PermissionError:
        # Container writes warpgate.yaml as UID 1000 mode 600 on some Linux hosts
        subprocess.run(
            maybe_sudo(["sudo", "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(home / "warpgate-data")]),
            check=False,
        )
        raw = cfg_path.read_text(encoding="utf-8")
        patched = patch_warpgate_yaml(
            raw,
            external_host=env["EXTERNAL_HOST"],
            external_port=int(env["EXTERNAL_PORT"]),
            trust_x_forwarded=(proxy_mode in ("router", "caddy") or env.get("EXTERNAL_HOST", "").endswith(".opsairlock.com")),
            enable_agent_ssh=enable_agent_ssh,
            listen_addr=listen_addr,
            ssh_listen_addr=ssh_listen_addr,
        )
        cfg_path.write_text(patched, encoding="utf-8")
        if runtime_mode != "native":
            subprocess.run(maybe_sudo(["sudo", "chown", "-R", "1000:1000", str(home / "warpgate-data")]), check=False)
            _ensure_warpgate_tls_cert_readable(home / "warpgate-data")


def _ensure_warpgate_tls_cert_readable(data_dir: Path) -> None:
    """Allow non-UID-1000 host users to read Warpgate's public TLS cert while keeping tls.key.pem 0600."""
    if data_dir.exists():
        subprocess.run(maybe_sudo(["sudo", "chmod", "755", str(data_dir)]), check=False)
        cert_file = data_dir / "tls.certificate.pem"
        if cert_file.exists():
            subprocess.run(maybe_sudo(["sudo", "chmod", "644", str(cert_file)]), check=False)


def _resolve_opsairlock_bin() -> str:
    found = shutil.which("opsairlock")
    if found:
        return os.path.abspath(found)
    return "/usr/local/bin/opsairlock"


def _install_systemd_daemon(home: Path, dry_run: bool = False) -> Path:
    unit_text = render_systemd_daemon_unit(opsairlock_bin=_resolve_opsairlock_bin(), home=home)
    res = DaemonManager(home).install_and_start(
        opsairlock_bin=_resolve_opsairlock_bin(),
        unit_text=unit_text,
        current_user=detect_current_user(),
        dry_run=dry_run,
    )
    return Path(res["path"])


def _resolve_cli_token(args: argparse.Namespace) -> str:
    """Resolve router bearer token safely from --token-file, --token-stdin, env, or deprecated --token."""
    token_file = getattr(args, "token_file", None)
    if token_file:
        return Path(str(token_file)).expanduser().read_text(encoding="utf-8").strip()
    if getattr(args, "token_stdin", False):
        return sys.stdin.readline().strip()
    raw_tok = getattr(args, "token", None)
    if raw_tok:
        print(
            "[SECURITY WARNING] Passing --token on the command line exposes secrets in process listings; "
            "prefer OPSAIRLOCK_ROUTER_TOKEN env var, --token-file, or --token-stdin.",
            file=sys.stderr,
        )
        return str(raw_tok).strip()
    return ""


def _cmd_install(args: argparse.Namespace) -> int:
    """All-in-one VPS onboarding: init bastion (zero-port router default) -> connect Slack -> enable daemon."""
    if not args.host and not args.skip_connect:
        args.non_interactive = True
    rc = _cmd_init(args)
    if rc != 0:
        return rc

    home = get_home()
    env_after_init = load_env(home)
    if not args.dry_run:
        if getattr(args, "deploy", False):
            try:
                prepared = _prepare_deploy_workdirs(env_after_init, getattr(args, "deploy_dirs", None) or [])
            except (ValueError, OSError) as exc:
                print(f"Error preparing deploy workdir: {exc}", file=sys.stderr)
                return 1
            env_after_init["OPSAIRLOCK_ALLOW_REMOTE_DEPLOY"] = "1"
            env_after_init["OPSAIRLOCK_ALLOWED_WORKDIRS"] = ",".join(prepared)
            save_env(env_after_init, home=home)
        elif "OPSAIRLOCK_ALLOW_REMOTE_DEPLOY" not in env_after_init:
            env_after_init["OPSAIRLOCK_ALLOW_REMOTE_DEPLOY"] = "0"
            save_env(env_after_init, home=home)
    proxy_mode = str(env_after_init.get("PROXY_MODE", "router")).strip().lower() or "router"
    if proxy_mode != "router":
        print(f"Free-port mode ({proxy_mode}) initialized locally (no Slack/Router dependency).")
        print("Manage access locally via CLI:")
        print("  opsairlock grant human --profile readonly --ttl 4h")
        print("  opsairlock grant agent --profile workspace --workdir /opt/app --ttl 3h")
        print("  opsairlock revoke --all")
        print("  opsairlock audit")
        return 0

    resolved_tok = _resolve_cli_token(args)
    if not args.skip_connect and not args.dry_run:
        conn_ns = argparse.Namespace(
            router_url=args.router_url,
            channel=args.channel,
            token=None,
            token_file=None,
            token_stdin=False,
            _resolved_token=resolved_tok,
            poll_interval=2.0,
            timeout=300.0,
        )
        conn_rc = _cmd_connect(conn_ns)
        if conn_rc != 0:
            return conn_rc
    elif resolved_tok:
        env = load_env(home)
        env["OPSAIRLOCK_ROUTER_URL"] = (args.router_url or DEFAULT_ROUTER_URL).rstrip("/")
        env["OPSAIRLOCK_ROUTER_TOKEN"] = resolved_tok
        save_env(env, home=home)

    if not args.dry_run and not (hasattr(os, "geteuid") and os.geteuid() == 0):
        try:
            sudo_chk = subprocess.run(["sudo", "-n", "true"], capture_output=True, text=True, check=False)
            sudo_ok = sudo_chk.returncode == 0
        except FileNotFoundError:
            sudo_ok = False
        if not sudo_ok:
            print(
                "[WARNING] Non-interactive 'sudo -n' is not enabled for this user. "
                "Remote Slack grant/revoke/mcp_exec in the background daemon require scoped passwordless sudo "
                "(see opsairlock.sandbox.render_daemon_sudoers_whitelist).",
                file=sys.stderr,
            )
    unit_path = _install_systemd_daemon(home, dry_run=args.dry_run)
    print(f"Daemon Service: {unit_path}")
    print("Setup complete! You can close this SSH window and manage everything from Slack via '/airlock'.")
    return 0


def _cmd_uninstall(args: argparse.Namespace) -> int:
    """Cleanly stop daemon & bastion container and remove local OpsAirlock state."""
    import shutil
    home = validate_uninstall_home(get_home())
    if not args.dry_run:
        try:
            _cmd_revoke(argparse.Namespace(username=None, all=True, expired=False, dry_run=False))
        except Exception:
            pass
        try:
            remove_auto_revoke_cron()
        except Exception:
            pass
        env_existing = load_env(home)
        DaemonManager(home).stop()
        LoopbackSshdManager(home).stop()
        try:
            get_runtime(env_existing, home).stop()
        except Exception:
            pass
        # Also stop docker compose if a legacy compose file exists
        compose = home / "docker-compose.yml"
        if compose.exists() and shutil.which("docker") is not None:
            subprocess.run(["docker", "compose", "-f", str(compose), "down"], check=False)
        wg_data = home / "warpgate-data"
        if wg_data.exists() and not wg_data.is_symlink():
            try:
                shutil.rmtree(wg_data)
            except PermissionError:
                if shutil.which("sudo") is not None:
                    subprocess.run(maybe_sudo(["sudo", "rm", "-rf", str(wg_data)]), check=False)
        # Clean up any legacy opsairlock-bastion key lines from host admin ~/.ssh/authorized_keys
        auth_keys = Path.home() / ".ssh" / "authorized_keys"
        if auth_keys.is_file() and not auth_keys.is_symlink():
            try:
                orig_lines = auth_keys.read_text(encoding="utf-8", errors="ignore").splitlines()
                kept = [ln for ln in orig_lines if "opsairlock-bastion" not in ln]
                if len(kept) != len(orig_lines):
                    auth_keys.write_text(("\n".join(kept) + "\n") if kept else "", encoding="utf-8")
            except OSError:
                pass
        if home.exists():
            shutil.rmtree(home, ignore_errors=True)
    print(f"OpsAirlock uninstalled and cleaned ({home}).")
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    home = get_home()
    existing_env = load_env(home)
    env_mode = existing_env.get("PROXY_MODE", "").strip().lower()
    if args.proxy:
        proxy_mode = args.proxy
    elif env_mode in ("router", "caddy", "standalone"):
        proxy_mode = env_mode
    else:
        proxy_mode = "router"

    local_ip = detect_local_ip()
    router_url = (getattr(args, "router_url", None) or existing_env.get("OPSAIRLOCK_ROUTER_URL") or DEFAULT_ROUTER_URL).strip()
    router_host = urllib.parse.urlparse(router_url).hostname or "router.opsairlock.com"

    host = args.host or existing_env.get("EXTERNAL_HOST", "").strip() or None
    if not host:
        if proxy_mode == "router":
            host = router_host
        else:
            default_host = f"{local_ip}.sslip.io"
            if args.non_interactive or not sys.stdin.isatty():
                host = default_host
            else:
                entered = input(f"Public domain or IP [{default_host}]: ").strip()
                host = entered or default_host

    runtime_mode = resolve_runtime_mode(getattr(args, "runtime", None), existing_env)
    env_ext_port = int(existing_env["EXTERNAL_PORT"]) if existing_env.get("EXTERNAL_PORT", "").isdigit() else None
    env_listen_port = int(existing_env["LISTEN_PORT"]) if existing_env.get("LISTEN_PORT", "").isdigit() else None
    if proxy_mode == "router":
        ext_port = 443
        if args.port:
            listen_port = int(args.port)
        elif env_listen_port:
            listen_port = env_listen_port
        else:
            listen_port = 8888 if args.dry_run else resolve_loopback_port(8888)
    elif proxy_mode == "caddy":
        ext_port = args.port or env_ext_port or 443
        if env_listen_port:
            listen_port = env_listen_port
        else:
            listen_port = 8888 if args.dry_run else resolve_loopback_port(8888)
    else:
        ext_port = args.port or env_ext_port or 8080
        listen_port = args.port or env_listen_port or ext_port
    target_name = args.target_name or DEFAULT_TARGET_NAME
    if args.target_host:
        target_host = args.target_host
    elif runtime_mode == "native":
        target_host = "127.0.0.1"
    else:
        target_host = local_ip
    ssh_user = args.ssh_user or detect_current_user()
    agent_ssh_port = args.agent_ssh_port or DEFAULT_AGENT_SSH_PORT

    env = dict(existing_env)
    env.update({
        "EXTERNAL_HOST": host,
        "EXTERNAL_PORT": str(ext_port),
        "LISTEN_PORT": str(listen_port),
        "PROXY_MODE": proxy_mode,
        "RUNTIME_MODE": runtime_mode,
        "TARGET_NAME": target_name,
        "TARGET_HOST": target_host,
        "SSH_USER": ssh_user,
        "SSH_PORT": "22",
        "AGENT_SSH_PORT": str(agent_ssh_port),
        "WARPGATE_IMAGE": UPSTREAM_WARPGATE_IMAGE,
        "WARPGATE_ENCRYPTION_KEY": existing_env.get("WARPGATE_ENCRYPTION_KEY") or generate_encryption_key_b64(32),
        "ADMIN_USERNAME": "admin",
        "WARPGATE_ADMIN_PASSWORD": existing_env.get("WARPGATE_ADMIN_PASSWORD") or generate_password(20),
    })

    paths = write_runtime_files(env, enable_agent_ssh=False, home=home)
    base_url = build_base_url(env)
    runtime = get_runtime(env, home)

    if not args.dry_run:
        if runtime_mode == "native":
            sshd_res = LoopbackSshdManager(home).ensure_running(port=int(env.get("SSH_PORT", "22")))
            if sshd_res["running"]:
                if sshd_res["managed"]:
                    print(f"Loopback SSHD : {sshd_res['detail']}", flush=True)
            else:
                print(f"[WARNING] {sshd_res['detail']}", file=sys.stderr, flush=True)
        data_dir = home / "warpgate-data"
        runtime.setup(env)
        _sync_warpgate_yaml(home, env, enable_agent_ssh=False)
        if runtime_mode != "native":
            subprocess.run(maybe_sudo(["sudo", "chown", "-R", "1000:1000", str(data_dir)]), check=False)
            _ensure_warpgate_tls_cert_readable(data_dir)
        runtime.start(env, force_recreate=True)
        _wait_until_ready(local_api_base_url(env))

        # Security invariant (v0.4.9): NEVER inject bastion pubkey into the host admin's
        # ~/.ssh/authorized_keys. Temporary sandbox users receive their own scoped authorized_keys
        # exclusively at grant time and are torn down on revoke/TTL expiry.

    print(f"=== {PRODUCT_NAME} v{__version__} Initialized ===")
    print(f"Runtime       : {runtime_mode}")
    if proxy_mode == "router":
        print(f"Mode          : router (zero public ports — loopback 127.0.0.1:{listen_port}, outbound HTTPS)")
    else:
        print(f"Mode          : {proxy_mode} (single HTTPS port {ext_port}, local listen {listen_port})")
    print(f"Target Host   : {target_name} -> {ssh_user}@{target_host}:22")
    if proxy_mode == "router":
        print(f"Admin Console : {local_api_base_url(env)}/@warpgate/admin (local loopback; use 'ssh -L {listen_port}:127.0.0.1:{listen_port} <vps>' to access)")
    else:
        print(f"Admin Console : {base_url}/@warpgate/admin")
    print(f"Admin User    : admin")
    print(f"Admin Password: ******** (saved in {home / '.env.airlock'}, mode 0600)")
    print(f"Config Dir    : {home}")
    if "caddy" in paths:
        print(f"Caddy Snippet : {paths['caddy']}")
    if args.dry_run:
        print("[dry-run] Docker setup and authorized_keys update skipped.")
    return 0



def _generate_ephemeral_ed25519_keypair(comment: str) -> tuple[str, str]:
    """Generate a single-use Ed25519 keypair in a temp dir; returns (priv_b64, pub_line)."""
    with tempfile.TemporaryDirectory(prefix="opsairlock-key-") as tmp:
        key_file = Path(tmp) / "id_ed25519"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(key_file)],
            check=True,
        )
        priv_bytes = key_file.read_bytes()
        pub_line = (Path(f"{key_file}.pub")).read_text(encoding="utf-8").strip()
        return base64.b64encode(priv_bytes).decode("ascii"), pub_line


def _cmd_grant(args: argparse.Namespace) -> int:
    home = get_home()
    env = load_env(home)
    if not env:
        print("OpsAirlock is not initialized. Run 'opsairlock init' first.", file=sys.stderr)
        return 1

    mode = args.mode
    profile = args.profile or ("readonly" if mode == "agent" else ("workspace" if args.workdir else "readonly"))
    ttl_str = args.ttl or ("4h" if mode == "human" else "2h")
    delta = parse_ttl(ttl_str)
    target = args.target or env.get("TARGET_NAME", DEFAULT_TARGET_NAME)
    name_clean = ""
    if args.name:
        import re as _re
        name_clean = str(args.name).strip().lower()
        if not _re.match(r"^[a-z0-9_-]{1,20}$", name_clean):
            print(f"Invalid --name {args.name!r}: only [a-z0-9_-] (1-20 chars) allowed.", file=sys.stderr)
            return 1
    suffix = name_clean or secrets.token_hex(2)
    username = f"{mode}-ops-{suffix}"
    target_os_user = sanitize_os_username(username)
    for active_rec in GrantRegistry().list_active():
        if sanitize_os_username(str(active_rec.get("username", ""))) == target_os_user:
            print(f"Active grant username collision for '{target_os_user}'. Choose a different --name.", file=sys.stderr)
            return 1
    password = generate_password(18)
    from datetime import timedelta
    from .ttl import utc_now as _grant_utc_now
    os_expire_date = (_grant_utc_now() + delta + timedelta(days=1)).strftime("%Y-%m-%d")
    sandbox_plan = build_sandbox_plan(
        profile=profile,
        username=username,
        workdir=args.workdir,
        service_unit=args.service,
        expire_date=os_expire_date,
    )
    scoped_target = f"{target}-{sandbox_plan['os_user']}"
    proxy_mode = str(env.get("PROXY_MODE", "router")).strip().lower() or "router"
    is_direct_mode = proxy_mode != "router"
    if not is_direct_mode and os.environ.get("OPSAIRLOCK_SLACK_DISPATCH") != "1":
        print(
            "In router mode, grants are managed exclusively via Slack (App Home or your paired channel). "
            "Run '/airlock grant ...' or use the Slack panel instead of local CLI.",
            file=sys.stderr,
        )
        return 1
    ephemeral_priv_b64 = ""
    ephemeral_pub = ""
    if profile == "deploy" and sandbox_plan.get("workdir"):
        compose_risks = audit_deploy_compose_risks(Path(str(sandbox_plan["workdir"])) / "docker-compose.yml")
        if compose_risks:
            for w in compose_risks:
                print(f"[SECURITY WARNING] {w}", file=sys.stderr)
            if not args.dry_run:
                print(
                    "Refusing deploy grant (fail-closed): resolve docker-compose.yml privilege/build risks before granting deploy access.",
                    file=sys.stderr,
                )
                return 1

    # Pre-mint scoped agent token BEFORE creating any local OS/Warpgate account (eliminates orphan accounts on Router error)
    from datetime import timedelta
    from .ttl import iso_utc, parse_iso, utc_now
    now_grant = utc_now()
    precomputed_expires_at = iso_utc(now_grant + delta)
    effective_expires_at: Optional[str] = None
    agent_router_token = ""
    mint_client: Optional[ApprovalClient] = None
    if mode == "agent" and not is_direct_mode:
        router_url = env.get("OPSAIRLOCK_ROUTER_URL", "").strip()
        admin_router_token = env.get("OPSAIRLOCK_ROUTER_TOKEN", "").strip()
        if args.dry_run:
            agent_router_token = "oat_dry_run_scoped_token" if (router_url and admin_router_token) else ""
        else:
            if not router_url or not admin_router_token:
                print(
                    "Refusing to issue Agent Pass in router mode: OPSAIRLOCK_ROUTER_URL and OPSAIRLOCK_ROUTER_TOKEN are required (fail-closed; no local user created).",
                    file=sys.stderr,
                )
                return 1
            mint_client = ApprovalClient(
                router_url=router_url,
                router_token=admin_router_token,
                server_label=target,
            )
            mint_info = mint_client.mint_agent_token_details(actor=username, expires_at=precomputed_expires_at)
            if not mint_info or not mint_info.get("agent_token"):
                print(
                    "Refusing to issue Agent Pass: failed to mint scoped agent token (fail-closed; no local user created).",
                    file=sys.stderr,
                )
                return 1
            agent_router_token = str(mint_info["agent_token"])
            srv_exp = str(mint_info.get("expires_at") or "").strip()
            if srv_exp:
                try:
                    srv_exp_dt = parse_iso(srv_exp)
                    effective_expires_at = iso_utc(srv_exp_dt)
                    clamped_secs = max(60, int((srv_exp_dt - now_grant).total_seconds()))
                    delta = timedelta(seconds=clamped_secs)
                    os_expire_date = (now_grant + delta + timedelta(days=1)).strftime("%Y-%m-%d")
                    sandbox_plan = build_sandbox_plan(
                        profile=profile,
                        username=username,
                        workdir=args.workdir,
                        service_unit=args.service,
                        expire_date=os_expire_date,
                    )
                except ValueError:
                    pass

    if mode == "agent" and is_direct_mode and not args.dry_run:
        ephemeral_priv_b64, ephemeral_pub = _generate_ephemeral_ed25519_keypair(f"opsairlock-{username}")

    needs_warpgate = (mode == "human") or is_direct_mode
    os_provisioned = False
    wg_client: Optional[WarpgateClient] = None
    try:
        if not args.dry_run:
            if not needs_warpgate:
                # Router-mode Agent grants execute strictly via opsairlock-daemon (sudo -u) over HTTPS 443.
                # Security invariant: NEVER provision Warpgate Web SSH password/pubkey for Router-mode agents
                # so they cannot bypass MCP + daemon HITL approval guardrails.
                apply_sandbox_plan(sandbox_plan, bastion_pubkey=None)
                os_provisioned = True
            else:
                runtime = get_runtime(env, home)
                if mode == "agent" and env.get("PROXY_MODE", "router") != "router":
                    write_runtime_files(env, enable_agent_ssh=True, home=home)
                    _sync_warpgate_yaml(home, env, enable_agent_ssh=True)
                    runtime.start(env, force_recreate=True)
                    _wait_until_ready(local_api_base_url(env))
                wg_client = WarpgateClient(
                    base_url=local_api_base_url(env),
                    admin_user=env.get("ADMIN_USERNAME", "admin"),
                    admin_password=env.get("WARPGATE_ADMIN_PASSWORD", ""),
                    verify_ssl=False,
                )
                try:
                    wg_client.enable_ssh_auto_accept()
                except Exception:
                    pass
                key_proc = runtime.get_client_keys(env)
                bastion_pub = next((ln for ln in key_proc.stdout.splitlines() if ln.startswith("ssh-ed25519 ")), None)
                if not bastion_pub:
                    raise RuntimeError(
                        "Failed to retrieve Warpgate bastion SSH public key from 'opsairlock-core' "
                        f"(rc={key_proc.returncode}); refusing to issue broken {mode} SSH pass."
                    )
                apply_sandbox_plan(sandbox_plan, bastion_pubkey=bastion_pub)
                os_provisioned = True

                role = wg_client.ensure_role(f"opsairlock-{scoped_target}")
                tgt = wg_client.ensure_ssh_target(
                    scoped_target,
                    host=env.get("TARGET_HOST", detect_local_ip()),
                    port=int(env.get("SSH_PORT", "22")),
                    username=str(sandbox_plan["os_user"]),
                )
                wg_client.bind_target_role(tgt["id"], role["id"])
                wg_user = wg_client.create_scoped_user(username, password, role["id"])
                if mode == "agent" and is_direct_mode and ephemeral_pub:
                    wg_client.add_public_key_credential(
                        wg_user["id"],
                        ephemeral_pub,
                        label=f"opsairlock-{username}",
                    )

        sched = schedule_auto_revoke(
            username=username,
            ttl_seconds=int(delta.total_seconds()),
            cli_bin=_resolve_opsairlock_bin(),
            dry_run=args.dry_run,
        )
        registry = GrantRegistry()
        record = registry.add_grant(
            username=username,
            mode=mode,
            target=target,
            ttl_str=ttl_str,
            profile=profile,
            workdir=sandbox_plan["workdir"],
            note=args.note or "",
            expires_at=effective_expires_at,
        )
    except Exception as exc:
        if not args.dry_run:
            if mint_client is not None and agent_router_token:
                try:
                    mint_client.revoke_agent_tokens(actor=username)
                except Exception:
                    pass
            if os_provisioned:
                try:
                    teardown_sandbox_user(str(sandbox_plan["os_user"]))
                except Exception:
                    pass
            if wg_client is not None:
                for fn, arg in (
                    (wg_client.delete_user_by_name, username),
                    (wg_client.delete_role_by_name, f"opsairlock-{scoped_target}"),
                    (wg_client.delete_target_by_name, scoped_target),
                ):
                    try:
                        fn(arg)
                    except Exception:
                        pass
        print(f"Grant failed and rolled back partial provisioning: {exc}", file=sys.stderr)
        return 1

    if mode == "human":
        card = render_human_handover(
            base_url=build_base_url(env),
            username=username,
            password=password,
            target=scoped_target,
            expires_at=record["expires_at"],
            profile=profile,
            workdir=sandbox_plan["workdir"],
            note=args.note or "",
        )
    else:
        card = render_agent_handover(
            host=env.get("EXTERNAL_HOST", "localhost"),
            ssh_port=int(env.get("AGENT_SSH_PORT", DEFAULT_AGENT_SSH_PORT)),
            username=username,
            password=(password if needs_warpgate else ""),
            target=scoped_target,
            expires_at=record["expires_at"],
            profile=profile,
            workdir=sandbox_plan["workdir"],
            router_url=env.get("OPSAIRLOCK_ROUTER_URL", ""),
            router_token=agent_router_token,
            note=args.note or "",
            direct_transport=is_direct_mode,
            ssh_key_b64=ephemeral_priv_b64,
        )
    print(card)
    print(f"Auto-revoke scheduler: {sched.get('scheduler')}")
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    home = get_home()
    env = load_env(home)
    registry = GrantRegistry()

    targets: List[str] = []
    if args.all:
        targets = [r["username"] for r in registry.list_active()]
    elif args.expired:
        targets = [r["username"] for r in registry.list_expired()]
    elif args.username:
        req_user = str(args.username).strip()
        if not TEMP_SANDBOX_USER_RE.fullmatch(req_user):
            print(
                f"Refusing to revoke {req_user!r}: only temporary OpsAirlock sandbox users (human-ops-* / agent-ops-*) can be revoked.",
                file=sys.stderr,
            )
            return 1
        known_users = {str(r.get("username", "")) for r in registry.list_all()}
        if not args.dry_run and req_user not in known_users:
            print(
                f"Refusing to revoke unknown user {req_user!r}: not found in local OpsAirlock grant registry.",
                file=sys.stderr,
            )
            return 1
        targets = [req_user]
    else:
        print("Specify a username, --expired, or --all.", file=sys.stderr)
        return 1

    orphans: List[str] = []
    if args.all and not args.dry_run:
        active_set = {sanitize_os_username(u) for u in targets}
        orphans = [u for u in list_os_sandbox_users() if u not in active_set]

    is_router_mode = bool(env) and str(env.get("PROXY_MODE", "router")).strip().lower() == "router"
    if not targets and not orphans:
        revoked_remote = 0
        if args.all and not args.dry_run and is_router_mode and env and env.get("OPSAIRLOCK_ROUTER_URL") and env.get("OPSAIRLOCK_ROUTER_TOKEN"):
            rc_tmp = ApprovalClient(
                router_url=env.get("OPSAIRLOCK_ROUTER_URL", ""),
                router_token=env.get("OPSAIRLOCK_ROUTER_TOKEN", ""),
                server_label=env.get("TARGET_NAME", DEFAULT_TARGET_NAME),
            )
            try:
                revoked_remote = rc_tmp.revoke_agent_tokens(revoke_all=True)
            except Exception as exc:
                print(f"Error: Router agent token revoke_all failed ({exc}).", file=sys.stderr)
                return 1
        if revoked_remote > 0:
            print(f"Revoked {revoked_remote} orphaned Router agent token(s); no local active grants remained.")
        else:
            print("No matching active grants to revoke.")
        return 0

    client: Optional[WarpgateClient] = None
    if not args.dry_run and env:
        client = WarpgateClient(
            base_url=local_api_base_url(env),
            admin_user=env.get("ADMIN_USERNAME", "admin"),
            admin_password=env.get("WARPGATE_ADMIN_PASSWORD", ""),
            verify_ssl=False,
        )

    router_client: Optional[ApprovalClient] = None
    if not args.dry_run and is_router_mode and env and env.get("OPSAIRLOCK_ROUTER_URL") and env.get("OPSAIRLOCK_ROUTER_TOKEN"):
        router_client = ApprovalClient(
            router_url=env.get("OPSAIRLOCK_ROUTER_URL", ""),
            router_token=env.get("OPSAIRLOCK_ROUTER_TOKEN", ""),
            server_label=env.get("TARGET_NAME", DEFAULT_TARGET_NAME),
        )

    base_target_name = env.get("TARGET_NAME", DEFAULT_TARGET_NAME) if env else DEFAULT_TARGET_NAME
    recorded_targets = {str(r.get("username", "")): str(r.get("target") or base_target_name) for r in registry.list_all()}
    revoke_errors: List[str] = []

    # Cut remote Router agent tokens FIRST on --all so local teardown failures never leave remote MCP passes alive
    if router_client is not None and args.all:
        try:
            router_client.revoke_agent_tokens(revoke_all=True)
        except Exception as exc:
            revoke_errors.append(f"Router revoke_all failed: {exc}")
            print(f"Warning: Router agent token revoke_all failed ({exc}); continuing local teardown.", file=sys.stderr)

    for uname in targets:
        os_user = sanitize_os_username(uname)
        teardown_ok = True
        if router_client is not None and not args.all:
            try:
                router_client.revoke_agent_tokens(actor=uname)
            except Exception as exc:
                revoke_errors.append(f"Router revoke for '{uname}' failed: {exc}")
                print(f"Warning: Router agent token cleanup failed for '{uname}' ({exc}); continuing local teardown.", file=sys.stderr)
        if not args.dry_run:
            try:
                teardown_sandbox_user(os_user)
            except Exception as exc:
                teardown_ok = False
                revoke_errors.append(f"OS teardown for '{uname}' failed: {exc}")
                print(f"Error: Local OS teardown failed for '{uname}' ({exc}); continuing remaining revocations.", file=sys.stderr)
        if client is not None:
            rec_target = recorded_targets.get(uname) or base_target_name
            try:
                client.delete_user_by_name(uname)
            except Exception as exc:
                print(f"Warning: Warpgate user cleanup failed for '{uname}' ({exc}); continuing cleanup.", file=sys.stderr)
            try:
                client.delete_role_by_name(f"opsairlock-{rec_target}-{os_user}")
            except Exception:
                pass
            try:
                client.delete_target_by_name(f"{rec_target}-{os_user}")
            except Exception:
                pass
        if args.dry_run:
            print(f"[dry-run] Would revoke access for '{uname}' ({os_user}); recordings preserved.")
        elif teardown_ok:
            registry.mark_revoked(uname)
            print(f"Revoked access for '{uname}'. Temporary OS account deleted; recordings preserved.")
        else:
            print(f"Partial revoke for '{uname}': remote/Warpgate cleanup attempted, but local OS teardown failed (will retry on next revoke).", file=sys.stderr)

    for orphan_user in orphans:
        orphan_ok = True
        if not args.dry_run:
            try:
                teardown_sandbox_user(orphan_user)
            except Exception as exc:
                orphan_ok = False
                revoke_errors.append(f"Orphan OS teardown for '{orphan_user}' failed: {exc}")
                print(f"Error: Orphan OS teardown failed for '{orphan_user}' ({exc}); continuing.", file=sys.stderr)
        if client is not None:
            try:
                client.delete_user_by_name(orphan_user)
            except Exception as exc:
                print(f"Warning: Warpgate orphan cleanup failed for '{orphan_user}' ({exc}); continuing.", file=sys.stderr)
        if orphan_ok:
            print(f"Cleaned orphaned temporary OS account '{orphan_user}'.")

    if not is_router_mode and not registry.has_active_agent_grants() and env:
        if args.dry_run:
            print("[dry-run] Would update runtime files and close Agent SSH port if no active Agent grants remain.")
        else:
            write_runtime_files(env, enable_agent_ssh=False, home=home)
            _sync_warpgate_yaml(home, env, enable_agent_ssh=False)
            try:
                get_runtime(env, home).start(env, force_recreate=(resolve_runtime_mode(None, env) == "native"))
            except Exception:
                pass
            print("No active Agent grants remain; Agent SSH port closed.")

    print("")
    print("--- Verify Clean Teardown on Your VPS ---")
    print("1. Temp OS users     : grep -E '^(human|agent)-ops-' /etc/passwd || echo 'OK: 0 temp users'")
    print("2. Residual processes: ps -eo user,pid,cmd | grep -E '^(human|agent)-ops-' || echo 'OK: 0 processes'")
    print("3. Temp sudoers rules: sudo ls /etc/sudoers.d/opsairlock-* 2>/dev/null || echo 'OK: 0 sudoers'")
    print("4. Listening ports   : sudo ss -tlnp | grep -E ':(2222|3000|8080|8888)' || echo 'OK: no exposed ports'")
    print("5. Active grants     : opsairlock status")
    return 1 if revoke_errors else 0


def _cmd_audit(args: argparse.Namespace) -> int:
    home = get_home()
    env = load_env(home)
    base_url = build_base_url(env) if env else "https://localhost:8080"

    sessions: List[Dict[str, Any]] = []
    commands: List[Dict[str, Any]] = []

    if args.input_file:
        fixture = json.loads(Path(args.input_file).read_text(encoding="utf-8"))
        sessions = fixture.get("sessions", [])
        commands = fixture.get("commands", [])
    elif env and not args.dry_run:
        client = WarpgateClient(
            base_url=local_api_base_url(env),
            admin_user=env.get("ADMIN_USERNAME", "admin"),
            admin_password=env.get("WARPGATE_ADMIN_PASSWORD", ""),
            verify_ssl=False,
        )
        raw_sessions = client.list_sessions()
        for s in raw_sessions:
            sessions.append(
                {
                    "session_id": s.get("id", "unknown"),
                    "actor": s.get("username", "unknown"),
                    "channel": "AGENT_SSH" if str(s.get("username", "")).startswith("agent-") else "HUMAN_WEB_SSH",
                    "remote_ip": s.get("remote_address", "unknown"),
                    "started_at": s.get("started", ""),
                    "ended_at": s.get("ended"),
                }
            )
        raw_logs = client.list_logs()
        for log in raw_logs:
            text = str(log.get("text", ""))
            if "Shell command" in text or "command" in log.get("values", {}):
                commands.append(
                    {
                        "session_id": log.get("session_id", "unknown"),
                        "actor": log.get("username", "unknown"),
                        "channel": "AGENT_SSH" if str(log.get("username", "")).startswith("agent-") else "HUMAN_WEB_SSH",
                        "command": log.get("values", {}).get("command", text),
                        "timestamp": log.get("timestamp", ""),
                    }
                )

    mcp_entries = load_mcp_jsonl(mcp_audit_log_path(home))
    since_spec = getattr(args, "since", None)
    if since_spec is None:
        since_spec = "all" if args.input_file else "24h"
    since_cutoff = None
    since_clean = str(since_spec or "").strip()
    if since_clean and since_clean.lower() not in ("all", "0", "none"):
        try:
            since_cutoff = utc_now() - parse_ttl(since_clean)
        except ValueError:
            try:
                since_cutoff = parse_iso(since_clean)
            except ValueError:
                print(f"ERROR: Invalid --since value: {since_clean!r} (expected duration like 24h/7d, ISO timestamp, or 'all')", file=sys.stderr)
                return 2
    if since_cutoff is not None:
        def _after_cutoff(ts_val: Any) -> bool:
            if not ts_val:
                return True
            try:
                return parse_iso(str(ts_val)) >= since_cutoff
            except ValueError:
                return True
        sessions = [s for s in sessions if _after_cutoff(s.get("started_at") or s.get("ended_at"))]
        commands = [c for c in commands if _after_cutoff(c.get("timestamp"))]
        mcp_entries = [m for m in mcp_entries if _after_cutoff(m.get("timestamp"))]
    report = build_audit_report(
        sessions=sessions,
        commands=commands,
        base_url=base_url,
        mcp_entries=mcp_entries,
        user_filter=args.user,
    )

    if args.format == "json":
        output = render_json(report)
    elif args.format == "md":
        output = render_markdown(report)
    else:
        output = render_terminal(report)

    if args.export:
        export_path = Path(args.export)
        export_path.parent.mkdir(parents=True, exist_ok=True)
        export_content = render_json(report) if args.format == "json" else render_markdown(report)
        export_path.write_text(export_content, encoding="utf-8")
        print(f"Audit digest exported to {export_path}")

    if getattr(args, "notify", False):
        client = ApprovalClient(
            router_url=env.get("OPSAIRLOCK_ROUTER_URL", ""),
            router_token=env.get("OPSAIRLOCK_ROUTER_TOKEN", ""),
            server_label=env.get("TARGET_NAME", DEFAULT_TARGET_NAME),
        )
        res = client.send_digest(report)
        print(f"Audit digest notification: {res}")

    print(output)
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    result = run_doctor(home=get_home())
    print(render_doctor(result))
    return 0



def _cmd_connect(args: argparse.Namespace) -> int:
    home = get_home()
    env = load_env(home)
    if not env:
        print("OpsAirlock is not initialized. Run 'opsairlock init' first.", file=sys.stderr)
        return 1
    if str(env.get("PROXY_MODE", "router")).strip().lower() != "router":
        print(
            "Free-port mode (standalone/caddy) is strictly local-only and does not connect to OpsAirlock Router. "
            "Use local 'opsairlock grant' / 'opsairlock revoke' commands directly.",
            file=sys.stderr,
        )
        return 1
    router_url = (args.router_url or DEFAULT_ROUTER_URL).rstrip("/")
    resolved_tok = getattr(args, "_resolved_token", "") or _resolve_cli_token(args)
    if resolved_tok:
        env["OPSAIRLOCK_ROUTER_URL"] = router_url
        env["OPSAIRLOCK_ROUTER_TOKEN"] = resolved_tok
        save_env(env, home=home)
        print(f"Connected to OpsAirlock Approval Router: {router_url}")
        return 0

    client = ApprovalClient(
        router_url=router_url,
        server_label=env.get("TARGET_NAME", DEFAULT_TARGET_NAME),
        poll_interval=args.poll_interval,
        timeout_seconds=args.timeout,
    )

    def _show_link(info: Dict[str, Any]) -> None:
        print("=== OpsAirlock Slack Pairing ===", flush=True)
        print(f"Open link in browser to connect Slack: {info.get('pair_url')}", flush=True)
        print("Waiting for Slack authorization...", flush=True)

    host_summary = collect_host_summary()
    if host_summary:
        print(f"Host: {host_summary}", flush=True)
    from .config import resolve_allow_remote_deploy, resolve_allowed_workdirs
    allow_rd, _rd_src = resolve_allow_remote_deploy(env)
    allowed_wds = resolve_allowed_workdirs(env)
    try:
        paired = client.start_pairing(
            channel_type=args.channel,
            on_pair_url=_show_link,
            host_summary=host_summary,
            allow_remote_deploy=allow_rd,
            allowed_workdirs=allowed_wds,
        )
    except TypeError:
        try:
            paired = client.start_pairing(
                channel_type=args.channel,
                on_pair_url=_show_link,
                host_summary=host_summary,
                allow_remote_deploy=allow_rd,
            )
        except TypeError:
            paired = client.start_pairing(channel_type=args.channel, on_pair_url=_show_link, host_summary=host_summary)
    env["OPSAIRLOCK_ROUTER_URL"] = router_url
    env["OPSAIRLOCK_ROUTER_TOKEN"] = str(paired["token"])
    import re as _re_sub
    raw_sub = str(paired.get("subdomain") or "").strip()
    if raw_sub and _re_sub.fullmatch(r"[a-z0-9][a-z0-9-]{1,30}[a-z0-9]", raw_sub) and (
        env.get("PROXY_MODE") == "router"
        or env.get("EXTERNAL_HOST", "").endswith(".sslip.io")
    ):
        env["EXTERNAL_HOST"] = f"{raw_sub}.opsairlock.com"
        env["EXTERNAL_PORT"] = "443"
        _sync_warpgate_yaml(home, env, enable_agent_ssh=False)
        try:
            get_runtime(env, home).start(env, force_recreate=True)
            _wait_until_ready(local_api_base_url(env))
        except Exception:
            pass
    save_env(env, home=home)
    DaemonManager(home).restart(_resolve_opsairlock_bin())
    who = paired.get("channel_user") or args.channel
    print(f"Connected to {args.channel} ({who}) via {router_url}. High-risk commands will now ping your phone.")
    return 0


def _cmd_daemon(args: argparse.Namespace) -> int:
    home = get_home()
    env = load_env(home)
    if not env:
        print("OpsAirlock is not initialized. Run 'opsairlock init' first.", file=sys.stderr)
        return 1
    if str(env.get("PROXY_MODE", "router")).strip().lower() != "router":
        print(
            "Free-port mode (standalone/caddy) is strictly local-only and does not run the Router daemon.",
            file=sys.stderr,
        )
        return 1
    # Propagate MCP HITL policy settings from .env.airlock into daemon process env (fail-closed)
    for _policy_key in (
        "OPSAIRLOCK_MCP_APPROVAL_MODE",
        "OPSAIRLOCK_MCP_ALLOWED_PREFIXES",
        "OPSAIRLOCK_MCP_BLOCK_SECRET_ACCESS",
    ):
        _val = str(env.get(_policy_key, "")).strip()
        if _val and not os.environ.get(_policy_key):
            os.environ[_policy_key] = _val
    client = ApprovalClient(
        router_url=env.get("OPSAIRLOCK_ROUTER_URL", ""),
        router_token=env.get("OPSAIRLOCK_ROUTER_TOKEN", ""),
        server_label=env.get("TARGET_NAME", DEFAULT_TARGET_NAME),
    )
    host_summary = collect_host_summary()
    if host_summary:
        print(f"Host: {host_summary}", flush=True)
    count = run_daemon_loop(client, cli_runner=main, poll_interval=args.poll_interval, once=args.once, local_base_url=local_api_base_url(env), external_host=env.get('EXTERNAL_HOST', ''), host_summary=host_summary)
    if args.once:
        print(f"Daemon processed {count} remote command(s).")
    return 0


def _bundled_priv_helper_source() -> Optional[Path]:
    """Locate bundled opsairlock-priv-helper inside installed wheel or source checkout."""
    pkg_dir = Path(__file__).resolve().parent
    for cand in (
        pkg_dir / "data" / "opsairlock-priv-helper",
        pkg_dir.parent / "bin" / "opsairlock-priv-helper",
    ):
        if cand.is_file():
            return cand
    return None


def _ensure_deploy_host_prerequisites() -> None:
    """Ensure root-owned /usr/local/sbin/opsairlock-priv-helper and isolated system python3-yaml are installed."""
    from .sandbox import PRIV_HELPER_PATH, _resolve_priv_helper

    if not _resolve_priv_helper():
        src = _bundled_priv_helper_source()
        if src is None:
            raise OSError(
                f"Root-owned {PRIV_HELPER_PATH} is missing and bundled opsairlock-priv-helper was not found."
            )
        r1 = subprocess.run(maybe_sudo(["sudo", "install", "-d", "-m", "0755", "/usr/local/sbin"]), capture_output=True, text=True, check=False)
        if r1.returncode != 0:
            detail = (r1.stderr or r1.stdout or "").strip()
            raise OSError(f"Failed to prepare /usr/local/sbin via sudo: {detail}")
        r2 = subprocess.run(
            maybe_sudo(["sudo", "install", "-o", "root", "-g", "root", "-m", "0755", str(src), PRIV_HELPER_PATH]),
            capture_output=True,
            text=True,
            check=False,
        )
        if r2.returncode != 0:
            detail = (r2.stderr or r2.stdout or "").strip()
            raise OSError(f"Failed to install root-owned {PRIV_HELPER_PATH} via sudo: {detail}")
        print(f"[initialized] Installed root-owned helper to {PRIV_HELPER_PATH}.")

    sys_py = "/usr/bin/python3" if os.path.isfile("/usr/bin/python3") else (shutil.which("python3") or "python3")
    chk = subprocess.run([sys_py, "-I", "-c", "import yaml"], capture_output=True, text=True, check=False)
    if chk.returncode != 0:
        if shutil.which("apt-get"):
            subprocess.run(maybe_sudo(["sudo", "apt-get", "update", "-qq"]), capture_output=True, text=True, check=False)
            subprocess.run(maybe_sudo(["sudo", "apt-get", "install", "-y", "-qq", "python3-yaml"]), capture_output=True, text=True, check=False)
        elif shutil.which("dnf"):
            subprocess.run(maybe_sudo(["sudo", "dnf", "install", "-y", "-q", "python3-pyyaml"]), capture_output=True, text=True, check=False)
        chk2 = subprocess.run([sys_py, "-I", "-c", "import yaml"], capture_output=True, text=True, check=False)
        if chk2.returncode != 0:
            raise OSError(
                "System python3-yaml is required for root-isolated opsairlock-priv-helper "
                "(install via 'sudo apt-get install -y python3-yaml' or 'sudo dnf install -y python3-pyyaml')."
            )
        print("[initialized] Installed system python3-yaml for root-isolated opsairlock-priv-helper.")


def _ensure_dir_exists(norm: str) -> None:
    """Create workdir, falling back to sudo mkdir -p when parent is root-owned (e.g. /srv)."""
    p = Path(norm)
    if p.is_dir():
        return
    try:
        p.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        res = subprocess.run(maybe_sudo(["sudo", "mkdir", "-p", norm]), capture_output=True, text=True, check=False)
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip()
            raise OSError(f"Failed to create directory {norm!r} via sudo: {detail}")


def _write_starter_deploy_compose(compose_path: Path) -> None:
    """Write minimal safe starter docker-compose.yml (0644), falling back to sudo tee when root-owned."""
    from .sandbox import DEFAULT_SAFE_DEPLOY_COMPOSE

    try:
        compose_path.write_text(DEFAULT_SAFE_DEPLOY_COMPOSE, encoding="utf-8")
        try:
            os.chmod(compose_path, 0o644)
        except OSError:
            pass
    except PermissionError:
        res = subprocess.run(
            maybe_sudo(["sudo", "tee", str(compose_path)]),
            input=DEFAULT_SAFE_DEPLOY_COMPOSE,
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip()
            raise OSError(f"Failed to initialize {str(compose_path)!r} via sudo: {detail}")
        subprocess.run(maybe_sudo(["sudo", "chmod", "0644", str(compose_path)]), capture_output=True, text=True, check=False)


def _prepare_deploy_workdirs(
    env: Dict[str, str],
    requested_dirs: List[str],
    *,
    require_root_ancestors: bool = True,
) -> List[str]:
    """Ensure priv-helper/yaml, validate root ancestors, create dir + starter compose if absent, audit compose, and merge whitelist."""
    from .config import default_deploy_workdir, resolve_allowed_workdirs
    from .sandbox import audit_deploy_compose_risks, validate_deploy_ancestors, validate_workdir

    _ensure_deploy_host_prerequisites()

    raw_existing = resolve_allowed_workdirs(env, os_env={})
    existing: List[str] = []
    for old_wd in raw_existing:
        try:
            validate_deploy_ancestors(old_wd, require_root_ownership=require_root_ancestors)
            existing.append(old_wd)
        except ValueError:
            print(
                f"[migrated] Dropped incompatible deploy workdir from whitelist: {old_wd}",
                file=sys.stderr,
            )

    targets = [str(d).strip() for d in (requested_dirs or []) if str(d).strip()]
    if not targets:
        targets = list(existing) if existing else [default_deploy_workdir()]

    validated_new: List[str] = []
    for raw_dir in targets:
        expanded = str(Path(raw_dir).expanduser())
        norm = validate_workdir(expanded)
        validate_deploy_ancestors(norm, require_root_ownership=require_root_ancestors)
        _ensure_dir_exists(norm)
        compose_path = Path(norm) / "docker-compose.yml"
        if compose_path.is_symlink():
            raise ValueError(f"Refusing symlink docker-compose.yml in deploy workdir: {compose_path}")
        if not compose_path.exists():
            _write_starter_deploy_compose(compose_path)
            print(
                f"[initialized] Created minimal safe docker-compose.yml in {norm} "
                "(replace it locally on this host with your own stack when ready)."
            )
        risks = audit_deploy_compose_risks(compose_path)
        if risks:
            joined = "; ".join(risks)
            raise ValueError(
                f"Deploy workdir {norm!r} failed docker-compose.yml security audit (fail-closed): {joined}"
            )
        validated_new.append(norm)

    merged: List[str] = []
    seen: set[str] = set()
    for p in existing + validated_new:
        if p not in seen:
            seen.add(p)
            merged.append(p)
        if len(merged) >= 20:
            break
    return merged


def _cmd_deploy(args: argparse.Namespace) -> int:
    from .config import resolve_allow_remote_deploy, resolve_allowed_workdirs

    home = get_home()
    env = load_env(home)
    action = str(getattr(args, "deploy_action", "status")).strip().lower()
    dm = DaemonManager(home)

    if action == "status":
        effective, source = resolve_allow_remote_deploy(env)
        workdirs = resolve_allowed_workdirs(env)
        dm_st = dm.status()
        daemon_state = "daemon_online" if dm_st.get("running") else "daemon_offline"
        state_word = "enabled" if effective else "disabled"
        wd_display = ", ".join(workdirs) if workdirs else "(none)"
        print(f"Remote deploy: {state_word} (source: {source}, {daemon_state})")
        print(f"Allowed workdirs: {wd_display}")
        return 0

    target_bool = action == "enable"
    if target_bool:
        try:
            merged_wds = _prepare_deploy_workdirs(env, list(getattr(args, "workdirs", None) or []))
        except (ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        env["OPSAIRLOCK_ALLOWED_WORKDIRS"] = ",".join(merged_wds)
    env["OPSAIRLOCK_ALLOW_REMOTE_DEPLOY"] = "1" if target_bool else "0"
    save_env(env, home=home)

    # Warn on stderr if process env overrides and conflicts with target value
    raw_proc = os.environ.get("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY")
    if raw_proc is not None and str(raw_proc).strip():
        eff_now, eff_src = resolve_allow_remote_deploy(env)
        if eff_src == "env_override_invalid" or eff_now != target_bool:
            print(
                f"[WARNING] Environment variable OPSAIRLOCK_ALLOW_REMOTE_DEPLOY={raw_proc!r} "
                f"overrides local config (effective={ 'enabled' if eff_now else 'disabled' }, source={eff_src}).",
                file=sys.stderr,
            )

    synced = dm.reload()
    verb = "enabled" if target_bool else "disabled"
    if synced:
        print(f"Remote deploy {verb} (synced to running daemon).")
    else:
        print(f"Remote deploy {verb}: saved (daemon offline; will sync on next start).")
    if target_bool:
        wds = resolve_allowed_workdirs(env)
        print(f"Allowed workdirs: {', '.join(wds)}")
    else:
        print("Existing active sessions are unaffected; run 'opsairlock revoke' to terminate active passes immediately.")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    home = get_home()
    env = load_env(home)
    registry = GrantRegistry()
    active = registry.list_active()
    print(f"=== {PRODUCT_NAME} v{__version__} Status ===")
    print(f"Initialized   : {'Yes' if env else 'No'}")
    if env:
        rt_status = get_runtime(env, home).status()
        dm_status = DaemonManager(home).status()
        print(f"Runtime Mode  : {rt_status.get('runtime')}")
        print(f"Warpgate      : {rt_status.get('detail')}")
        print(f"Daemon        : {dm_status.get('detail')}")
        print(f"Public URL    : {build_base_url(env)}/@warpgate")
        print(f"Local API     : {local_api_base_url(env)}")
        print(f"Proxy Mode    : {env.get('PROXY_MODE')}")
    print(f"Active Grants : {len(active)}")
    for rec in active:
        print(
            f"  - {rec['username']} ({rec['mode']}) -> {rec['target']} "
            f"| expires {rec['expires_at']}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="opsairlock",
        description="OpsAirlock — Zero-Trust Access Airlock, Sandbox & Approval Control Plane",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_inst = sub.add_parser("install", help="All-in-one VPS setup: deploy airlock, connect Slack, and enable daemon")
    p_inst.add_argument("--host", help="Public domain or IP")
    p_inst.add_argument("--port", type=int, help="External HTTPS port")
    p_inst.add_argument("--proxy", choices=["router", "caddy", "standalone"], help="Reverse proxy mode")
    p_inst.add_argument("--runtime", choices=list(RUNTIME_MODES), default=None, help="Warpgate runtime backend (default: docker; use native for Docker-free VPS/Kaggle/Colab)")
    p_inst.add_argument("--target-name", default=DEFAULT_TARGET_NAME)
    p_inst.add_argument("--target-host", help="Host private IP reachable from Docker container")
    p_inst.add_argument("--ssh-user", help="Fallback host SSH username")
    p_inst.add_argument("--agent-ssh-port", type=int, default=DEFAULT_AGENT_SSH_PORT)
    p_inst.add_argument("--channel", choices=["slack"], default="slack", help="Management chat channel (Slack-only)")
    p_inst.add_argument("--router-url", default=DEFAULT_ROUTER_URL, help="Approval Router URL")
    p_inst.add_argument("--token", help="Deprecated: pre-issued router bearer token (prefer --token-file or --token-stdin)")
    p_inst.add_argument("--token-file", help="Read router bearer token from a 0600 file")
    p_inst.add_argument("--token-stdin", action="store_true", help="Read router bearer token from stdin")
    p_inst.add_argument("--deploy", action="store_true", help="Allow remote Slack/Router 'deploy' profile grants on this host (default: disabled)")
    p_inst.add_argument("--deploy-dir", dest="deploy_dirs", action="append", help="Allowed project directory for remote workspace/deploy grants (repeatable)")
    p_inst.add_argument("--skip-connect", action="store_true", help="Skip Slack pairing during install")
    p_inst.add_argument("--non-interactive", action="store_true")
    p_inst.add_argument("--dry-run", action="store_true")
    p_inst.set_defaults(func=_cmd_install)

    p_uninst = sub.add_parser("uninstall", help="Stop daemon & container and remove local OpsAirlock state")
    p_uninst.add_argument("--dry-run", action="store_true")
    p_uninst.set_defaults(func=_cmd_uninstall)

    p_init = sub.add_parser("init", help="Initialize the single-port airlock on this VPS (low-level)")
    p_init.add_argument("--host", help="Public domain or IP")
    p_init.add_argument("--port", type=int, help="External HTTPS port")
    p_init.add_argument("--proxy", choices=["router", "caddy", "standalone"], help="Reverse proxy mode")
    p_init.add_argument("--runtime", choices=list(RUNTIME_MODES), default=None, help="Warpgate runtime backend (default: docker; use native for Docker-free VPS/Kaggle/Colab)")
    p_init.add_argument("--target-name", default=DEFAULT_TARGET_NAME)
    p_init.add_argument("--target-host", help="Host private IP reachable from Docker container")
    p_init.add_argument("--ssh-user", help="Host SSH login username (defaults to current OS user)")
    p_init.add_argument("--agent-ssh-port", type=int, default=DEFAULT_AGENT_SSH_PORT)
    p_init.add_argument("--non-interactive", action="store_true")
    p_init.add_argument("--dry-run", action="store_true")
    p_init.set_defaults(func=_cmd_init)

    p_grant = sub.add_parser("grant", help="Issue a time-boxed Human or AI Agent access pass", allow_abbrev=False)
    p_grant.add_argument("mode", choices=["human", "agent"])
    p_grant.add_argument("--profile", choices=list(VALID_PROFILES), help="OS sandbox profile (default: readonly for agent)")
    p_grant.add_argument("--workdir", help="Isolated workspace directory for workspace/deploy profiles")
    p_grant.add_argument("--service", help="Optional systemd service unit allowed in deploy profile")
    p_grant.add_argument("--ttl", help="Auto-expiry duration (e.g. 30m, 4h, 2d)")
    p_grant.add_argument("--name", help="Optional custom username suffix")
    p_grant.add_argument("--target", help="Target host label")
    p_grant.add_argument("--note", default="", help="Purpose label for audit records")
    p_grant.add_argument("--dry-run", action="store_true")
    p_grant.set_defaults(func=_cmd_grant)

    p_revoke = sub.add_parser("revoke", help="Immediately revoke access (Kill Switch)", allow_abbrev=False)
    p_revoke.add_argument("username", nargs="?", help="Specific username to revoke")
    p_revoke.add_argument("--all", action="store_true", help="Revoke all active grants")
    p_revoke.add_argument("--expired", action="store_true", help="Revoke all expired grants")
    p_revoke.add_argument("--dry-run", action="store_true")
    p_revoke.set_defaults(func=_cmd_revoke)

    p_audit = sub.add_parser("audit", help="Run unified risk audit & export AI Audit Digest", allow_abbrev=False)
    p_audit.add_argument("--since", default=None, help="Time window to audit (default: 24h for live audit, all for --input-file; use 'all' for full history)")
    p_audit.add_argument("--user", help="Filter by username")
    p_audit.add_argument("--format", choices=["terminal", "md", "json"], default="terminal")
    p_audit.add_argument("--export", help="Export Markdown/JSON audit digest to file")
    p_audit.add_argument("--input-file", help="Offline JSON fixture for deterministic auditing")
    p_audit.add_argument("--notify", action="store_true", help="Push sanitized audit digest to Slack via Approval Router")
    p_audit.add_argument("--dry-run", action="store_true")
    p_audit.set_defaults(func=_cmd_audit)

    p_doc = sub.add_parser("doctor", help="Run local read-only VPS security posture check")
    p_doc.set_defaults(func=_cmd_doctor)

    p_conn = sub.add_parser("connect", help="Pair this VPS with OpsAirlock Approval Router (Slack HITL)", allow_abbrev=False)
    p_conn.add_argument("--router-url", default=DEFAULT_ROUTER_URL, help="Approval Router URL")
    p_conn.add_argument("--channel", choices=["slack"], default="slack", help="Approval chat channel (Slack-only)")
    p_conn.add_argument("--token", help="Deprecated: pre-issued router bearer token (prefer --token-file or --token-stdin)")
    p_conn.add_argument("--token-file", help="Read router bearer token from a 0600 file")
    p_conn.add_argument("--token-stdin", action="store_true", help="Read router bearer token from stdin")
    p_conn.add_argument("--poll-interval", type=float, default=2.0)
    p_conn.add_argument("--timeout", type=float, default=300.0)
    p_conn.set_defaults(func=_cmd_connect)

    p_dm = sub.add_parser("daemon", help="Run outbound Slack control-plane worker (zero inbound admin ports)")
    p_dm.add_argument("--poll-interval", type=float, default=3.0)
    p_dm.add_argument("--once", action="store_true", help="Poll once and exit")
    p_dm.set_defaults(func=_cmd_daemon)

    p_deploy = sub.add_parser("deploy", help="Enable, disable, or inspect local remote 'deploy' grant capability", allow_abbrev=False)
    p_deploy.add_argument("deploy_action", choices=["enable", "disable", "status"], help="Action: enable, disable, or status")
    p_deploy.add_argument("workdirs", nargs="*", help="Optional project directories to authorize when enabling deploy")
    p_deploy.set_defaults(func=_cmd_deploy)

    p_stat = sub.add_parser("status", help="Show airlock status and active TTL grants")
    p_stat.set_defaults(func=_cmd_status)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
