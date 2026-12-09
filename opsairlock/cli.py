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
from .tunnel import open_reverse_tunnel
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
from .doctor import render_doctor, run_doctor
from .sandbox import TEMP_SANDBOX_USER_RE, VALID_PROFILES, apply_sandbox_plan, audit_deploy_compose_risks, build_sandbox_plan, list_os_sandbox_users, sanitize_os_username, teardown_sandbox_user
from .handover import render_agent_handover, render_human_handover
from .ttl import GrantRegistry, parse_ttl, schedule_auto_revoke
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
    try:
        raw = cfg_path.read_text(encoding="utf-8")
        patched = patch_warpgate_yaml(
            raw,
            external_host=env["EXTERNAL_HOST"],
            external_port=int(env["EXTERNAL_PORT"]),
            trust_x_forwarded=(env.get("PROXY_MODE") in ("router", "caddy") or env.get("EXTERNAL_HOST", "").endswith(".opsairlock.com")),
            enable_agent_ssh=enable_agent_ssh,
        )
        cfg_path.write_text(patched, encoding="utf-8")
    except PermissionError:
        # Container writes warpgate.yaml as UID 1000 mode 600 on some Linux hosts
        subprocess.run(
            ["sudo", "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(home / "warpgate-data")],
            check=False,
        )
        raw = cfg_path.read_text(encoding="utf-8")
        patched = patch_warpgate_yaml(
            raw,
            external_host=env["EXTERNAL_HOST"],
            external_port=int(env["EXTERNAL_PORT"]),
            trust_x_forwarded=(env.get("PROXY_MODE") in ("router", "caddy") or env.get("EXTERNAL_HOST", "").endswith(".opsairlock.com")),
            enable_agent_ssh=enable_agent_ssh,
        )
        cfg_path.write_text(patched, encoding="utf-8")
        subprocess.run(["sudo", "chown", "-R", "1000:1000", str(home / "warpgate-data")], check=False)


def _resolve_opsairlock_bin() -> str:
    found = shutil.which("opsairlock")
    if found:
        return os.path.abspath(found)
    return "/usr/local/bin/opsairlock"


def _install_systemd_daemon(home: Path, dry_run: bool = False) -> Path:
    unit_text = render_systemd_daemon_unit(opsairlock_bin=_resolve_opsairlock_bin(), home=home)
    unit_path = home / "opsairlock-daemon.service"
    unit_path.write_text(unit_text, encoding="utf-8")
    if not dry_run:
        user_dir = Path.home() / ".config" / "systemd" / "user"
        user_dir.mkdir(parents=True, exist_ok=True)
        target = user_dir / "opsairlock-daemon.service"
        target.write_text(unit_text, encoding="utf-8")
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
        subprocess.run(["systemctl", "--user", "enable", "opsairlock-daemon.service"], check=False)
        subprocess.run(["systemctl", "--user", "restart", "opsairlock-daemon.service"], check=False)
        subprocess.run(["sudo", "loginctl", "enable-linger", detect_current_user()], check=False)
    return unit_path


def _cmd_install(args: argparse.Namespace) -> int:
    """All-in-one VPS onboarding: init bastion (zero-port router default) -> connect Slack -> enable daemon."""
    if not args.host and not args.skip_connect:
        args.non_interactive = True
    rc = _cmd_init(args)
    if rc != 0:
        return rc

    home = get_home()
    if not args.skip_connect and not args.dry_run:
        conn_ns = argparse.Namespace(
            router_url=args.router_url,
            channel=args.channel,
            token=args.token,
            poll_interval=2.0,
            timeout=300.0,
        )
        _cmd_connect(conn_ns)
    elif args.token:
        env = load_env(home)
        env["OPSAIRLOCK_ROUTER_URL"] = (args.router_url or DEFAULT_ROUTER_URL).rstrip("/")
        env["OPSAIRLOCK_ROUTER_TOKEN"] = args.token.strip()
        save_env(env, home=home)

    unit_path = _install_systemd_daemon(home, dry_run=args.dry_run)
    print(f"Daemon Service: {unit_path}")
    print("Setup complete! You can close this SSH window and manage everything from Slack via '/airlock'.")
    return 0


def _cmd_uninstall(args: argparse.Namespace) -> int:
    """Cleanly stop daemon & bastion container and remove local OpsAirlock state."""
    import shutil
    home = validate_uninstall_home(get_home())
    if not args.dry_run:
        subprocess.run(["systemctl", "--user", "disable", "--now", "opsairlock-daemon.service"], check=False)
        user_unit = Path.home() / ".config" / "systemd" / "user" / "opsairlock-daemon.service"
        if user_unit.exists():
            user_unit.unlink()
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
        compose = home / "docker-compose.yml"
        if compose.exists():
            subprocess.run(["docker", "compose", "-f", str(compose), "down"], check=False)
        wg_data = home / "warpgate-data"
        if wg_data.exists() and not wg_data.is_symlink():
            subprocess.run(["sudo", "rm", "-rf", str(wg_data)], check=False)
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

    env_ext_port = int(existing_env["EXTERNAL_PORT"]) if existing_env.get("EXTERNAL_PORT", "").isdigit() else None
    env_listen_port = int(existing_env["LISTEN_PORT"]) if existing_env.get("LISTEN_PORT", "").isdigit() else None
    if proxy_mode == "router":
        ext_port = args.port or 443
        listen_port = env_listen_port or 8888
    elif proxy_mode == "caddy":
        ext_port = args.port or env_ext_port or 443
        listen_port = env_listen_port or 8888
    else:
        ext_port = args.port or env_ext_port or 8080
        listen_port = args.port or env_listen_port or ext_port
    target_name = args.target_name or DEFAULT_TARGET_NAME
    target_host = args.target_host or local_ip
    ssh_user = args.ssh_user or detect_current_user()
    agent_ssh_port = args.agent_ssh_port or DEFAULT_AGENT_SSH_PORT

    env = {
        "EXTERNAL_HOST": host,
        "EXTERNAL_PORT": str(ext_port),
        "LISTEN_PORT": str(listen_port),
        "PROXY_MODE": proxy_mode,
        "TARGET_NAME": target_name,
        "TARGET_HOST": target_host,
        "SSH_USER": ssh_user,
        "SSH_PORT": "22",
        "AGENT_SSH_PORT": str(agent_ssh_port),
        "WARPGATE_IMAGE": UPSTREAM_WARPGATE_IMAGE,
        "WARPGATE_ENCRYPTION_KEY": existing_env.get("WARPGATE_ENCRYPTION_KEY") or generate_encryption_key_b64(32),
        "ADMIN_USERNAME": "admin",
        "WARPGATE_ADMIN_PASSWORD": existing_env.get("WARPGATE_ADMIN_PASSWORD") or generate_password(20),
    }

    paths = write_runtime_files(env, enable_agent_ssh=False, home=home)
    base_url = build_base_url(env)

    if not args.dry_run:
        data_dir = home / "warpgate-data"
        subprocess.run(["sudo", "chown", "-R", "1000:1000", str(data_dir)], check=False)
        cfg_file = data_dir / "warpgate.yaml"
        if not cfg_file.exists():
            subprocess.run(
                [
                    "docker", "compose", "-f", str(paths["compose"]),
                    "run", "--rm", "opsairlock-core",
                    "unattended-setup", "--data-path", "/data", "--http-port", "8888",
                ],
                check=True,
            )
        _sync_warpgate_yaml(home, env, enable_agent_ssh=False)
        subprocess.run(["sudo", "chown", "-R", "1000:1000", str(data_dir)], check=False)
        subprocess.run(
            ["docker", "compose", "-f", str(paths["compose"]), "up", "-d", "--force-recreate"],
            check=True,
        )
        _wait_until_ready(local_api_base_url(env))

        # Security invariant (v0.4.9): NEVER inject bastion pubkey into the host admin's
        # ~/.ssh/authorized_keys. Temporary sandbox users receive their own scoped authorized_keys
        # exclusively at grant time and are torn down on revoke/TTL expiry.

    print(f"=== {PRODUCT_NAME} v{__version__} Initialized ===")
    if proxy_mode == "router":
        print(f"Mode          : router (zero public ports — loopback 127.0.0.1:{listen_port}, outbound HTTPS)")
    else:
        print(f"Mode          : {proxy_mode} (single HTTPS port {ext_port}, local listen {listen_port})")
    print(f"Target Host   : {target_name} -> {ssh_user}@{target_host}:22")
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
    is_direct_mode = env.get("PROXY_MODE", "router") != "router"
    ephemeral_priv_b64 = ""
    ephemeral_pub = ""
    if profile == "deploy" and sandbox_plan.get("workdir"):
        compose_risks = audit_deploy_compose_risks(Path(str(sandbox_plan["workdir"])) / "docker-compose.yml")
        if compose_risks:
            for w in compose_risks:
                print(f"[SECURITY WARNING] {w}", file=sys.stderr)
            if not args.dry_run and os.environ.get("OPSAIRLOCK_ALLOW_RISKY_DEPLOY", "0") != "1":
                print(
                    "Refusing deploy grant (fail-closed): resolve docker-compose.yml privilege/build risks or set OPSAIRLOCK_ALLOW_RISKY_DEPLOY=1 to override.",
                    file=sys.stderr,
                )
                return 1

    # Pre-mint scoped agent token BEFORE creating any local OS/Warpgate account (eliminates orphan accounts on Router error)
    from .ttl import iso_utc, utc_now
    precomputed_expires_at = iso_utc(utc_now() + delta)
    agent_router_token = ""
    if mode == "agent":
        admin_router_token = env.get("OPSAIRLOCK_ROUTER_TOKEN", "")
        if env.get("OPSAIRLOCK_ROUTER_URL") and admin_router_token:
            if args.dry_run:
                agent_router_token = "oat_dry_run_scoped_token"
            else:
                mint_client = ApprovalClient(
                    router_url=env.get("OPSAIRLOCK_ROUTER_URL", ""),
                    router_token=admin_router_token,
                    server_label=target,
                )
                scoped_tok = mint_client.mint_agent_token(actor=username, expires_at=precomputed_expires_at)
                if not scoped_tok:
                    print(
                        "Refusing to issue Agent Pass: failed to mint scoped agent token (fail-closed; no local user created).",
                        file=sys.stderr,
                    )
                    return 1
                agent_router_token = scoped_tok

    if mode == "agent" and is_direct_mode and not args.dry_run:
        ephemeral_priv_b64, ephemeral_pub = _generate_ephemeral_ed25519_keypair(f"opsairlock-{username}")

    if not args.dry_run:
        if mode == "agent" and env.get("PROXY_MODE", "router") != "router":
            paths = write_runtime_files(env, enable_agent_ssh=True, home=home)
            _sync_warpgate_yaml(home, env, enable_agent_ssh=True)
            subprocess.run(
                ["docker", "compose", "-f", str(paths["compose"]), "up", "-d", "--force-recreate"],
                check=True,
            )
            _wait_until_ready(local_api_base_url(env))
        client = WarpgateClient(
            base_url=local_api_base_url(env),
            admin_user=env.get("ADMIN_USERNAME", "admin"),
            admin_password=env.get("WARPGATE_ADMIN_PASSWORD", ""),
            verify_ssl=False,
        )
        try:
            client.enable_ssh_auto_accept()
        except Exception:
            pass
        key_proc = subprocess.run(
            ["docker", "exec", "opsairlock-core", "warpgate", "--config", "/data/warpgate.yaml", "client-keys"],
            capture_output=True, text=True, check=False,
        )
        bastion_pub = next((ln for ln in key_proc.stdout.splitlines() if ln.startswith("ssh-ed25519 ")), None)
        apply_sandbox_plan(sandbox_plan, bastion_pubkey=bastion_pub)

        role = client.ensure_role(f"opsairlock-{scoped_target}")
        tgt = client.ensure_ssh_target(
            scoped_target,
            host=env.get("TARGET_HOST", detect_local_ip()),
            port=int(env.get("SSH_PORT", "22")),
            username=str(sandbox_plan["os_user"]),
        )
        client.bind_target_role(tgt["id"], role["id"])
        wg_user = client.create_scoped_user(username, password, role["id"])
        if mode == "agent" and is_direct_mode and ephemeral_pub:
            client.add_public_key_credential(
                wg_user["id"],
                ephemeral_pub,
                label=f"opsairlock-{username}",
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
    )
    sched = schedule_auto_revoke(
        username=username,
        ttl_seconds=int(delta.total_seconds()),
        cli_bin=_resolve_opsairlock_bin(),
        dry_run=args.dry_run,
    )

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
            password=password,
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

    if not targets and not orphans:
        revoked_remote = 0
        if args.all and not args.dry_run and env and env.get("OPSAIRLOCK_ROUTER_URL") and env.get("OPSAIRLOCK_ROUTER_TOKEN"):
            rc_tmp = ApprovalClient(
                router_url=env.get("OPSAIRLOCK_ROUTER_URL", ""),
                router_token=env.get("OPSAIRLOCK_ROUTER_TOKEN", ""),
                server_label=env.get("TARGET_NAME", DEFAULT_TARGET_NAME),
            )
            revoked_remote = rc_tmp.revoke_agent_tokens(revoke_all=True)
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
    if not args.dry_run and env and env.get("OPSAIRLOCK_ROUTER_URL") and env.get("OPSAIRLOCK_ROUTER_TOKEN"):
        router_client = ApprovalClient(
            router_url=env.get("OPSAIRLOCK_ROUTER_URL", ""),
            router_token=env.get("OPSAIRLOCK_ROUTER_TOKEN", ""),
            server_label=env.get("TARGET_NAME", DEFAULT_TARGET_NAME),
        )

    base_target_name = env.get("TARGET_NAME", DEFAULT_TARGET_NAME) if env else DEFAULT_TARGET_NAME
    for uname in targets:
        if client is not None:
            client.delete_user_by_name(uname)
            try:
                client.delete_role_by_name(f"opsairlock-{base_target_name}-{sanitize_os_username(uname)}")
            except Exception:
                pass
            try:
                client.delete_target_by_name(f"{base_target_name}-{sanitize_os_username(uname)}")
            except Exception:
                pass
            teardown_sandbox_user(sanitize_os_username(uname))
        if router_client is not None and not args.all:
            router_client.revoke_agent_tokens(actor=uname)
        registry.mark_revoked(uname)
        print(f"Revoked access for '{uname}'. Temporary OS account deleted; recordings preserved.")

    if router_client is not None and args.all:
        router_client.revoke_agent_tokens(revoke_all=True)

    for orphan_user in orphans:
        if client is not None:
            client.delete_user_by_name(orphan_user)
        teardown_sandbox_user(orphan_user)
        print(f"Cleaned orphaned temporary OS account '{orphan_user}'.")

    if not registry.has_active_agent_grants() and env:
        paths = write_runtime_files(env, enable_agent_ssh=False, home=home)
        _sync_warpgate_yaml(home, env, enable_agent_ssh=False)
        if not args.dry_run and paths["compose"].exists():
            subprocess.run(["docker", "compose", "-f", str(paths["compose"]), "up", "-d"], check=False)
        print("No active Agent grants remain; Agent SSH port closed.")

    print("")
    print("--- Verify Clean Teardown on Your VPS ---")
    print("1. Temp OS users     : grep -E '^(human|agent)-ops-' /etc/passwd || echo 'OK: 0 temp users'")
    print("2. Residual processes: ps -eo user,pid,cmd | grep -E '^(human|agent)-ops-' || echo 'OK: 0 processes'")
    print("3. Temp sudoers rules: sudo ls /etc/sudoers.d/opsairlock-* 2>/dev/null || echo 'OK: 0 sudoers'")
    print("4. Listening ports   : sudo ss -tlnp | grep -E ':(2222|3000|8080|8888)' || echo 'OK: no exposed ports'")
    print("5. Active grants     : opsairlock status")
    return 0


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
    router_url = (args.router_url or DEFAULT_ROUTER_URL).rstrip("/")
    if args.token:
        env["OPSAIRLOCK_ROUTER_URL"] = router_url
        env["OPSAIRLOCK_ROUTER_TOKEN"] = args.token.strip()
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
        print("=== OpsAirlock Slack Pairing ===")
        print(f"Open link in browser to connect Slack: {info.get('pair_url')}")
        print("Waiting for Slack authorization...")

    paired = client.start_pairing(channel_type=args.channel, on_pair_url=_show_link)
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
        compose = home / "docker-compose.yml"
        if compose.exists():
            subprocess.run(["docker", "compose", "-f", str(compose), "up", "-d", "--force-recreate"], check=False)
            _wait_until_ready(local_api_base_url(env))
    save_env(env, home=home)
    user_unit = Path.home() / ".config" / "systemd" / "user" / "opsairlock-daemon.service"
    if user_unit.exists():
        subprocess.run(["systemctl", "--user", "restart", "opsairlock-daemon.service"], check=False)
    who = paired.get("channel_user") or args.channel
    print(f"Connected to {args.channel} ({who}) via {router_url}. High-risk commands will now ping your phone.")
    return 0


def _cmd_daemon(args: argparse.Namespace) -> int:
    home = get_home()
    env = load_env(home)
    if not env:
        print("OpsAirlock is not initialized. Run 'opsairlock init' first.", file=sys.stderr)
        return 1
    client = ApprovalClient(
        router_url=env.get("OPSAIRLOCK_ROUTER_URL", ""),
        router_token=env.get("OPSAIRLOCK_ROUTER_TOKEN", ""),
        server_label=env.get("TARGET_NAME", DEFAULT_TARGET_NAME),
    )
    count = run_daemon_loop(client, cli_runner=main, poll_interval=args.poll_interval, once=args.once, local_base_url=local_api_base_url(env), external_host=env.get('EXTERNAL_HOST', ''))
    if args.once:
        print(f"Daemon processed {count} remote command(s).")
    return 0


def _cmd_tunnel(args: argparse.Namespace) -> int:
    home = get_home()
    env = load_env(home)
    token = args.token or env.get("OPSAIRLOCK_ROUTER_TOKEN", "")
    if not token:
        print("No router token configured. Run 'opsairlock connect' first.", file=sys.stderr)
        return 1
    local_port = args.local_port or int(env.get("LISTEN_PORT", "8888"))
    try:
        pub_port, thread = open_reverse_tunnel(
            router_host=args.router_host,
            router_port=args.router_port,
            token=token,
            local_port=local_port,
            target_kind=args.target_kind,
        )
        print(f"Zero-Port Pro Tunnel active: {args.router_host}:{pub_port} -> 127.0.0.1:{local_port}")
        if not args.no_wait:
            thread.join()
        return 0
    except PermissionError as exc:
        print(f"Tunnel rejected ({exc}). Direct HTTPS mode is free; Zero-Port Tunnel requires Pro plan.", file=sys.stderr)
        return 2


def _cmd_status(args: argparse.Namespace) -> int:
    home = get_home()
    env = load_env(home)
    registry = GrantRegistry()
    active = registry.list_active()
    print(f"=== {PRODUCT_NAME} v{__version__} Status ===")
    print(f"Initialized   : {'Yes' if env else 'No'}")
    if env:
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
    p_inst.add_argument("--target-name", default=DEFAULT_TARGET_NAME)
    p_inst.add_argument("--target-host", help="Host private IP reachable from Docker container")
    p_inst.add_argument("--ssh-user", help="Fallback host SSH username")
    p_inst.add_argument("--agent-ssh-port", type=int, default=DEFAULT_AGENT_SSH_PORT)
    p_inst.add_argument("--channel", choices=["slack"], default="slack", help="Management chat channel (Slack-only)")
    p_inst.add_argument("--router-url", default=DEFAULT_ROUTER_URL, help="Approval Router URL")
    p_inst.add_argument("--token", help="Optional pre-issued router bearer token")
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
    p_audit.add_argument("--since", default="24h")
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
    p_conn.add_argument("--token", help="Optional pre-issued router bearer token (skips interactive pairing)")
    p_conn.add_argument("--poll-interval", type=float, default=2.0)
    p_conn.add_argument("--timeout", type=float, default=300.0)
    p_conn.set_defaults(func=_cmd_connect)

    p_dm = sub.add_parser("daemon", help="Run outbound Slack control-plane worker (zero inbound admin ports)")
    p_dm.add_argument("--poll-interval", type=float, default=3.0)
    p_dm.add_argument("--once", action="store_true", help="Poll once and exit")
    p_dm.set_defaults(func=_cmd_daemon)

    p_tun = sub.add_parser("tunnel", help="Open Pro Zero-Port encrypted reverse tunnel via Approval Router")
    p_tun.add_argument("--router-host", default="router.opsairlock.com")
    p_tun.add_argument("--router-port", type=int, default=9443)
    p_tun.add_argument("--local-port", type=int, help="Local port to expose (defaults to LISTEN_PORT)")
    p_tun.add_argument("--target-kind", choices=["https", "ssh"], default="https")
    p_tun.add_argument("--token", help="Override router bearer token")
    p_tun.add_argument("--no-wait", action="store_true")
    p_tun.set_defaults(func=_cmd_tunnel)

    p_stat = sub.add_parser("status", help="Show airlock status and active TTL grants")
    p_stat.set_defaults(func=_cmd_status)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
