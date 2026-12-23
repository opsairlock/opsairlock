"""OS-level least-privilege sandbox profiles (readonly, workspace, deploy)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, List, Optional

SANDBOX_GROUP = "opsairlock-sandbox"
PRIV_HELPER_PATH = "/usr/local/sbin/opsairlock-priv-helper"
VALID_PROFILES = ("readonly", "workspace", "deploy")
SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,48}$")
SAFE_WORKDIR_RE = re.compile(r"^/[a-zA-Z0-9._/-]{1,200}$")
TEMP_SANDBOX_USER_RE = re.compile(r"^(human|agent)-ops-[a-z0-9_-]{1,20}$")

DEFAULT_SAFE_DEPLOY_COMPOSE = (
    "# Managed by OpsAirlock — minimal safe starter stack (zero ports, zero mounts, zero privileges).\n"
    "# Replace this file locally on the host with your own audited docker-compose.yml when ready.\n"
    "services:\n"
    "  airlock-ready:\n"
    "    image: alpine:3.20\n"
    "    command: [\"sleep\", \"infinity\"]\n"
)


def validate_deploy_ancestors(workdir: str, require_root_ownership: bool = True) -> None:
    """Mirror opsairlock-priv-helper ancestor checks: no symlinks, and root-owned non-writable ancestors."""
    import stat

    wd = Path(workdir)
    if os.path.lexists(str(wd)) and wd.is_symlink():
        raise ValueError(f"Refusing deploy workdir symlink: {workdir}")
    cur = Path("/")
    for part in wd.parts[1:-1]:
        cur = cur / part
        if not os.path.lexists(str(cur)):
            continue
        st_anc = os.lstat(str(cur))
        if stat.S_ISLNK(st_anc.st_mode):
            raise ValueError(f"Refusing deploy workdir with symlink ancestor: {cur}")
        if require_root_ownership:
            if st_anc.st_uid != 0:
                raise ValueError(
                    f"Deploy workdir {workdir!r} has non-root-owned ancestor {str(cur)!r} (uid={st_anc.st_uid}). "
                    "Use a root-owned parent directory such as '/srv/<project>'."
                )
            if st_anc.st_mode & 0o022:
                raise ValueError(
                    f"Deploy workdir {workdir!r} has group/world-writable ancestor {str(cur)!r}. "
                    "Use a locked root-owned parent directory such as '/srv/<project>'."
                )


def sanitize_os_username(username: str) -> str:
    """Derive a POSIX-safe Linux username for temporary sandboxed accounts."""
    cleaned = re.sub(r"[^a-z0-9_-]", "", username.lower())
    return cleaned[:30] or "airlock-user"


def validate_workdir(workdir: str) -> str:
    """Strictly validate --workdir against sudoers injection, traversal, and critical system paths."""
    import os
    raw = str(workdir or "")
    if not SAFE_WORKDIR_RE.match(raw):
        raise ValueError(
            f"--workdir contains disallowed characters (only [a-zA-Z0-9._/-] permitted, no spaces/commas/#): {raw!r}"
        )
    p = Path(raw)
    if not p.is_absolute() or ".." in p.parts:
        raise ValueError(f"--workdir must be a normalized absolute path without '..': {raw!r}")
    home_resolved = Path.home().resolve()
    home_str = str(home_resolved)
    forbidden_exact = {"/", "/var", "/home", "/opt", "/srv", home_str}
    forbidden_prefixes = (
        "/etc", "/root", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys", "/dev",
        "/lib", "/lib64", "/run", "/var/spool", "/var/lib", "/var/log", "/var/run",
        "/tmp", "/var/tmp", "/dev/shm",
        "/opt/opsairlock",
        str((home_resolved / ".config").resolve()),
        str((home_resolved / ".local").resolve()),
        str((home_resolved / ".ssh").resolve()),
        str((home_resolved / ".gnupg").resolve()),
        str((Path(os.environ.get("OPSAIRLOCK_HOME", "")).expanduser() if os.environ.get("OPSAIRLOCK_HOME") else home_resolved / ".opsairlock").resolve()),
    )
    try:
        norm = str(p.resolve(strict=False))
    except OSError:
        norm = os.path.normpath(raw)
    if not SAFE_WORKDIR_RE.match(norm):
        raise ValueError(f"Resolved --workdir contains disallowed characters: {norm!r}")
    if norm in forbidden_exact or any(norm == pref or norm.startswith(pref + "/") for pref in forbidden_prefixes):
        raise ValueError(f"Refusing to grant sandbox access to critical system path: {norm}")
    if ".ssh" in Path(norm).parts:
        raise ValueError(f"Refusing to grant sandbox access to SSH directory: {norm}")
    if norm.startswith(home_str + "/"):
        rel_parts = Path(norm).relative_to(home_resolved).parts
        if any(part.startswith(".") for part in rel_parts):
            raise ValueError(f"Refusing to grant sandbox access to hidden admin home directory: {norm}")
    return norm


def render_sudoers_whitelist(
    os_user: str,
    workdir: str,
    service_unit: Optional[str] = None,
) -> str:
    """Render a narrow /etc/sudoers.d/ whitelist for 'deploy' profile.

    Hard security invariant: NEVER grants NOPASSWD: ALL and NEVER adds user to docker group.
    """
    safe_workdir = validate_workdir(workdir)
    compose_file = f"{safe_workdir.rstrip('/')}/docker-compose.yml"
    docker_cmds = [
        f"/usr/bin/docker compose -f {compose_file} up -d",
        f"/usr/bin/docker compose -f {compose_file} restart",
        f"/usr/bin/docker compose -f {compose_file} ps",
        f"/usr/bin/docker compose -f {compose_file} logs --tail=200",
    ]
    docker_joined = ", \\\n    ".join(docker_cmds)
    lines = [
        f"# Managed by OpsAirlock — narrow deploy whitelist for {os_user}",
        "# Security invariant: no docker group, no root shell, no arbitrary commands.",
        f"Defaults:{os_user} env_reset",
        f"{os_user} ALL=(root) NOPASSWD: \\\n    {docker_joined}",
    ]
    if service_unit:
        if not SAFE_NAME_RE.match(service_unit):
            raise ValueError(f"Invalid systemd service unit name: {service_unit!r}")
        svc_cmds = [
            f"/usr/bin/systemctl restart {service_unit}",
            f"/usr/bin/systemctl --no-pager status {service_unit}",
        ]
        svc_joined = ", \\\n    ".join(svc_cmds)
        lines.append(f"{os_user} ALL=(root) NOPASSWD: NOEXEC: \\\n    {svc_joined}")
    return "\n".join(lines) + "\n"


def build_sandbox_plan(
    profile: str,
    username: str,
    workdir: Optional[str] = None,
    service_unit: Optional[str] = None,
    allow_logs: bool = False,
    expire_date: Optional[str] = None,
) -> Dict[str, object]:
    """Build deterministic OS provisioning commands and sudoers content for a grant."""
    if profile not in VALID_PROFILES:
        raise ValueError(f"Unknown sandbox profile {profile!r}. Choose from {VALID_PROFILES}.")

    os_user = sanitize_os_username(username)
    commands: List[List[str]] = []
    sudoers_path: Optional[str] = None
    sudoers_content: Optional[str] = None
    resolved_workdir: Optional[str] = None

    commands.append(["sudo", "groupadd", "-f", SANDBOX_GROUP])
    if profile == "readonly":
        # Non-root user with zero sudo; adm group is strictly opt-in (allow_logs=True)
        commands.append(["sudo", "useradd", "-m", "-s", "/bin/bash", os_user])
        commands.append(["sudo", "usermod", "-p", "*", os_user])
        commands.append(["sudo", "usermod", "-aG", SANDBOX_GROUP, os_user])
        if allow_logs:
            commands.append(["sudo", "usermod", "-aG", "adm", os_user])
    elif profile == "workspace":
        if not workdir:
            raise ValueError(f"Profile '{profile}' requires --workdir <absolute_path>.")
        resolved_workdir = validate_workdir(workdir)
        commands.append(["sudo", "useradd", "-m", "-s", "/bin/bash", os_user])
        commands.append(["sudo", "usermod", "-p", "*", os_user])
        commands.append(["sudo", "usermod", "-aG", SANDBOX_GROUP, os_user])
        commands.append(["sudo", "mkdir", "-p", resolved_workdir])
        # Non-destructive POSIX ACLs (-P prevents following symlinks) so host ownership is never overwritten
        commands.append(["sudo", "setfacl", "-R", "-P", "-m", f"u:{os_user}:rwX", resolved_workdir])
        commands.append(["sudo", "setfacl", "-R", "-P", "-d", "-m", f"u:{os_user}:rwX", resolved_workdir])
    elif profile == "deploy":
        if not workdir:
            raise ValueError(f"Profile '{profile}' requires --workdir <absolute_path>.")
        resolved_workdir = validate_workdir(workdir)
        # Security invariant: root MUST own resolved_workdir & docker-compose.yml so the
        # sandboxed user can NEVER rewrite/replace docker-compose.yml and escalate via sudo docker compose.
        writable_sub = f"{resolved_workdir.rstrip('/')}/workspace"
        compose_path = f"{resolved_workdir.rstrip('/')}/docker-compose.yml"
        commands.append(["sudo", "useradd", "-m", "-s", "/bin/bash", os_user])
        commands.append(["sudo", "usermod", "-p", "*", os_user])
        commands.append(["sudo", "usermod", "-aG", SANDBOX_GROUP, os_user])
        commands.append(["sudo", "mkdir", "-p", resolved_workdir, writable_sub])
        commands.append(["sudo", "chown", "-h", "root:root", resolved_workdir])
        commands.append(["sudo", "chmod", "755", resolved_workdir])
        commands.append(["sudo", "chown", "-h", "root:root", compose_path])
        commands.append(["sudo", "chmod", "644", compose_path])
        env_path = f"{resolved_workdir.rstrip('/')}/.env"
        commands.append(["sudo", "chown", "-h", "root:root", env_path])
        commands.append(["sudo", "chmod", "600", env_path])
        commands.append(["sudo", "chown", "-h", "-R", f"{os_user}:{os_user}", writable_sub])
        commands.append(["sudo", "chmod", "750", writable_sub])
        sudoers_path = f"/etc/sudoers.d/opsairlock-{os_user}"
        sudoers_content = render_sudoers_whitelist(
            os_user=os_user,
            workdir=resolved_workdir,
            service_unit=service_unit,
        )

    safe_expire: Optional[str] = None
    if expire_date and re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(expire_date).strip()):
        safe_expire = str(expire_date).strip()
        commands.append(["sudo", "usermod", "-e", safe_expire, os_user])

    return {
        "profile": profile,
        "os_user": os_user,
        "workdir": resolved_workdir,
        "service_unit": service_unit,
        "allow_logs": bool(allow_logs),
        "sandbox_group": SANDBOX_GROUP,
        "expire_date": safe_expire,
        "commands": commands,
        "sudoers_path": sudoers_path,
        "sudoers_content": sudoers_content,
        "docker_group_granted": False,
    }


def _resolve_priv_helper() -> Optional[str]:
    """Return path to root-owned opsairlock-priv-helper if installed and safely owned."""
    import os
    import stat

    override = os.environ.get("OPSAIRLOCK_PRIV_HELPER", "").strip()
    helper = override or PRIV_HELPER_PATH
    if not os.path.isfile(helper) or not os.access(helper, os.X_OK):
        return None
    if not override:
        try:
            st = os.stat(helper)
            if st.st_uid != 0 or (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
                return None
        except OSError:
            return None
    return helper


def apply_sandbox_plan(
    plan: Dict[str, object],
    bastion_pubkey: Optional[str] = None,
    runner=None,
) -> List[List[str]]:
    """Apply OS sandbox user, workdir, narrow sudoers.d whitelist, and bastion SSH key."""
    import json
    import subprocess
    if runner is None:
        helper_path = _resolve_priv_helper()
        if helper_path:
            payload = {
                "username": str(plan.get("os_user", "")),
                "profile": str(plan.get("profile", "readonly")),
                "workdir": plan.get("workdir"),
                "service_unit": plan.get("service_unit"),
                "allow_logs": bool(plan.get("allow_logs", False)),
                "expire_date": plan.get("expire_date"),
                "bastion_pubkey": bastion_pubkey,
            }
            from .runtime import maybe_sudo
            cmd = maybe_sudo(["sudo", "-n", helper_path, "provision"])
            res = subprocess.run(cmd, input=json.dumps(payload), capture_output=True, text=True, check=False)
            if res.returncode != 0:
                detail = (res.stderr or res.stdout or "").strip()
                raise RuntimeError(f"opsairlock-priv-helper provision failed (rc={res.returncode}): {detail}")
            return [cmd]
        if plan.get("profile") in ("deploy", "workspace"):
            raise RuntimeError(
                f"Refusing {plan.get('profile')!r} sandbox provisioning without root-owned {PRIV_HELPER_PATH} "
                "(fail-closed; run install.sh to install opsairlock-priv-helper)."
            )
    from .runtime import maybe_sudo
    run = runner or (lambda cmd, input_text=None: subprocess.run(maybe_sudo(cmd), input=input_text, text=True, check=False))
    executed: List[List[str]] = []

    is_deploy = plan.get("profile") == "deploy"
    os_user_name = str(plan.get("os_user", ""))
    user_created = False
    stage_path: Optional[str] = None
    try:
        for cmd in plan["commands"]:  # type: ignore[index]
            res = run(cmd)
            executed.append(cmd)
            rc = getattr(res, "returncode", 0) if res is not None else 0
            if cmd[:2] == ["sudo", "useradd"]:
                if rc != 0:
                    raise RuntimeError(f"useradd failed with exit code {rc} for {os_user_name} (refusing existing-user reuse)")
                user_created = True
            if is_deploy and cmd[:2] in (["sudo", "chown"], ["sudo", "chmod"]) and rc != 0:
                target_arg = cmd[-1] if cmd else ""
                if not str(target_arg).endswith("/.env"):
                    raise RuntimeError(
                        f"Deploy sandbox permission lock failed (rc={rc}) on {' '.join(cmd)}; aborted before sudoers."
                    )

        sudoers_path = plan.get("sudoers_path")
        sudoers_content = plan.get("sudoers_content")
        if sudoers_path and sudoers_content:
            stage_path = f"/etc/sudoers.d/.opsairlock-{sanitize_os_username(str(plan['os_user']))}.tmp"
            write_cmd = ["sudo", "tee", stage_path]
            run(write_cmd, input_text=str(sudoers_content))
            executed.append(write_cmd)
            check_cmd = ["sudo", "visudo", "-cf", stage_path]
            chk_res = run(check_cmd)
            executed.append(check_cmd)
            if chk_res is not None and getattr(chk_res, "returncode", 0) != 0:
                raise RuntimeError(f"visudo syntax validation failed for {sudoers_path}")
            chmod_cmd = ["sudo", "chmod", "0440", stage_path]
            run(chmod_cmd)
            executed.append(chmod_cmd)
            mv_cmd = ["sudo", "mv", stage_path, str(sudoers_path)]
            run(mv_cmd)
            executed.append(mv_cmd)
            stage_path = None

        os_user = str(plan["os_user"])
        if bastion_pubkey and bastion_pubkey.strip().startswith("ssh-"):
            ssh_dir = f"/home/{os_user}/.ssh"
            auth_file = f"{ssh_dir}/authorized_keys"
            for cmd in [
                ["sudo", "mkdir", "-p", ssh_dir],
                ["sudo", "tee", "-a", auth_file],
                ["sudo", "chown", "-R", f"{os_user}:{os_user}", ssh_dir],
                ["sudo", "chmod", "700", ssh_dir],
                ["sudo", "chmod", "600", auth_file],
            ]:
                if cmd[:3] == ["sudo", "tee", "-a"]:
                    run(cmd, input_text=bastion_pubkey.strip() + "\n")
                else:
                    run(cmd)
                executed.append(cmd)
    except Exception:
        if stage_path:
            try:
                run(["sudo", "rm", "-f", stage_path])
            except Exception:
                pass
        if user_created and TEMP_SANDBOX_USER_RE.fullmatch(sanitize_os_username(os_user_name)):
            try:
                teardown_sandbox_user(os_user_name, runner=run)
            except Exception:
                pass
        raise
    return executed


def audit_deploy_compose_risks(compose_path: str | Path) -> List[str]:
    """Inspect a deploy profile docker-compose.yml for risky container privilege/mount/symlink patterns."""
    p = Path(compose_path)
    warnings: List[str] = []
    if p.is_symlink():
        warnings.append("docker-compose.yml is a symlink (symlinks are disallowed in deploy profile).")
        return warnings
    env_p = p.parent / ".env"
    if env_p.is_symlink():
        warnings.append(".env in deploy workdir is a symlink (symlinks are disallowed in deploy profile).")
    ws_p = p.parent / "workspace"
    if ws_p.is_symlink():
        warnings.append("workspace in deploy workdir is a symlink (symlinks are disallowed in deploy profile).")
    if not p.is_file():
        warnings.append("docker-compose.yml not found in deploy workdir (fail-closed).")
        return warnings
    try:
        if p.stat().st_size > 262144:
            warnings.append("docker-compose.yml exceeds maximum allowed size (256 KiB; fail-closed).")
            return warnings
        text = p.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        warnings.append(f"Unable to read docker-compose.yml (fail-closed): {exc}")
        return warnings
    if re.search(r"(?:^|[{\s,])[\x22\x27]?privileged[\x22\x27]?\s*:\s*[\x22\x27]?(?:true|1|yes)[\x22\x27]?\b", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml sets 'privileged: true' (grants container near-root host access).")
    if re.search(r"""(?:^|[{\s,])network_mode\s*:\s*["']?host["']?\b""", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml uses 'network_mode: host'.")
    if re.search(r"""(?:^|[{\s,])pid\s*:\s*["']?host["']?\b""", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml uses 'pid: host' (allows container to inspect/signal host processes).")
    if re.search(r"""(?:^|[{\s,])ipc\s*:\s*["']?host["']?\b""", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml uses 'ipc: host'.")
    if re.search(r"(?:^|[{\s,])[\x22\x27]?cap_add[\x22\x27]?\s*:", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml sets 'cap_add:' (elevated Linux capabilities).")
    if re.search(r"(?:^|[{\s,])[\x22\x27]?devices[\x22\x27]?\s*:", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml exposes host 'devices:' to container.")
    if re.search(r"(?:^|[{\s,])[\x22\x27]?device_cgroup_rules[\x22\x27]?\s*:", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml sets 'device_cgroup_rules:' (allows raw host device access).")
    if re.search(r"/var/run/docker\.sock", text):
        warnings.append("docker-compose.yml mounts /var/run/docker.sock (equivalent to host root).")
    if re.search(r"(?:^|[{\s,])[\x22\x27]?build[\x22\x27]?\s*:", text, re.MULTILINE):
        warnings.append("docker-compose.yml uses 'build:' (disallowed in deploy profile to prevent build-context escape).")
    if re.search(r"(?:^|[{\s,])[\x22\x27]?include[\x22\x27]?\s*:", text, re.MULTILINE):
        warnings.append("docker-compose.yml uses 'include:' (external compose files cannot be audited safely).")
    if re.search(r"(?:^|[{\s,])[\x22\x27]?extends[\x22\x27]?\s*:", text, re.MULTILINE):
        warnings.append("docker-compose.yml uses 'extends:' (external compose inheritance cannot be audited safely).")
    if re.search(r"(?:^|[{\s,])[\x22\x27]?security_opt[\x22\x27]?\s*:", text, re.MULTILINE):
        warnings.append("docker-compose.yml sets 'security_opt:' (may weaken AppArmor/seccomp confinement).")
    if re.search(r"(?:^|[{\s,])[\x22\x27]?env_file[\x22\x27]?\s*:", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml uses 'env_file:' (disallowed in deploy profile to prevent host secret file loading).")
    if re.search(r"""(?:^|[{\s,])[\x22\x27]?(?:network_mode|pid|ipc|cgroup)[\x22\x27]?\s*:\s*["']?(?:container|service):""", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml shares another container/service namespace (container:/service: disallowed in deploy profile).")
    if re.search(r"""(?:^|[{\s,])[\x22\x27]?(?:userns_mode|uts|cgroup)[\x22\x27]?\s*:\s*["']?host["']?\b""", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml shares a host kernel namespace (userns_mode/uts/cgroup: host).")
    if re.search(r"(?:^|[{\s,])[\x22\x27]?volumes_from[\x22\x27]?\s*:", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml uses 'volumes_from:' (cannot safely audit inherited container mounts).")
    if re.search(r"""(?:^\s*-\s*["']?|[\s\[,]["'])(?:/[^\s:'",}]*|~(?:/[^\s:'",}]*)?)\s*:""", text, re.MULTILINE):
        warnings.append("docker-compose.yml mounts an absolute/sensitive host system directory (disallowed in deploy profile).")
    # Long-syntax & inline flow-style bind mount detection (e.g. source: /srv/app or {type: bind, source: /etc, ...})
    if re.search(r"""(?:^|[{\s,])[\x22\x27]?source[\x22\x27]?\s*:\s*["']?(?:/|~)[^\s'",}]*["']?(?:\s*[,}]|\s*$)""", text, re.MULTILINE):
        warnings.append("docker-compose.yml uses long-syntax bind mount of an absolute/sensitive host system directory (disallowed in deploy profile).")
    if re.search(r"""(?:^|\s|['"-])\.\./[^\s:'",}]*\s*:""", text, re.MULTILINE) or re.search(r"""(?:^|[{\s,])[\x22\x27]?source[\x22\x27]?\s*:\s*["']?[^\n,}]*\.\./""", text, re.MULTILINE):
        warnings.append("docker-compose.yml volume source uses relative parent traversal ('..').")
    if re.search(r"""(?:^\s*-\s+["']?[^\n:]*\$[A-Za-z_{][^\n]*:|(?:^|[{\s,])[\x22\x27]?source[\x22\x27]?\s*:\s*["']?[^\n,}]*\$[A-Za-z_{])""", text, re.MULTILINE):
        warnings.append("docker-compose.yml volume source uses variable interpolation ('$VAR' / '${...}').")
    if re.search(r"(?:^|[{\s,])[\x22\x27]?(?:secrets|configs)[\x22\x27]?\s*:", text, re.MULTILINE | re.IGNORECASE) and re.search(r"(?:^|[{\s,])[\x22\x27]?file[\x22\x27]?\s*:", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml defines file-backed 'secrets:' or 'configs:' (may expose host files).")
    if re.search(r"""(?:^|\s|['"-])(?:\./)?workspace(?:/[^\s:'",}]*)?\s*:""", text, re.MULTILINE) or re.search(r"""(?:^|[{\s,])[\x22\x27]?source[\x22\x27]?\s*:\s*['"]?(?:\./)?workspace(?:/[^\s'",}]*)?['"]?(?:\s*[,}]|\s*$)""", text, re.MULTILINE):
        warnings.append("docker-compose.yml mounts writable 'workspace/' or a subdirectory (risk of symlink/entrypoint bind-mount escape).")
    if re.search(r"""(?:^|\s|['"-])\./?\s*:""", text, re.MULTILINE) or re.search(r"""(?:^|[{\s,])[\x22\x27]?source[\x22\x27]?\s*:\s*['"]?\./?['"]?(?:\s*[,}]|\s*$)""", text, re.MULTILINE):
        warnings.append("docker-compose.yml mounts the entire deploy workdir ('.' / './'), exposing writable 'workspace/' and '.env'.")
    if re.search(r"""(?:^|[{\s,])[\x22\x27]?driver_opts[\x22\x27]?\s*:""", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml uses 'driver_opts:' on volumes (disallowed in deploy profile to prevent arbitrary host bind mounts).")
    def _has_symlink_component(base_dir: Path, rel_path: str) -> bool:
        cur = base_dir
        for part in Path(rel_path).parts:
            if part in ("", "."):
                continue
            cur = cur / part
            if os.path.islink(str(cur)):
                return True
        return False

    # Optional PyYAML deep structural pass if PyYAML is installed on host
    try:
        import yaml  # type: ignore[import-not-found]
        doc = yaml.safe_load(text)
        if isinstance(doc, dict):
            if doc.get("include"):
                msg = "docker-compose.yml uses 'include:' (disallowed in deploy profile)."
                if msg not in warnings:
                    warnings.append(msg)
            for top_key in ("secrets", "configs"):
                top_map = doc.get(top_key) or {}
                if isinstance(top_map, dict):
                    for item_name, item_cfg in top_map.items():
                        if isinstance(item_cfg, dict) and item_cfg.get("file"):
                            msg = f"docker-compose.yml {top_key} '{item_name}' uses file-backed source."
                            if msg not in warnings:
                                warnings.append(msg)
            top_vols = doc.get("volumes") or {}
            if isinstance(top_vols, dict):
                for v_name, v_cfg in top_vols.items():
                    if isinstance(v_cfg, dict) and v_cfg.get("driver_opts"):
                        msg = f"docker-compose.yml volume '{v_name}' uses 'driver_opts:' (disallowed in deploy profile)."
                        if msg not in warnings:
                            warnings.append(msg)
            svcs = doc.get("services") or {}
            if isinstance(svcs, dict):
                for svc_name, cfg in svcs.items():
                    if not isinstance(cfg, dict):
                        continue
                    priv_val = cfg.get("privileged")
                    if priv_val is True or str(priv_val or "").strip().lower() in ("true", "1", "yes"):
                        msg = f"docker-compose.yml service '{svc_name}' enables 'privileged: true'."
                        if msg not in warnings:
                            warnings.append(msg)
                    for bad_key in ("cap_add", "devices", "device_cgroup_rules", "build", "extends", "security_opt", "env_file", "volumes_from"):
                        if cfg.get(bad_key):
                            msg = f"docker-compose.yml service '{svc_name}' uses '{bad_key}:' (disallowed in deploy profile)."
                            if msg not in warnings:
                                warnings.append(msg)
                    for ns_key in ("network_mode", "pid", "ipc", "userns_mode", "uts", "cgroup"):
                        ns_val = str(cfg.get(ns_key) or "").strip().lower()
                        if ns_val == "host" or ns_val.startswith("container:") or ns_val.startswith("service:"):
                            msg = f"docker-compose.yml service '{svc_name}' uses disallowed {ns_key}='{ns_val}'."
                            if msg not in warnings:
                                warnings.append(msg)
                    for vol in (cfg.get("volumes") or []):
                        src_path = ""
                        if isinstance(vol, dict):
                            src_path = str(vol.get("source") or "").strip()
                        elif isinstance(vol, str) and ":" in vol:
                            src_path = vol.split(":", 1)[0].strip()
                        if src_path:
                            if "$" in src_path:
                                msg = f"docker-compose.yml service '{svc_name}' volume source uses variable interpolation '{src_path}'."
                                if msg not in warnings:
                                    warnings.append(msg)
                            elif src_path.startswith("/") or src_path.startswith("~"):
                                msg = f"docker-compose.yml service '{svc_name}' uses disallowed absolute/home host bind mount '{src_path}'."
                                if msg not in warnings:
                                    warnings.append(msg)
                            elif "/var/run/docker.sock" in src_path:
                                msg = f"docker-compose.yml service '{svc_name}' mounts '/var/run/docker.sock'."
                                if msg not in warnings:
                                    warnings.append(msg)
                            elif src_path in (".", "./") or src_path.startswith(".") or ".." in Path(src_path).parts or "/" in src_path or src_path == "workspace" or os.path.lexists(str(p.parent.resolve(strict=False) / src_path)):
                                base_dir = p.parent.resolve(strict=False)
                                if _has_symlink_component(base_dir, src_path):
                                    msg = f"docker-compose.yml service '{svc_name}' volume '{src_path}' traverses a symlink."
                                    if msg not in warnings:
                                        warnings.append(msg)
                                    continue
                                resolved_src = (base_dir / src_path).resolve(strict=False)
                                ws_dir = (base_dir / "workspace").resolve(strict=False)
                                if resolved_src == base_dir:
                                    msg = f"docker-compose.yml service '{svc_name}' volume '{src_path}' mounts entire deploy workdir (exposes writable 'workspace/' and '.env')."
                                    if msg not in warnings:
                                        warnings.append(msg)
                                elif base_dir not in resolved_src.parents:
                                    msg = f"docker-compose.yml service '{svc_name}' volume '{src_path}' escapes deploy workdir."
                                    if msg not in warnings:
                                        warnings.append(msg)
                                elif resolved_src == ws_dir or ws_dir in resolved_src.parents:
                                    msg = f"docker-compose.yml service '{svc_name}' volume '{src_path}' mounts writable 'workspace/' or a subdirectory (risk of symlink/entrypoint bind-mount escape)."
                                    if msg not in warnings:
                                        warnings.append(msg)
    except ImportError:
        warnings.append(
            "PyYAML is required to structurally validate docker-compose.yml in deploy profile (install PyYAML / python3-yaml)."
        )
    except Exception as exc:
        warnings.append(f"Invalid YAML in docker-compose.yml (fail-closed): {exc}")
    return warnings


def list_os_sandbox_users(passwd_path: str = "/etc/passwd") -> List[str]:
    """Return all existing temporary OpsAirlock OS accounts matching ^(human|agent)-ops-."""
    found: List[str] = []
    try:
        with open(passwd_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                uname = line.split(":", 1)[0].strip()
                if uname.startswith("human-ops-") or uname.startswith("agent-ops-"):
                    found.append(uname)
    except OSError:
        pass
    return found


def teardown_sandbox_user(os_user: str, runner=None) -> List[List[str]]:
    """Lock temporary OS user, SIGKILL lingering processes, remove sudoers, and force-delete account + home."""
    import subprocess
    from .runtime import maybe_sudo
    run = runner or (lambda cmd: subprocess.run(maybe_sudo(cmd), text=True, check=False))
    raw_user = str(os_user or "").strip()
    if not TEMP_SANDBOX_USER_RE.fullmatch(raw_user):
        raise ValueError(
            f"Refusing to teardown non-sandbox Linux user {os_user!r}: must match ^(human|agent)-ops-[a-z0-9_-]{{1,20}}$."
        )
    safe_user = sanitize_os_username(raw_user)
    if runner is None:
        helper_path = _resolve_priv_helper()
        if helper_path:
            cmd = maybe_sudo(["sudo", "-n", helper_path, "teardown", safe_user])
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if res.returncode != 0:
                detail = (res.stderr or res.stdout or "").strip()
                raise RuntimeError(f"opsairlock-priv-helper teardown failed (rc={res.returncode}): {detail}")
            try:
                from .jobs import cleanup_jobs_dir
                cleanup_jobs_dir(safe_user)
            except Exception:
                pass
            return [cmd]
    cmds = [
        ["sudo", "usermod", "-L", safe_user],
        ["sudo", "pkill", "-9", "-u", safe_user],
        ["sudo", "rm", "-rf", f"/tmp/opsairlock-jobs-{safe_user}"],
        ["sudo", "crontab", "-r", "-u", safe_user],
        ["sudo", "rm", "-f", f"/etc/sudoers.d/opsairlock-{safe_user}"],
        ["sudo", "userdel", "-r", "-f", safe_user],
    ]
    for cmd in cmds:
        run(cmd)
    return cmds


def render_daemon_sudoers_whitelist(daemon_user: str) -> str:
    """Render a hardened least-privilege /etc/sudoers.d/opsairlock-daemon template.

    Security invariants (v0.5.7):
    - NEVER grants NOPASSWD: ALL.
    - NEVER grants direct tee/mv writes into /etc/sudoers.d/ (prevents root escalation).
    - NEVER grants ALL=(ALL,!root) (prevents lateral pivot to postgres/docker/admin users).
    - Restricts mcp_exec strictly to Runas_Alias %opsairlock-sandbox and delegates user
      provisioning/teardown to a root-owned helper script (0755 root:root).
    """
    clean_user = sanitize_os_username(daemon_user)
    return (
        f"# Hardened least-privilege sudoers for OpsAirlock daemon user '{clean_user}'\n"
        "# Security invariant: no arbitrary /etc/sudoers.d writes, no ALL,!root pivot.\n"
        f"Defaults:{clean_user} env_reset\n"
        "Runas_Alias OPSAIRLOCK_SANDBOX = %opsairlock-sandbox\n"
        "# Delegate useradd/usermod/userdel/sudoers-install to a root-owned 0755 helper:\n"
        f"{clean_user} ALL=(root) NOPASSWD: /usr/local/sbin/opsairlock-priv-helper\n"
        "# Allow remote mcp_exec ONLY as dedicated sandbox group members (never root or system users):\n"
        f"{clean_user} ALL=(OPSAIRLOCK_SANDBOX) NOPASSWD: /bin/bash --noprofile --norc -c *\n"
    )
