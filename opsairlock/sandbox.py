"""OS-level least-privilege sandbox profiles (readonly, workspace, deploy)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional

VALID_PROFILES = ("readonly", "workspace", "deploy")
SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,48}$")
SAFE_WORKDIR_RE = re.compile(r"^/[a-zA-Z0-9._/-]{1,200}$")
TEMP_SANDBOX_USER_RE = re.compile(r"^(human|agent)-ops-[a-z0-9_-]{1,20}$")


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

    if profile == "readonly":
        # Non-root user with zero sudo; adm group is strictly opt-in (allow_logs=True)
        commands.append(["sudo", "useradd", "-m", "-s", "/bin/bash", os_user])
        if allow_logs:
            commands.append(["sudo", "usermod", "-aG", "adm", os_user])
    elif profile == "workspace":
        if not workdir:
            raise ValueError(f"Profile '{profile}' requires --workdir <absolute_path>.")
        resolved_workdir = validate_workdir(workdir)
        commands.append(["sudo", "useradd", "-m", "-s", "/bin/bash", os_user])
        commands.append(["sudo", "mkdir", "-p", resolved_workdir])
        commands.append(["sudo", "chown", "-R", f"{os_user}:{os_user}", resolved_workdir])
        commands.append(["sudo", "chmod", "750", resolved_workdir])
    elif profile == "deploy":
        if not workdir:
            raise ValueError(f"Profile '{profile}' requires --workdir <absolute_path>.")
        resolved_workdir = validate_workdir(workdir)
        # Security invariant: root MUST own resolved_workdir & docker-compose.yml so the
        # sandboxed user can NEVER rewrite/replace docker-compose.yml and escalate via sudo docker compose.
        writable_sub = f"{resolved_workdir.rstrip('/')}/workspace"
        compose_path = f"{resolved_workdir.rstrip('/')}/docker-compose.yml"
        commands.append(["sudo", "useradd", "-m", "-s", "/bin/bash", os_user])
        commands.append(["sudo", "mkdir", "-p", resolved_workdir, writable_sub])
        commands.append(["sudo", "chown", "root:root", resolved_workdir])
        commands.append(["sudo", "chmod", "755", resolved_workdir])
        commands.append(["sudo", "chown", "root:root", compose_path])
        commands.append(["sudo", "chmod", "644", compose_path])
        env_path = f"{resolved_workdir.rstrip('/')}/.env"
        commands.append(["sudo", "chown", "root:root", env_path])
        commands.append(["sudo", "chmod", "600", env_path])
        commands.append(["sudo", "chown", "-R", f"{os_user}:{os_user}", writable_sub])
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
        "expire_date": safe_expire,
        "commands": commands,
        "sudoers_path": sudoers_path,
        "sudoers_content": sudoers_content,
        "docker_group_granted": False,
    }


def apply_sandbox_plan(
    plan: Dict[str, object],
    bastion_pubkey: Optional[str] = None,
    runner=None,
) -> List[List[str]]:
    """Apply OS sandbox user, workdir, narrow sudoers.d whitelist, and bastion SSH key."""
    import subprocess
    run = runner or (lambda cmd, input_text=None: subprocess.run(cmd, input=input_text, text=True, check=False))
    executed: List[List[str]] = []

    is_deploy = plan.get("profile") == "deploy"
    os_user_name = str(plan.get("os_user", ""))
    for cmd in plan["commands"]:  # type: ignore[index]
        res = run(cmd)
        executed.append(cmd)
        rc = getattr(res, "returncode", 0) if res is not None else 0
        if cmd[:2] == ["sudo", "useradd"] and rc not in (0, 9):
            raise RuntimeError(f"useradd failed with exit code {rc} for {os_user_name}")
        if is_deploy and cmd[:2] in (["sudo", "chown"], ["sudo", "chmod"]) and rc != 0:
            target_arg = cmd[-1] if cmd else ""
            if not str(target_arg).endswith("/.env"):
                if TEMP_SANDBOX_USER_RE.fullmatch(sanitize_os_username(os_user_name)):
                    teardown_sandbox_user(os_user_name, runner=run)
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
            run(["sudo", "rm", "-f", stage_path])
            raise RuntimeError(f"visudo syntax validation failed for {sudoers_path}")
        chmod_cmd = ["sudo", "chmod", "0440", stage_path]
        run(chmod_cmd)
        executed.append(chmod_cmd)
        mv_cmd = ["sudo", "mv", stage_path, str(sudoers_path)]
        run(mv_cmd)
        executed.append(mv_cmd)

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
    if not p.is_file():
        return warnings
    try:
        text = p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return warnings
    if re.search(r"(?:^|[{\s,])privileged\s*:\s*true\b", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml sets 'privileged: true' (grants container near-root host access).")
    if re.search(r"""(?:^|[{\s,])network_mode\s*:\s*["']?host["']?\b""", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml uses 'network_mode: host'.")
    if re.search(r"""^\s*pid\s*:\s*["']?host["']?\b""", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml uses 'pid: host' (allows container to inspect/signal host processes).")
    if re.search(r"""^\s*ipc\s*:\s*["']?host["']?\b""", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml uses 'ipc: host'.")
    if re.search(r"^\s*cap_add\s*:", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml sets 'cap_add:' (elevated Linux capabilities).")
    if re.search(r"^\s*devices\s*:", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml exposes host 'devices:' to container.")
    if re.search(r"/var/run/docker\.sock", text):
        warnings.append("docker-compose.yml mounts /var/run/docker.sock (equivalent to host root).")
    if re.search(r"^\s*build\s*:", text, re.MULTILINE):
        warnings.append("docker-compose.yml uses 'build:' (disallowed in deploy profile to prevent build-context escape).")
    if re.search(r"^\s*include\s*:", text, re.MULTILINE):
        warnings.append("docker-compose.yml uses 'include:' (external compose files cannot be audited safely).")
    if re.search(r"^\s*extends\s*:", text, re.MULTILINE):
        warnings.append("docker-compose.yml uses 'extends:' (external compose inheritance cannot be audited safely).")
    if re.search(r"^\s*security_opt\s*:", text, re.MULTILINE):
        warnings.append("docker-compose.yml sets 'security_opt:' (may weaken AppArmor/seccomp confinement).")
    if re.search(r"^\s*env_file\s*:", text, re.MULTILINE) and "workspace" in text:
        warnings.append("docker-compose.yml references 'env_file:' alongside writable 'workspace'.")
    if re.search(r"""(?:^|[{\s,])(?:userns_mode|uts|cgroup)\s*:\s*["']?host["']?\b""", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml shares a host kernel namespace (userns_mode/uts/cgroup: host).")
    if re.search(r"^\s*volumes_from\s*:", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml uses 'volumes_from:' (cannot safely audit inherited container mounts).")
    if re.search(r"""(?:^|\s|['"-])(?:/|/(?:etc|root|var|proc|sys|dev|usr|home|boot|opt))(?:/[^\s:'"]*)?\s*:""", text, re.MULTILINE):
        warnings.append("docker-compose.yml mounts a sensitive host system directory.")
    # Long-syntax bind mount detection (e.g. type: bind + source: /etc)
    if re.search(r"""^\s*source\s*:\s*["']?(?:/|/(?:etc|root|var|proc|sys|dev|usr|home|boot|opt))(?:/[^\s'"]*)?["']?\s*$""", text, re.MULTILINE):
        warnings.append("docker-compose.yml uses long-syntax bind mount of a sensitive host system directory.")
    if re.search(r"""(?:^|\s|['"-])\.\./[^\s:'"]*\s*:""", text, re.MULTILINE) or re.search(r"""^\s*source\s*:\s*["']?[^\n]*\.\./""", text, re.MULTILINE):
        warnings.append("docker-compose.yml volume source uses relative parent traversal ('..').")
    if re.search(r"""^\s*(?:-\s+["']?[^\n:]*\$\{[^\n]*:|source\s*:\s*["']?[^\n]*\$\{)""", text, re.MULTILINE):
        warnings.append("docker-compose.yml volume source uses variable interpolation ('${...}').")
    if re.search(r"^\s*(?:secrets|configs)\s*:", text, re.MULTILINE | re.IGNORECASE) and re.search(r"^\s*file\s*:", text, re.MULTILINE | re.IGNORECASE):
        warnings.append("docker-compose.yml defines file-backed 'secrets:' or 'configs:' (may expose host files).")
    # Optional PyYAML deep structural pass if PyYAML is installed on host
    try:
        import yaml  # type: ignore[import-not-found]
        doc = yaml.safe_load(text)
        if isinstance(doc, dict):
            svcs = doc.get("services") or {}
            if isinstance(svcs, dict):
                sens_roots = ("/", "/etc", "/root", "/var", "/proc", "/sys", "/dev", "/usr", "/home", "/boot", "/opt")
                for svc_name, cfg in svcs.items():
                    if not isinstance(cfg, dict):
                        continue
                    for vol in (cfg.get("volumes") or []):
                        src_path = ""
                        if isinstance(vol, dict):
                            src_path = str(vol.get("source") or "").strip()
                        elif isinstance(vol, str) and ":" in vol:
                            src_path = vol.split(":", 1)[0].strip()
                        if src_path:
                            if "${" in src_path:
                                msg = f"docker-compose.yml service '{svc_name}' volume source uses variable interpolation '{src_path}'."
                                if msg not in warnings:
                                    warnings.append(msg)
                            elif src_path.startswith(".") or ".." in Path(src_path).parts:
                                base_dir = p.parent.resolve(strict=False)
                                resolved_src = (base_dir / src_path).resolve(strict=False)
                                if resolved_src != base_dir and base_dir not in resolved_src.parents:
                                    msg = f"docker-compose.yml service '{svc_name}' volume '{src_path}' escapes deploy workdir."
                                    if msg not in warnings:
                                        warnings.append(msg)
                            elif any(src_path == r or (r != "/" and src_path.startswith(r + "/")) for r in sens_roots):
                                msg = f"docker-compose.yml service '{svc_name}' mounts sensitive host path '{src_path}'."
                                if msg not in warnings:
                                    warnings.append(msg)
    except Exception:
        pass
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
    run = runner or (lambda cmd: subprocess.run(cmd, text=True, check=False))
    raw_user = str(os_user or "").strip()
    if not TEMP_SANDBOX_USER_RE.fullmatch(raw_user):
        raise ValueError(
            f"Refusing to teardown non-sandbox Linux user {os_user!r}: must match ^(human|agent)-ops-[a-z0-9_-]{{1,20}}$."
        )
    safe_user = sanitize_os_username(raw_user)
    cmds = [
        ["sudo", "usermod", "-L", safe_user],
        ["sudo", "pkill", "-9", "-u", safe_user],
        ["sudo", "crontab", "-r", "-u", safe_user],
        ["sudo", "rm", "-f", f"/etc/sudoers.d/opsairlock-{safe_user}"],
        ["sudo", "userdel", "-r", "-f", safe_user],
    ]
    for cmd in cmds:
        run(cmd)
    return cmds
