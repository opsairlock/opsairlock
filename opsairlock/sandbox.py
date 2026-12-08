"""OS-level least-privilege sandbox profiles (readonly, workspace, deploy)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional

VALID_PROFILES = ("readonly", "workspace", "deploy")
SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,48}$")


def sanitize_os_username(username: str) -> str:
    """Derive a POSIX-safe Linux username for temporary sandboxed accounts."""
    cleaned = re.sub(r"[^a-z0-9_-]", "", username.lower())
    return cleaned[:30] or "airlock-user"


def validate_workdir(workdir: str) -> str:
    """Validate that --workdir is an absolute, non-root directory path."""
    p = Path(workdir)
    if not p.is_absolute():
        raise ValueError(f"--workdir must be an absolute path, got: {workdir!r}")
    forbidden = {"/", "/etc", "/root", "/usr", "/bin", "/sbin", "/var", "/boot", "/proc", "/sys"}
    norm = str(p.resolve()) if p.exists() else str(p)
    if norm in forbidden:
        raise ValueError(f"Refusing to grant sandbox access to critical system path: {norm}")
    return norm


def render_sudoers_whitelist(
    os_user: str,
    workdir: str,
    service_unit: Optional[str] = None,
) -> str:
    """Render a narrow /etc/sudoers.d/ whitelist for 'deploy' profile.

    Hard security invariant: NEVER grants NOPASSWD: ALL and NEVER adds user to docker group.
    """
    compose_file = f"{workdir.rstrip('/')}/docker-compose.yml"
    allowed_cmds = [
        f"/usr/bin/docker compose -f {compose_file} up -d",
        f"/usr/bin/docker compose -f {compose_file} restart",
        f"/usr/bin/docker compose -f {compose_file} ps",
        f"/usr/bin/docker compose -f {compose_file} logs *",
    ]
    if service_unit:
        if not SAFE_NAME_RE.match(service_unit):
            raise ValueError(f"Invalid systemd service unit name: {service_unit!r}")
        allowed_cmds.append(f"/usr/bin/systemctl restart {service_unit}")
        allowed_cmds.append(f"/usr/bin/systemctl status {service_unit}")

    joined = ", \\\n    ".join(allowed_cmds)
    return (
        f"# Managed by OpsAirlock — narrow deploy whitelist for {os_user}\n"
        f"# Security invariant: no docker group, no root shell, no arbitrary commands.\n"
        f"{os_user} ALL=(root) NOPASSWD: \\\n    {joined}\n"
    )


def build_sandbox_plan(
    profile: str,
    username: str,
    workdir: Optional[str] = None,
    service_unit: Optional[str] = None,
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
        # Non-root user with zero sudo and optional read-only journal/log group
        commands.append(["sudo", "useradd", "-m", "-s", "/bin/bash", os_user])
        commands.append(["sudo", "usermod", "-aG", "adm", os_user])
    elif profile in ("workspace", "deploy"):
        if not workdir:
            raise ValueError(f"Profile '{profile}' requires --workdir <absolute_path>.")
        resolved_workdir = validate_workdir(workdir)
        commands.append(["sudo", "useradd", "-m", "-s", "/bin/bash", os_user])
        commands.append(["sudo", "mkdir", "-p", resolved_workdir])
        commands.append(["sudo", "chown", "-R", f"{os_user}:{os_user}", resolved_workdir])
        commands.append(["sudo", "chmod", "750", resolved_workdir])

        if profile == "deploy":
            sudoers_path = f"/etc/sudoers.d/opsairlock-{os_user}"
            sudoers_content = render_sudoers_whitelist(
                os_user=os_user,
                workdir=resolved_workdir,
                service_unit=service_unit,
            )

    return {
        "profile": profile,
        "os_user": os_user,
        "workdir": resolved_workdir,
        "service_unit": service_unit,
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

    for cmd in plan["commands"]:  # type: ignore[index]
        run(cmd)
        executed.append(cmd)

    sudoers_path = plan.get("sudoers_path")
    sudoers_content = plan.get("sudoers_content")
    if sudoers_path and sudoers_content:
        write_cmd = ["sudo", "tee", str(sudoers_path)]
        run(write_cmd, input_text=str(sudoers_content))
        executed.append(write_cmd)
        chmod_cmd = ["sudo", "chmod", "0440", str(sudoers_path)]
        run(chmod_cmd)
        executed.append(chmod_cmd)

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
    safe_user = sanitize_os_username(os_user)
    cmds = [
        ["sudo", "usermod", "-L", safe_user],
        ["sudo", "pkill", "-9", "-u", safe_user],
        ["sudo", "rm", "-f", f"/etc/sudoers.d/opsairlock-{safe_user}"],
        ["sudo", "userdel", "-r", "-f", safe_user],
    ]
    for cmd in cmds:
        run(cmd)
    return cmds
