#!/usr/bin/python3 -I
"""Root-owned least-privilege helper for OpsAirlock sandbox provisioning & teardown.

Security invariants:
- Runs in Python isolated mode (-I): ignores PYTHONPATH, user site-packages, and CWD.
- Zero external dependencies; never imports from user-writable directories.
- Accepts ONLY two subcommands: `provision` (JSON on stdin) and `teardown <username>`.
- Operates EXCLUSIVELY on temporary sandbox accounts matching ^(human|agent)-ops-[a-z0-9_-]{1,20}$.
- Generates narrow sudoers rules internally (never accepts raw sudoers text or arbitrary commands).
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

SANDBOX_GROUP = "opsairlock-sandbox"
WORKSPACE_STATE_DIR = "/var/lib/opsairlock/workspaces"
VALID_PROFILES = ("readonly", "workspace", "deploy")
SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,48}$")
SAFE_WORKDIR_RE = re.compile(r"^/[a-zA-Z0-9._/-]{1,200}$")
TEMP_SANDBOX_USER_RE = re.compile(r"^(human|agent)-ops-[a-z0-9_-]{1,20}$")
EXPIRE_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MAX_STDIN_BYTES = 16384


def _validate_sandbox_user(raw_user: Any) -> str:
    user = str(raw_user or "").strip()
    if not TEMP_SANDBOX_USER_RE.fullmatch(user):
        raise ValueError(
            f"Refusing non-sandbox user {user!r}: must match ^(human|agent)-ops-[a-z0-9_-]{{1,20}}$."
        )
    return user


def _validate_workdir(workdir: Any) -> str:
    raw = str(workdir or "").strip()
    if not SAFE_WORKDIR_RE.fullmatch(raw):
        raise ValueError(f"Unsafe --workdir value: {raw!r}")
    p = Path(raw)
    if not p.is_absolute() or ".." in p.parts:
        raise ValueError(f"--workdir must be a normalized absolute path without '..': {raw!r}")
    try:
        norm = str(p.resolve(strict=False))
    except OSError:
        norm = os.path.normpath(raw)
    if not SAFE_WORKDIR_RE.fullmatch(norm):
        raise ValueError(f"Resolved --workdir contains disallowed characters: {norm!r}")

    forbidden_exact = {"/", "/var", "/home", "/opt", "/srv"}
    forbidden_prefixes = (
        "/etc", "/root", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys", "/dev",
        "/lib", "/lib64", "/run", "/var/spool", "/var/lib", "/var/log", "/var/run",
        "/tmp", "/var/tmp", "/dev/shm", "/opt/opsairlock",
    )
    if norm in forbidden_exact or any(norm == pref or norm.startswith(pref + "/") for pref in forbidden_prefixes):
        raise ValueError(f"Refusing to grant sandbox access to critical system path: {norm}")
    parts = Path(norm).parts
    if ".ssh" in parts or ".opsairlock" in parts or ".gnupg" in parts:
        raise ValueError(f"Refusing to grant sandbox access to sensitive directory: {norm}")
    if len(parts) >= 3 and parts[1] == "home":
        if len(parts) == 3:
            raise ValueError(f"Refusing to grant sandbox access to user home root: {norm}")
        if any(part.startswith(".") for part in parts[3:]):
            raise ValueError(f"Refusing to grant sandbox access to hidden home directory: {norm}")
    return norm




def _validate_ancestors_no_symlink(
    wd: Path,
    *,
    label: str = "workdir",
    require_root_ownership: bool = False,
    ignore_missing: bool = False,
) -> None:
    """Check every existing ancestor component for symlinks (and optional root-only ownership)."""
    cur = Path("/")
    for part in wd.parts[1:-1]:
        cur = cur / part
        if not os.path.lexists(str(cur)):
            if ignore_missing:
                continue
            raise ValueError(f"{label} ancestor does not exist: {cur}")
        st_anc = os.lstat(str(cur))
        if stat.S_ISLNK(st_anc.st_mode):
            raise ValueError(f"Refusing {label} with symlink ancestor: {cur}")
        if require_root_ownership:
            if st_anc.st_uid != 0:
                raise ValueError(f"Refusing {label} under non-root-owned ancestor {cur} (uid={st_anc.st_uid})")
            if st_anc.st_mode & 0o022:
                raise ValueError(f"Refusing {label} under group/world-writable ancestor: {cur}")


def _validate_deploy_workdir_and_compose(
    workdir: str,
    require_root_ownership: Optional[bool] = None,
    verify_locked: bool = False,
) -> None:
    """Enforce fail-closed symlink, ancestor root-ownership & docker-compose.yml checks inside root boundary."""
    enforce_root = (os.geteuid() == 0) if require_root_ownership is None else bool(require_root_ownership)
    wd = Path(workdir)
    if wd.is_symlink():
        raise ValueError(f"Refusing deploy workdir symlink: {workdir}")
    if not wd.is_dir():
        raise ValueError(f"Deploy workdir does not exist or is not a directory: {workdir}")

    _validate_ancestors_no_symlink(wd, label="deploy workdir", require_root_ownership=enforce_root, ignore_missing=False)

    compose_path = wd / "docker-compose.yml"
    env_path = wd / ".env"
    writable_sub = wd / "workspace"

    for label, target in (("docker-compose.yml", compose_path), (".env", env_path), ("workspace", writable_sub)):
        if os.path.lexists(str(target)) and os.path.islink(str(target)):
            raise ValueError(f"Refusing symlink for {label} in deploy workdir: {target}")

    if not os.path.lexists(str(compose_path)):
        raise ValueError(f"docker-compose.yml not found in deploy workdir (fail-closed): {compose_path}")

    wd_real = wd.resolve(strict=True)
    compose_real = compose_path.resolve(strict=True)
    if compose_real.parent != wd_real:
        raise ValueError(f"docker-compose.yml resolves outside deploy workdir: {compose_real}")
    if os.path.lexists(str(writable_sub)):
        ws_real = writable_sub.resolve(strict=True)
        if ws_real.parent != wd_real or ws_real.name != "workspace":
            raise ValueError(f"workspace resolves outside deploy workdir: {ws_real}")

    if enforce_root and verify_locked:
        st_wd = os.lstat(str(wd_real))
        if st_wd.st_uid != 0 or (st_wd.st_mode & 0o022):
            raise ValueError(f"Deploy workdir is not locked to root: {wd_real}")

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(compose_path), open_flags)
    except OSError as exc:
        raise ValueError(f"Cannot safely open docker-compose.yml (O_NOFOLLOW): {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("docker-compose.yml must be a regular file.")
        if enforce_root and verify_locked and (st.st_uid != 0 or (st.st_mode & 0o022)):
            raise ValueError("docker-compose.yml is not locked to root (TOCTOU check failed).")
        if st.st_size > 262144:
            raise ValueError("docker-compose.yml exceeds maximum allowed size (256 KiB; fail-closed).")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 262145 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > 262144:
                raise ValueError("docker-compose.yml exceeds maximum allowed size (256 KiB; fail-closed).")
        raw_bytes = b"".join(chunks)
    finally:
        os.close(fd)

    text = raw_bytes.decode("utf-8", errors="ignore")
    risks: List[str] = []
    checks = [
        (r"""(?:^|[{\s,])["']?privileged["']?\s*:\s*["']?(?:true|1|yes)["']?\b""", re.MULTILINE | re.IGNORECASE, "privileged: true"),
        (r"""(?:^|[{\s,])["']?network_mode["']?\s*:\s*["']?host["']?\b""", re.MULTILINE | re.IGNORECASE, "network_mode: host"),
        (r"""(?:^|[{\s,])["']?pid["']?\s*:\s*["']?host["']?\b""", re.MULTILINE | re.IGNORECASE, "pid: host"),
        (r"""(?:^|[{\s,])["']?ipc["']?\s*:\s*["']?host["']?\b""", re.MULTILINE | re.IGNORECASE, "ipc: host"),
        (r"""(?:^|[{\s,])["']?cap_add["']?\s*:""", re.MULTILINE | re.IGNORECASE, "cap_add:"),
        (r"""(?:^|[{\s,])["']?devices["']?\s*:""", re.MULTILINE | re.IGNORECASE, "devices:"),
        (r"""(?:^|[{\s,])["']?device_cgroup_rules["']?\s*:""", re.MULTILINE | re.IGNORECASE, "device_cgroup_rules:"),
        (r"/var/run/docker\.sock", 0, "/var/run/docker.sock"),
        (r"""(?:^|[{\s,])["']?build["']?\s*:""", re.MULTILINE | re.IGNORECASE, "build:"),
        (r"""(?:^|[{\s,])["']?include["']?\s*:""", re.MULTILINE | re.IGNORECASE, "include:"),
        (r"""(?:^|[{\s,])["']?extends["']?\s*:""", re.MULTILINE | re.IGNORECASE, "extends:"),
        (r"""(?:^|[{\s,])["']?security_opt["']?\s*:""", re.MULTILINE | re.IGNORECASE, "security_opt:"),
        (r"""(?:^|[{\s,])["']?env_file["']?\s*:""", re.MULTILINE | re.IGNORECASE, "env_file:"),
        (r"""(?:^|[{\s,])["']?(?:network_mode|pid|ipc|cgroup)["']?\s*:\s*["']?(?:container|service):""", re.MULTILINE | re.IGNORECASE, "shared container/service namespace"),
        (r"""(?:^|[{\s,])["']?(?:userns_mode|uts|cgroup)["']?\s*:\s*["']?host["']?\b""", re.MULTILINE | re.IGNORECASE, "host kernel namespace"),
        (r"""(?:^|[{\s,])["']?volumes_from["']?\s*:""", re.MULTILINE | re.IGNORECASE, "volumes_from:"),
        (r"""(?:^\s*-\s*["']?|[\s\[,]["'])(?:/[^\s:'",}]*|~(?:/[^\s:'",}]*)?)\s*:""", re.MULTILINE, "absolute/home host bind mount"),
        (r"""(?:^|[{\s,])["']?source["']?\s*:\s*["']?(?:/|~)[^\s'",}]*["']?(?:\s*[,}]|\s*$)""", re.MULTILINE, "long-syntax absolute/home host bind mount"),
        (r"""(?:^|\s|['"-])\.\./[^\s:'",}]*\s*:""", re.MULTILINE, "relative parent traversal '..'"),
        (r"""(?:^|[{\s,])["']?source["']?\s*:\s*["']?[^\n,}]*\.\./""", re.MULTILINE, "long-syntax parent traversal '..'"),
        (r"""(?:^\s*-\s+["']?[^\n:]*\$[A-Za-z_{][^\n]*:|(?:^|[{\s,])["']?source["']?\s*:\s*["']?[^\n,}]*\$[A-Za-z_{])""", re.MULTILINE, "volume variable interpolation '$VAR/${...}'"),
        (r"""(?:^|\s|['"-])(?:\./)?workspace(?:/[^\s:'",}]*)?\s*:""", re.MULTILINE, "writable workspace/ mount"),
        (r"""(?:^|[{\s,])["']?source["']?\s*:\s*['"]?(?:\./)?workspace(?:/[^\s'",}]*)?['"]?(?:\s*[,}]|\s*$)""", re.MULTILINE, "long-syntax writable workspace/ mount"),
        (r"""(?:^|\s|['"-])\./?\s*:""", re.MULTILINE, "whole-workdir bind mount ('.' / './' exposes workspace/ and .env)"),
        (r"""(?:^|[{\s,])["']?source["']?\s*:\s*['"]?\./?['"]?(?:\s*[,}]|\s*$)""", re.MULTILINE, "long-syntax whole-workdir bind mount ('.' / './')"),
        (r"""(?:^|[{\s,])["']?driver_opts["']?\s*:""", re.MULTILINE | re.IGNORECASE, "top-level volume driver_opts (potential arbitrary host bind mount)"),
    ]
    for pat, flags, label in checks:
        if re.search(pat, text, flags):
            risks.append(label)
    if re.search(r"""(?:^|[{\s,])["']?(?:secrets|configs)["']?\s*:""", text, re.MULTILINE | re.IGNORECASE) and re.search(r"""(?:^|[{\s,])["']?file["']?\s*:""", text, re.MULTILINE | re.IGNORECASE):
        risks.append("file-backed secrets/configs")

    def _has_symlink_component(base_dir: Path, rel_path: str) -> bool:
        cur = base_dir
        for part in Path(rel_path).parts:
            if part in ("", "."):
                continue
            cur = cur / part
            if os.path.islink(str(cur)):
                return True
        return False

    # Structural YAML verification inside root privilege boundary (when PyYAML is available)
    try:
        import yaml  # type: ignore[import-not-found]
        try:
            doc = yaml.safe_load(text)
        except Exception as exc:
            raise ValueError(f"Invalid YAML in docker-compose.yml (fail-closed): {exc}") from exc
        if isinstance(doc, dict):
            if doc.get("include"):
                risks.append("top-level include:")
            for top_key in ("secrets", "configs"):
                top_map = doc.get(top_key) or {}
                if isinstance(top_map, dict):
                    for item_name, item_cfg in top_map.items():
                        if isinstance(item_cfg, dict) and item_cfg.get("file"):
                            risks.append(f"{top_key} '{item_name}' uses file:")
            top_vols = doc.get("volumes") or {}
            if isinstance(top_vols, dict):
                for v_name, v_cfg in top_vols.items():
                    if isinstance(v_cfg, dict) and v_cfg.get("driver_opts"):
                        risks.append(f"volume '{v_name}' uses driver_opts")
            svcs = doc.get("services") or {}
            if isinstance(svcs, dict):
                ws_dir = (wd_real / "workspace").resolve(strict=False)
                env_real = (wd_real / ".env").resolve(strict=False)
                for svc_name, cfg in svcs.items():
                    if not isinstance(cfg, dict):
                        continue
                    priv_val = cfg.get("privileged")
                    if priv_val is True or str(priv_val or "").strip().lower() in ("true", "1", "yes"):
                        risks.append(f"service '{svc_name}' enables privileged mode")
                    for ns_key in ("network_mode", "pid", "ipc", "userns_mode", "uts", "cgroup"):
                        ns_val = str(cfg.get(ns_key) or "").strip().lower()
                        if ns_val == "host" or ns_val.startswith(("container:", "service:")):
                            risks.append(f"service '{svc_name}' uses disallowed {ns_key}='{ns_val}'")
                    for bad_key in ("cap_add", "devices", "device_cgroup_rules", "build", "extends", "security_opt", "env_file", "volumes_from"):
                        if cfg.get(bad_key):
                            risks.append(f"service '{svc_name}' uses disallowed '{bad_key}'")
                    for vol in (cfg.get("volumes") or []):
                        src_path = ""
                        if isinstance(vol, dict):
                            src_path = str(vol.get("source") or "").strip()
                        elif isinstance(vol, str) and ":" in vol:
                            src_path = vol.split(":", 1)[0].strip()
                        if not src_path:
                            continue
                        if "/var/run/docker.sock" in src_path:
                            risks.append(f"service '{svc_name}' mounts docker.sock")
                        elif "$" in src_path:
                            risks.append(f"service '{svc_name}' volume uses variable interpolation '{src_path}'")
                        elif src_path.startswith("/") or src_path.startswith("~"):
                            risks.append(f"service '{svc_name}' uses disallowed absolute/home host bind mount '{src_path}'")
                        elif src_path in (".", "./") or src_path.startswith(".") or ".." in Path(src_path).parts or "/" in src_path or src_path == "workspace" or os.path.lexists(str(wd_real / src_path)):
                            if _has_symlink_component(wd_real, src_path):
                                risks.append(f"service '{svc_name}' volume '{src_path}' traverses a symlink")
                                continue
                            resolved_src = (wd_real / src_path).resolve(strict=False)
                            if resolved_src == wd_real:
                                risks.append(f"service '{svc_name}' volume '{src_path}' mounts entire deploy workdir (exposes workspace/ and .env)")
                            elif wd_real not in resolved_src.parents:
                                risks.append(f"service '{svc_name}' volume '{src_path}' escapes deploy workdir")
                            elif resolved_src == ws_dir or ws_dir in resolved_src.parents:
                                risks.append(f"service '{svc_name}' volume '{src_path}' mounts writable workspace/")
                            elif resolved_src == env_real:
                                risks.append(f"service '{svc_name}' volume '{src_path}' mounts .env")
    except ImportError as exc:
        raise ValueError(
            "PyYAML is required by opsairlock-priv-helper for deploy docker-compose.yml structural validation "
            "(install system package 'python3-yaml', e.g. 'sudo apt-get install -y python3-yaml')."
        ) from exc
    if risks:
        raise ValueError(f"Unsafe docker-compose.yml rejected by priv-helper: {', '.join(risks)}")


def _render_deploy_sudoers(os_user: str, safe_workdir: str, service_unit: Optional[str]) -> str:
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
        if not SAFE_NAME_RE.fullmatch(service_unit):
            raise ValueError(f"Invalid systemd service unit name: {service_unit!r}")
        svc_cmds = [
            f"/usr/bin/systemctl restart {service_unit}",
            f"/usr/bin/systemctl --no-pager status {service_unit}",
        ]
        svc_joined = ", \\\n    ".join(svc_cmds)
        lines.append(f"{os_user} ALL=(root) NOPASSWD: NOEXEC: \\\n    {svc_joined}")
    return "\n".join(lines) + "\n"


def _default_runner(cmd: List[str], input_text: Optional[str] = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, input=input_text, text=True, check=False)


def _resolve_setfacl_bin(require_on_disk: bool = False) -> str:
    for cand in ("/usr/bin/setfacl", "/bin/setfacl"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    if require_on_disk:
        raise RuntimeError(
            "Workspace profile requires 'setfacl' (install package 'acl', e.g. 'sudo apt-get install -y acl') "
            "to grant non-destructive access without overwriting host directory ownership."
        )
    return "/usr/bin/setfacl"


def _workspace_state_path(os_user: str) -> str:
    # Security invariant: never honor env overrides when executing as root (euid == 0)
    if os.geteuid() == 0:
        base = WORKSPACE_STATE_DIR
    else:
        base = os.environ.get("OPSAIRLOCK_WORKSPACE_STATE_DIR", WORKSPACE_STATE_DIR).strip() or WORKSPACE_STATE_DIR
    return os.path.join(base, f"{os_user}.path")


def _record_workspace_path(os_user: str, workdir: str) -> None:
    path = _workspace_state_path(os_user)
    parent = os.path.dirname(path)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, (workdir + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def _read_recorded_workspace_path(os_user: str) -> Optional[str]:
    path = _workspace_state_path(os_user)
    if not os.path.isfile(path) or os.path.islink(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = fh.read().strip()
    except OSError:
        raw = ""
    if not raw:
        return None
    try:
        wd = _validate_workdir(raw)
    except ValueError:
        return None
    if os.path.lexists(wd) and os.path.islink(wd):
        return None
    return wd


def _remove_recorded_workspace_path(os_user: str) -> None:
    path = _workspace_state_path(os_user)
    try:
        if os.path.lexists(path) and not os.path.islink(path):
            os.unlink(path)
    except OSError:
        pass


def handle_teardown(
    raw_user: str,
    runner: Optional[Callable[..., Any]] = None,
) -> List[List[str]]:
    os_user = _validate_sandbox_user(raw_user)
    run = runner or _default_runner
    cmds: List[List[str]] = [
        ["/usr/sbin/usermod", "-L", os_user],
        ["/usr/bin/pkill", "-9", "-u", os_user],
        ["/usr/bin/crontab", "-r", "-u", os_user],
        ["/bin/rm", "-f", f"/etc/sudoers.d/opsairlock-{os_user}"],
    ]
    recorded_wd = _read_recorded_workspace_path(os_user)
    if recorded_wd and runner is None:
        user_exists = True
        try:
            import pwd
            pwd.getpwnam(os_user)
        except KeyError:
            user_exists = False
        if not os.path.isdir(recorded_wd) or not user_exists:
            _remove_recorded_workspace_path(os_user)
            recorded_wd = None
    setfacl_cmds: List[List[str]] = []
    if recorded_wd:
        setfacl_bin = _resolve_setfacl_bin(require_on_disk=False)
        setfacl_cmds = [
            [setfacl_bin, "-R", "-P", "-x", f"u:{os_user}", recorded_wd],
            [setfacl_bin, "-R", "-P", "-d", "-x", f"u:{os_user}", recorded_wd],
        ]
        cmds.extend(setfacl_cmds)

    errors: List[str] = []
    setfacl_ok = True
    for cmd in cmds:
        res = run(cmd)
        rc = getattr(res, "returncode", 0) if res is not None else 0
        if cmd in setfacl_cmds and rc != 0:
            setfacl_ok = False
            errors.append(f"{cmd[0]} failed with rc={rc}")
    # Only delete the OS user after setfacl succeeds so a transient setfacl failure never deadlocks retries
    if setfacl_ok:
        userdel_cmd = ["/usr/sbin/userdel", "-r", "-f", os_user]
        cmds.append(userdel_cmd)
        res = run(userdel_cmd)
        rc = getattr(res, "returncode", 0) if res is not None else 0
        if rc not in (0, 6):
            errors.append(f"userdel failed with rc={rc} for {os_user}")
        if recorded_wd:
            _remove_recorded_workspace_path(os_user)
    if errors:
        raise RuntimeError(f"Teardown failed for {os_user}: {'; '.join(errors)}")
    return cmds


def handle_provision(
    payload: Dict[str, Any],
    runner: Optional[Callable[..., Any]] = None,
) -> List[List[str]]:
    os_user = _validate_sandbox_user(payload.get("username"))
    profile = str(payload.get("profile") or "").strip().lower()
    if profile not in VALID_PROFILES:
        raise ValueError(f"Invalid sandbox profile: {profile!r}")

    allow_logs = bool(payload.get("allow_logs", False))
    service_unit_raw = payload.get("service_unit")
    service_unit = str(service_unit_raw).strip() if service_unit_raw else None
    if service_unit and not SAFE_NAME_RE.fullmatch(service_unit):
        raise ValueError(f"Invalid systemd service unit name: {service_unit!r}")

    expire_raw = payload.get("expire_date")
    expire_date: Optional[str] = None
    if expire_raw:
        cand = str(expire_raw).strip()
        if not EXPIRE_DATE_RE.fullmatch(cand):
            raise ValueError(f"Invalid expire_date format (expected YYYY-MM-DD): {cand!r}")
        expire_date = cand

    bastion_pubkey_raw = payload.get("bastion_pubkey")
    bastion_pubkey: Optional[str] = None
    if bastion_pubkey_raw:
        pk = str(bastion_pubkey_raw).strip()
        if not pk.startswith("ssh-") or "\n" in pk or "\r" in pk or len(pk) > 2048:
            raise ValueError("Invalid bastion SSH public key.")
        bastion_pubkey = pk

    workdir: Optional[str] = None
    if profile in ("workspace", "deploy"):
        workdir = _validate_workdir(payload.get("workdir"))
        if os.path.lexists(workdir) and os.path.islink(workdir):
            raise ValueError(f"Refusing symlink workdir: {workdir}")
        if profile == "workspace":
            _validate_ancestors_no_symlink(Path(workdir), label="workspace workdir", require_root_ownership=False, ignore_missing=True)
        if profile == "deploy":
            _validate_deploy_workdir_and_compose(
                workdir,
                require_root_ownership=(runner is None and os.geteuid() == 0),
                verify_locked=False,
            )

    run = runner or _default_runner
    executed: List[List[str]] = []

    cmds: List[List[str]] = [
        ["/usr/sbin/groupadd", "-f", SANDBOX_GROUP],
        ["/usr/sbin/useradd", "-m", "-s", "/bin/bash", os_user],
        ["/usr/sbin/usermod", "-p", "*", os_user],
        ["/usr/sbin/usermod", "-aG", SANDBOX_GROUP, os_user],
    ]
    if profile == "readonly" and allow_logs:
        cmds.append(["/usr/sbin/usermod", "-aG", "adm", os_user])
    elif profile == "workspace" and workdir:
        setfacl_bin = _resolve_setfacl_bin(require_on_disk=(runner is None))
        cmds.extend([
            ["/bin/mkdir", "-p", workdir],
            [setfacl_bin, "-R", "-P", "-m", f"u:{os_user}:rwX", workdir],
            [setfacl_bin, "-R", "-P", "-d", "-m", f"u:{os_user}:rwX", workdir],
        ])
    elif profile == "deploy" and workdir:
        writable_sub = f"{workdir.rstrip('/')}/workspace"
        compose_path = f"{workdir.rstrip('/')}/docker-compose.yml"
        env_path = f"{workdir.rstrip('/')}/.env"
        cmds.extend([
            ["/bin/mkdir", "-p", workdir, writable_sub],
            ["/bin/chown", "-h", "root:root", workdir],
            ["/bin/chmod", "755", workdir],
            ["/bin/chown", "-h", "root:root", compose_path],
            ["/bin/chmod", "644", compose_path],
            ["/bin/chown", "-h", "root:root", env_path],
            ["/bin/chmod", "600", env_path],
            ["/bin/chown", "-h", "-R", f"{os_user}:{os_user}", writable_sub],
            ["/bin/chmod", "750", writable_sub],
        ])

    if expire_date:
        cmds.append(["/usr/sbin/usermod", "-e", expire_date, os_user])

    user_created = False
    stage_path: Optional[str] = None
    try:
        for cmd in cmds:
            res = run(cmd)
            executed.append(cmd)
            rc = getattr(res, "returncode", 0) if res is not None else 0
            if cmd[0] == "/usr/sbin/useradd":
                if rc != 0:
                    raise RuntimeError(f"useradd failed with exit code {rc} for {os_user} (refusing existing-user reuse)")
                user_created = True
            if profile == "workspace" and cmd[0] == "/bin/mkdir" and runner is None and workdir:
                _validate_ancestors_no_symlink(Path(workdir), label="workspace workdir", require_root_ownership=False, ignore_missing=False)
                dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
                try:
                    wfd = os.open(workdir, dir_flags)
                except OSError as exc:
                    raise ValueError(f"Refusing unsafe workspace workdir (O_NOFOLLOW/O_DIRECTORY): {workdir}") from exc
                os.close(wfd)
                _validate_workdir(os.path.realpath(workdir))
            if profile == "workspace" and os.path.basename(cmd[0]) == "setfacl" and rc != 0:
                raise RuntimeError(f"Workspace setfacl failed (rc={rc}) on {' '.join(cmd)}")
            if profile == "deploy" and cmd[0] in ("/bin/chown", "/bin/chmod") and rc != 0:
                target_arg = cmd[-1] if cmd else ""
                if not str(target_arg).endswith("/.env"):
                    raise RuntimeError(
                        f"Deploy sandbox permission lock failed (rc={rc}) on {' '.join(cmd)}; aborted before sudoers."
                    )

        if profile == "workspace" and workdir and (runner is None or os.environ.get("OPSAIRLOCK_WORKSPACE_STATE_DIR")):
            _record_workspace_path(os_user, workdir)
        if profile == "deploy" and workdir:
            # Post-chown TOCTOU re-validation before writing sudoers
            _validate_deploy_workdir_and_compose(
                workdir,
                require_root_ownership=(runner is None and os.geteuid() == 0),
                verify_locked=(runner is None),
            )
            sudoers_content = _render_deploy_sudoers(os_user, workdir, service_unit)
            sudoers_path = f"/etc/sudoers.d/opsairlock-{os_user}"
            stage_path = f"/etc/sudoers.d/.opsairlock-{os_user}.tmp"
            if runner is None:
                fd = os.open(stage_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o440)
                try:
                    os.write(fd, sudoers_content.encode("utf-8"))
                finally:
                    os.close(fd)
                os.chmod(stage_path, 0o440)
            else:
                write_cmd = ["/usr/bin/tee", stage_path]
                run(write_cmd, input_text=sudoers_content)
                executed.append(write_cmd)
            chk_cmd = ["/usr/sbin/visudo", "-cf", stage_path]
            chk_res = run(chk_cmd)
            executed.append(chk_cmd)
            if chk_res is not None and getattr(chk_res, "returncode", 0) != 0:
                raise RuntimeError(f"visudo syntax validation failed for {sudoers_path}")
            chmod_cmd = ["/bin/chmod", "0440", stage_path]
            run(chmod_cmd)
            executed.append(chmod_cmd)
            mv_cmd = ["/bin/mv", stage_path, sudoers_path]
            run(mv_cmd)
            executed.append(mv_cmd)
            stage_path = None

        if bastion_pubkey:
            home_dir = f"/home/{os_user}"
            ssh_dir = f"{home_dir}/.ssh"
            auth_file = f"{ssh_dir}/authorized_keys"
            for label, target in (("home", home_dir), (".ssh", ssh_dir), ("authorized_keys", auth_file)):
                if os.path.islink(target):
                    raise ValueError(f"Refusing symlink for {label} path of {os_user}: {target}")
            if runner is None:
                import pwd
                import stat as _stat
                pw = pwd.getpwnam(os_user)
                home_st = os.lstat(home_dir)
                if _stat.S_ISLNK(home_st.st_mode) or not _stat.S_ISDIR(home_st.st_mode):
                    raise ValueError(f"Refusing unsafe home directory for {os_user}: {home_dir}")
                try:
                    os.mkdir(ssh_dir, 0o700)
                except FileExistsError:
                    pass
                dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
                dir_fd = os.open(ssh_dir, dir_flags)
                try:
                    os.fchown(dir_fd, pw.pw_uid, pw.pw_gid)
                    os.fchmod(dir_fd, 0o700)
                finally:
                    os.close(dir_fd)
                file_flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(auth_file, file_flags, 0o600)
                try:
                    os.write(fd, (bastion_pubkey + "\n").encode("utf-8"))
                    os.fchown(fd, pw.pw_uid, pw.pw_gid)
                    os.fchmod(fd, 0o600)
                finally:
                    os.close(fd)
            else:
                for cmd in (
                    ["/bin/mkdir", "-p", ssh_dir],
                    ["/usr/bin/tee", "-a", auth_file],
                    ["/bin/chown", "-R", f"{os_user}:{os_user}", ssh_dir],
                    ["/bin/chmod", "700", ssh_dir],
                    ["/bin/chmod", "600", auth_file],
                ):
                    if cmd[0] == "/usr/bin/tee":
                        run(cmd, input_text=bastion_pubkey + "\n")
                    else:
                        run(cmd)
                    executed.append(cmd)
    except Exception:
        if stage_path:
            try:
                run(["/bin/rm", "-f", stage_path])
            except Exception:
                pass
        if user_created:
            try:
                handle_teardown(os_user, runner=run)
            except Exception:
                pass
        raise

    return executed


def main(argv: Optional[List[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print("Usage: opsairlock-priv-helper <provision|teardown> [username]", file=sys.stderr)
        return 2
    subcmd = args[0].strip().lower()
    try:
        if subcmd == "provision":
            raw = sys.stdin.read(MAX_STDIN_BYTES + 1)
            if len(raw) > MAX_STDIN_BYTES:
                raise ValueError("Provision payload exceeds maximum size.")
            payload = json.loads(raw or "{}")
            if not isinstance(payload, dict):
                raise ValueError("Provision payload must be a JSON object.")
            handle_provision(payload)
            return 0
        if subcmd == "teardown":
            if len(args) != 2:
                raise ValueError("Usage: opsairlock-priv-helper teardown <username>")
            handle_teardown(args[1])
            return 0
        raise ValueError(f"Unsupported subcommand: {subcmd!r}")
    except Exception as exc:
        print(f"opsairlock-priv-helper error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
