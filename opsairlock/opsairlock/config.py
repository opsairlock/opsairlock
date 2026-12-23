"""Configuration, secret storage, warpgate.yaml patching, Docker Compose & Caddyfile generation."""

from __future__ import annotations

import base64
import getpass
import os
import secrets
import shutil
import socket
import ssl
from pathlib import Path
from typing import Dict, Optional

from . import UPSTREAM_WARPGATE_IMAGE, __version__

DEFAULT_TARGET_NAME = "prod-server"
DEFAULT_AGENT_SSH_PORT = 2222
ALPHANUMERIC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def get_home() -> Path:
    """Return OpsAirlock state directory (~/.opsairlock or $OPSAIRLOCK_HOME)."""
    override = os.environ.get("OPSAIRLOCK_HOME", "").strip()
    base = Path(override).expanduser() if override else Path.home() / ".opsairlock"
    base.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    return base


def env_file_path(home: Optional[Path] = None) -> Path:
    return (home or get_home()) / ".env.airlock"


def grants_file_path(home: Optional[Path] = None) -> Path:
    return (home or get_home()) / "grants.json"


def mcp_audit_log_path(home: Optional[Path] = None) -> Path:
    override = os.environ.get("OPSAIRLOCK_AUDIT_LOG", "").strip()
    if override:
        return Path(override).expanduser()
    return (home or get_home()) / "mcp-audit.jsonl"


def detect_local_ip() -> str:
    """Best-effort local non-loopback IP detection without external traffic."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def detect_current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USER", "ubuntu")


def detect_caddy() -> bool:
    return shutil.which("caddy") is not None


def generate_encryption_key_b64(num_bytes: int = 32) -> str:
    """Generate 32-byte Base64 encryption key required by Warpgate 0.30+."""
    return base64.b64encode(secrets.token_bytes(num_bytes)).decode("ascii")


def generate_password(length: int = 20) -> str:
    """Generate pure alphanumeric password to avoid shell/.env/JSON escaping issues."""
    return "".join(secrets.choice(ALPHANUMERIC) for _ in range(length))


def write_secret_file(path: Path, content: str | bytes, append: bool = False) -> Path:
    """Atomically create/write sensitive file with 0600 permissions (eliminates 0644 & truncate races)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = content.encode("utf-8") if isinstance(content, str) else content
    if append:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return path

    if os.path.islink(str(path)):
        raise OSError(f"Refusing to overwrite symlink: {path}")
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(str(tmp_path), str(path))
    except BaseException:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise
    return path


def validate_uninstall_home(home: Path) -> Path:
    """Prevent catastrophic rm -rf if OPSAIRLOCK_HOME is misconfigured to /, $HOME, or a system dir."""
    resolved = home.resolve()
    forbidden = {
        Path("/"),
        Path("/etc"),
        Path("/root"),
        Path("/usr"),
        Path("/bin"),
        Path("/sbin"),
        Path("/var"),
        Path("/boot"),
        Path("/proc"),
        Path("/sys"),
        Path("/home"),
        Path("/tmp"),
        Path("/opt"),
        Path.home().resolve(),
    }
    if resolved in forbidden or len(resolved.parts) <= 1:
        raise ValueError(f"Refusing to uninstall unsafe OPSAIRLOCK_HOME path: {resolved}")
    if "opsairlock" not in resolved.name.lower() and not (resolved / ".env.airlock").exists():
        raise ValueError(
            f"Refusing to delete {resolved}: directory name does not contain 'opsairlock' and has no .env.airlock."
        )
    return resolved


def save_env(values: Dict[str, str], home: Optional[Path] = None) -> Path:
    """Write .env.airlock with atomic 0600 permissions."""
    path = env_file_path(home)
    lines = [f"{str(k).replace(chr(10), '').replace(chr(13), '')}={str(v).replace(chr(10), '').replace(chr(13), '')}" for k, v in sorted(values.items())]
    return write_secret_file(path, "\n".join(lines) + "\n")


def load_env(home: Optional[Path] = None) -> Dict[str, str]:
    """Load key=value pairs from .env.airlock."""
    path = env_file_path(home)
    if not path.exists():
        return {}
    result: Dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        result[k.strip()] = v.strip().strip('"').strip("'")
    return result


def build_base_url(env: Dict[str, str]) -> str:
    host = env.get("EXTERNAL_HOST", "localhost")
    port = str(env.get("EXTERNAL_PORT", "443"))
    if port == "443":
        return f"https://{host}"
    return f"https://{host}:{port}"


def build_local_warpgate_tls_context(home: Optional[Path] = None) -> ssl.SSLContext:
    """Build TLS context pinned to local warpgate-data/tls.certificate.pem when present (blocks local MITM)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    base = home or get_home()
    cert_path = base / "warpgate-data" / "tls.certificate.pem"
    if cert_path.is_file():
        try:
            ctx.load_verify_locations(cafile=str(cert_path))
            ctx.verify_mode = ssl.CERT_REQUIRED
            return ctx
        except Exception as exc:
            raise RuntimeError(f"Failed to load local Warpgate TLS certificate {cert_path}: {exc}") from exc
    if (base / ".env.airlock").is_file() and os.environ.get("OPSAIRLOCK_ALLOW_INSECURE_LOOPBACK_TLS", "0") != "1":
        raise RuntimeError(
            f"Local Warpgate TLS certificate not found at {cert_path} (fail-closed). "
            "Ensure Warpgate initialized or set OPSAIRLOCK_ALLOW_INSECURE_LOOPBACK_TLS=1 to override."
        )
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def local_api_base_url(env: Dict[str, str]) -> str:
    """Return local loopback URL matching LISTEN_PORT (8888 for Router/Caddy, EXTERNAL_PORT for Standalone)."""
    listen_port = env.get("LISTEN_PORT")
    if not listen_port:
        mode = env.get("PROXY_MODE", "router")
        listen_port = "8888" if mode in ("router", "caddy") else env.get("EXTERNAL_PORT", "8080")
    return f"https://127.0.0.1:{listen_port}"


def patch_warpgate_yaml(
    yaml_text: str,
    external_host: str,
    external_port: int,
    trust_x_forwarded: bool = False,
    enable_agent_ssh: Optional[bool] = None,
    listen_addr: Optional[str] = None,
    ssh_listen_addr: Optional[str] = None,
) -> str:
    """Deterministically patch warpgate.yaml fields verified against Warpgate 0.30.0."""
    lines = yaml_text.splitlines()
    out = []
    section: Optional[str] = None

    for line in lines:
        if line and not line.startswith(" "):
            section = line.split(":", 1)[0]
        if line.startswith("external_host:"):
            out.append(f"external_host: {external_host}")
        elif section == "http" and line.startswith("  external_port:"):
            out.append(f"  external_port: {external_port}")
        elif section == "http" and line.startswith("  external_host:"):
            out.append(f"  external_host: {external_host}")
        elif section == "http" and listen_addr and line.startswith("  listen:"):
            out.append(f"  listen: {listen_addr}")
        elif section == "http" and trust_x_forwarded and line.startswith("  trust_x_forwarded_headers:"):
            out.append("  trust_x_forwarded_headers: true")
        elif section == "ssh" and ssh_listen_addr and line.startswith("  listen:"):
            out.append(f"  listen: {ssh_listen_addr}")
        elif section == "ssh" and enable_agent_ssh is not None and line.startswith("  enable:"):
            out.append(f"  enable: {'true' if enable_agent_ssh else 'false'}")
        elif section == "ssh" and line.startswith("  host_key_verification:"):
            out.append("  host_key_verification: auto_accept")
        else:
            out.append(line)

    return "\n".join(out) + "\n"


def install_authorized_key(pubkey_line: str, authorized_keys_path: Optional[Path] = None) -> bool:
    """Idempotently append bastion ssh-ed25519 public key to ~/.ssh/authorized_keys."""
    clean_parts = pubkey_line.strip().split()
    if len(clean_parts) < 2 or not clean_parts[0].startswith("ssh-"):
        raise ValueError(f"Invalid SSH public key: {pubkey_line!r}")
    key_body = clean_parts[1]
    normalized = f"{clean_parts[0]} {key_body} opsairlock-bastion"

    target_file = authorized_keys_path or (Path.home() / ".ssh" / "authorized_keys")
    target_file.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(target_file.parent, 0o700)
    if not target_file.exists():
        target_file.touch()
    os.chmod(target_file, 0o600)

    existing = target_file.read_text(encoding="utf-8")
    if key_body in existing:
        return False

    prefix = "" if (not existing or existing.endswith("\n")) else "\n"
    with target_file.open("a", encoding="utf-8") as fh:
        fh.write(f"{prefix}{normalized}\n")
    os.chmod(target_file, 0o600)
    return True


def render_docker_compose(
    env: Dict[str, str],
    enable_agent_ssh: bool = False,
) -> str:
    """Render minimal, auditable docker-compose.yml pinning official Warpgate.

    Security default: PROXY_MODE='router' binds strictly to 127.0.0.1 (zero public ports).
    Public 0.0.0.0 ports are ONLY opened when PROXY_MODE='standalone' is explicitly configured.
    """
    proxy_mode = env.get("PROXY_MODE", "router")
    listen_port = env.get("LISTEN_PORT") or (
        "8888" if proxy_mode in ("router", "caddy") else env.get("EXTERNAL_PORT", "8080")
    )
    agent_ssh_port = env.get("AGENT_SSH_PORT", str(DEFAULT_AGENT_SSH_PORT))
    image = env.get("WARPGATE_IMAGE", UPSTREAM_WARPGATE_IMAGE)

    bind_addr = "0.0.0.0" if proxy_mode == "standalone" else "127.0.0.1"
    ports_block = [f'      - "{bind_addr}:{listen_port}:8888"']
    if enable_agent_ssh:
        ssh_bind = "127.0.0.1" if proxy_mode == "router" else "0.0.0.0"
        ports_block.append(f'      - "{ssh_bind}:{agent_ssh_port}:2222"')

    ports_yaml = "\n".join(ports_block)
    return f"""# Generated by OpsAirlock v{__version__} — 100% auditable, unmodified upstream engine
services:
  opsairlock-core:
    image: {image}
    container_name: opsairlock-core
    restart: unless-stopped
    env_file:
      - .env.warpgate
    ports:
{ports_yaml}
    volumes:
      - ./warpgate-data:/data
"""


def render_caddy_snippet(host: str, upstream: str = "127.0.0.1:8888") -> str:
    """Render Caddy reverse proxy block for single-port 443 deployment."""
    return f"""# Add to /etc/caddy/Caddyfile and reload Caddy
{host} {{
    reverse_proxy https://{upstream} {{
        transport http {{
            tls_insecure_skip_verify
        }}
    }}
}}
"""


def write_runtime_files(
    env: Dict[str, str],
    enable_agent_ssh: bool = False,
    home: Optional[Path] = None,
) -> Dict[str, Path]:
    """Write .env.airlock, docker-compose.yml, and optional Caddyfile snippet."""
    base = home or get_home()
    (base / "warpgate-data").mkdir(parents=True, exist_ok=True)
    env_path = save_env(env, home=base)
    wg_env_path = base / ".env.warpgate"
    wg_key = env.get("WARPGATE_ENCRYPTION_KEY", "")
    write_secret_file(wg_env_path, f"WARPGATE_ENCRYPTION_KEY={wg_key}\n")
    paths: Dict[str, Path] = {"env": env_path}
    runtime_mode = str(env.get("RUNTIME_MODE", "docker")).strip().lower() or "docker"
    compose_path = base / "docker-compose.yml"
    if runtime_mode != "native":
        compose_path.write_text(
            render_docker_compose(env, enable_agent_ssh=enable_agent_ssh),
            encoding="utf-8",
        )
        paths["compose"] = compose_path
    if env.get("PROXY_MODE") == "caddy":
        caddy_path = base / "Caddyfile.airlock"
        listen_port = env.get("LISTEN_PORT", "8888")
        caddy_path.write_text(
            render_caddy_snippet(
                env.get("EXTERNAL_HOST", "bastion.example.com"),
                upstream=f"127.0.0.1:{listen_port}",
            ),
            encoding="utf-8",
        )
        paths["caddy"] = caddy_path
    return paths


def render_systemd_daemon_unit(
    opsairlock_bin: str = "/usr/local/bin/opsairlock",
    home: Optional[Path] = None,
) -> str:
    """Render systemd unit file keeping opsairlock daemon alive after SSH logout."""
    state_dir = str(home or get_home())
    return f"""[Unit]
Description=OpsAirlock Outbound Slack Control-Plane Daemon
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
Environment=OPSAIRLOCK_HOME={state_dir}
ExecStart={opsairlock_bin} daemon
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
"""


REMOTE_DEPLOY_DISABLED_ERROR_CODE = "REMOTE_DEPLOY_DISABLED"
REMOTE_DEPLOY_DISABLED_MESSAGE = (
    "Remote deploy is disabled on this host. "
    "Run 'opsairlock deploy enable' locally on the host to enable it."
)


def resolve_allow_remote_deploy(
    env_local: Optional[Dict[str, str]] = None,
    os_env: Optional[Dict[str, str]] = None,
) -> tuple[bool, str]:
    """Total-function evaluator for effective allow_remote_deploy (Fail-Closed).

    Precedence:
      1. Process env var OPSAIRLOCK_ALLOW_REMOTE_DEPLOY:
         - "1" / "true"  -> (True, "env_override")
         - "0" / "false" -> (False, "env_override")
         - other non-empty -> (False, "env_override_invalid")
      2. Persisted .env.airlock OPSAIRLOCK_ALLOW_REMOTE_DEPLOY:
         - "1" / "true"  -> (True, "config")
         - "0" / "false" -> (False, "config")
         - missing/invalid -> (False, "default")
    """
    proc_env = os.environ if os_env is None else os_env
    raw_env = proc_env.get("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY")
    if raw_env is not None:
        norm_env = str(raw_env).strip().lower()
        if norm_env:
            if norm_env in ("1", "true"):
                return True, "env_override"
            if norm_env in ("0", "false"):
                return False, "env_override"
            return False, "env_override_invalid"

    local_map = env_local or {}
    raw_cfg = local_map.get("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY")
    if raw_cfg is not None:
        norm_cfg = str(raw_cfg).strip().lower()
        if norm_cfg in ("1", "true"):
            return True, "config"
        if norm_cfg in ("0", "false"):
            return False, "config"
    return False, "default"


DEFAULT_DEPLOY_WORKDIR = "/srv/opsairlock-work"


def default_deploy_workdir() -> str:
    """Default root-ancestor-safe project directory for zero-arg 'opsairlock deploy enable'."""
    return DEFAULT_DEPLOY_WORKDIR


def resolve_allowed_workdirs(
    env_local: Optional[Dict[str, str]] = None,
    os_env: Optional[Dict[str, str]] = None,
) -> list[str]:
    """Return deduplicated, validated allowed workdirs (max 20); env overrides .env.airlock."""
    from .sandbox import validate_workdir

    proc_env = os.environ if os_env is None else os_env
    raw = (
        proc_env.get("OPSAIRLOCK_ALLOWED_WORKDIRS")
        or (env_local or {}).get("OPSAIRLOCK_ALLOWED_WORKDIRS")
        or ""
    ).strip()
    if not raw:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        item = part.strip()
        if not item:
            continue
        try:
            norm = validate_workdir(item)
        except ValueError:
            continue
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
        if len(out) >= 20:
            break
    return out
