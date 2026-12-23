"""Warpgate runtime adapters (Docker vs Native) and PID-based process management (stdlib only)."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import signal
import socket
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import UPSTREAM_WARPGATE_VERSION

RUNTIME_MODES = ("docker", "native")

WARPGATE_RELEASE_ARCH_MAP: Dict[str, str] = {
    "x86_64": "x86_64-linux",
    "amd64": "x86_64-linux",
    "aarch64": "arm64-linux",
    "arm64": "arm64-linux",
}

# Verified SHA-256 digests from official warp-tech/warpgate v0.30.0 GitHub Release assets
WARPGATE_RELEASE_SHA256: Dict[str, str] = {
    "x86_64-linux": "49f02781e4f6bd199aa9d29c0acd1fd90ef0c0627a76742d08adb8985c60096c",
    "arm64-linux": "7e7f909bb9c27139a455093f960732ede3e1aadacf7333b8b3cc01041a6496fc",
}

WARPGATE_RELEASE_URL_TEMPLATE = (
    "https://github.com/warp-tech/warpgate/releases/download/"
    "v{version}/warpgate-v{version}-{arch_suffix}"
)


def maybe_sudo(cmd: List[str]) -> List[str]:
    """Strip leading 'sudo' (and '-n') when already running as root (UID 0) or without sudo."""
    if not cmd or cmd[0] != "sudo":
        return list(cmd)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        rest = cmd[1:]
        if rest and rest[0] == "-n":
            rest = rest[1:]
        return list(rest)
    return list(cmd)


def resolve_runtime_mode(
    requested: Optional[str],
    existing_env: Optional[Dict[str, str]] = None,
) -> str:
    """Resolve runtime mode: explicit flag > saved RUNTIME_MODE > default 'docker'."""
    if requested:
        mode = str(requested).strip().lower()
        if mode not in RUNTIME_MODES:
            raise ValueError(f"Invalid runtime mode {requested!r}; expected one of {RUNTIME_MODES}")
        return mode
    if existing_env:
        saved = str(existing_env.get("RUNTIME_MODE", "")).strip().lower()
        if saved in RUNTIME_MODES:
            return saved
    return "docker"


def is_port_available(port: int, host: str = "127.0.0.1") -> bool:
    """Return True if TCP host:port can be bound locally without conflict."""
    if port < 1 or port > 65535:
        return False
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def resolve_loopback_port(
    preferred: int = 8888,
    fallback_start: int = 18888,
    fallback_end: int = 18988,
    host: str = "127.0.0.1",
    probe_fn: Callable[[int, str], bool] = is_port_available,
) -> int:
    """Return preferred loopback port if free, else probe fallback range (e.g. 18888..18988)."""
    if probe_fn(preferred, host):
        return preferred
    for candidate in range(fallback_start, fallback_end + 1):
        if probe_fn(candidate, host):
            return candidate
    # Last resort: ask OS for an ephemeral free port on loopback
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def is_systemd_user_available() -> bool:
    """Return True only when systemctl exists and the user systemd manager is reachable."""
    if shutil.which("systemctl") is None:
        return False
    try:
        proc = subprocess.run(
            ["systemctl", "--user", "show-environment"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def resolve_warpgate_arch(machine: Optional[str] = None) -> str:
    """Map platform.machine() to upstream Warpgate Linux release asset suffix."""
    raw = (machine or platform.machine() or "").strip().lower()
    if raw not in WARPGATE_RELEASE_ARCH_MAP:
        raise RuntimeError(
            f"Unsupported CPU architecture for native Warpgate binary: {raw!r} "
            f"(supported: {', '.join(sorted(WARPGATE_RELEASE_ARCH_MAP))})."
        )
    return WARPGATE_RELEASE_ARCH_MAP[raw]


def download_warpgate_binary(
    dest: Path,
    version: str = UPSTREAM_WARPGATE_VERSION,
    machine: Optional[str] = None,
    expected_sha256: Optional[str] = None,
    opener: Optional[Callable[..., Any]] = None,
) -> Path:
    """Ensure pinned Warpgate single-file binary exists at dest with strict SHA-256 verification."""
    override = os.environ.get("OPSAIRLOCK_WARPGATE_BIN", "").strip()
    if override:
        override_path = Path(override).expanduser()
        if not override_path.is_file() or not os.access(override_path, os.X_OK):
            raise RuntimeError(f"OPSAIRLOCK_WARPGATE_BIN is not an executable file: {override_path}")
        return override_path

    arch_suffix = resolve_warpgate_arch(machine)
    digest_expected = (expected_sha256 or WARPGATE_RELEASE_SHA256.get(arch_suffix, "")).strip().lower()
    if not digest_expected:
        raise RuntimeError(
            f"Missing pinned SHA-256 checksum for Warpgate v{version} ({arch_suffix}); refusing unverified download."
        )

    if dest.is_file() and not dest.is_symlink():
        if _sha256_file(dest) == digest_expected:
            os.chmod(dest, 0o755)
            return dest

    url = WARPGATE_RELEASE_URL_TEMPLATE.format(version=version, arch_suffix=arch_suffix)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.parent / f".{dest.name}.{os.getpid()}.tmp"
    fetch = opener or urllib.request.urlopen
    req = urllib.request.Request(url, headers={"User-Agent": "OpsAirlock/0.6"})
    hasher = hashlib.sha256()
    try:
        with fetch(req, timeout=120) as resp, tmp_path.open("wb") as out:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
                out.write(chunk)
        actual_digest = hasher.hexdigest().lower()
        if actual_digest != digest_expected:
            raise RuntimeError(
                f"Warpgate binary SHA-256 mismatch for {arch_suffix}: "
                f"expected {digest_expected}, got {actual_digest} (fail-closed)."
            )
        os.chmod(tmp_path, 0o755)
        os.replace(str(tmp_path), str(dest))
        return dest
    except BaseException:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


class PidProcessManager:
    """Detached background process manager using PID/log files under <home>/run/ with /proc cmdline verification."""

    def __init__(self, home: Path, name: str, expected_cmdline_substring: str) -> None:
        self.home = home
        self.name = name
        self.expected_cmdline_substring = expected_cmdline_substring
        self.run_dir = home / "run"
        self.pid_file = self.run_dir / f"{name}.pid"
        self.log_file = self.run_dir / f"{name}.log"

    def _pid_matches(self, pid: int) -> bool:
        if pid <= 1:
            return False
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        proc_cmdline = Path(f"/proc/{pid}/cmdline")
        try:
            raw = proc_cmdline.read_bytes()
        except OSError:
            return False
        cmdline = raw.replace(b"\x00", b" ").decode("utf-8", errors="ignore")
        return self.expected_cmdline_substring in cmdline

    def get_pid(self) -> Optional[int]:
        if not self.pid_file.is_file():
            return None
        try:
            pid = int(self.pid_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            self._unlink_pid()
            return None
        if self._pid_matches(pid):
            return pid
        # Stale or reused PID: clean up file without signaling unrelated process
        self._unlink_pid()
        return None

    def _unlink_pid(self) -> None:
        try:
            if self.pid_file.exists():
                self.pid_file.unlink()
        except OSError:
            pass

    def is_running(self) -> bool:
        return self.get_pid() is not None

    def start(
        self,
        cmd: List[str],
        env: Optional[Dict[str, str]] = None,
        force_recreate: bool = False,
    ) -> int:
        existing = self.get_pid()
        if existing is not None:
            if not force_recreate:
                return existing
            self.stop()

        self.run_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.run_dir, 0o700)
        except OSError:
            pass

        log_fh = self.log_file.open("ab")
        try:
            proc = subprocess.Popen(
                cmd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
        finally:
            log_fh.close()

        self.pid_file.write_text(f"{proc.pid}\n", encoding="utf-8")
        try:
            os.chmod(self.pid_file, 0o600)
        except OSError:
            pass
        return int(proc.pid)

    def stop(self, timeout: float = 5.0) -> bool:
        pid = self.get_pid()
        if pid is None:
            return False
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            self._unlink_pid()
            return True
        except OSError:
            self._unlink_pid()
            return False

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not self._pid_matches(pid):
                self._unlink_pid()
                return True
            time.sleep(0.1)

        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        self._unlink_pid()
        return True


class WarpgateRuntime:
    """Abstract runtime backend for managing Warpgate lifecycle (Docker or Native)."""

    mode: str = "docker"

    def __init__(self, home: Path) -> None:
        self.home = home

    def ensure_prerequisites(self) -> None:
        raise NotImplementedError

    def setup(self, env: Dict[str, str]) -> None:
        raise NotImplementedError

    def start(self, env: Dict[str, str], force_recreate: bool = False) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        raise NotImplementedError

    def get_client_keys(self, env: Dict[str, str]) -> subprocess.CompletedProcess:
        raise NotImplementedError

    def status(self) -> Dict[str, Any]:
        raise NotImplementedError


class DockerRuntime(WarpgateRuntime):
    """Default Docker Compose runtime using pinned ghcr.io/warp-tech/warpgate image."""

    mode = "docker"

    @property
    def compose_path(self) -> Path:
        return self.home / "docker-compose.yml"

    def ensure_prerequisites(self) -> None:
        if shutil.which("docker") is None:
            raise RuntimeError(
                "Docker not found. Install Docker or re-run with '--runtime native' "
                "for Docker-free native Warpgate mode."
            )

    def setup(self, env: Dict[str, str]) -> None:
        self.ensure_prerequisites()
        data_dir = self.home / "warpgate-data"
        data_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(maybe_sudo(["sudo", "chown", "-R", "1000:1000", str(data_dir)]), check=False)
        cfg_file = data_dir / "warpgate.yaml"
        if not cfg_file.exists():
            setup_env = os.environ.copy()
            setup_env["WARPGATE_ADMIN_PASSWORD"] = env["WARPGATE_ADMIN_PASSWORD"]
            subprocess.run(
                [
                    "docker", "compose", "-f", str(self.compose_path),
                    "run", "--rm", "-e", "WARPGATE_ADMIN_PASSWORD", "opsairlock-core",
                    "unattended-setup", "--data-path", "/data", "--http-port", "8888",
                ],
                env=setup_env,
                check=True,
            )

    def start(self, env: Dict[str, str], force_recreate: bool = False) -> None:
        if not self.compose_path.exists():
            return
        cmd = ["docker", "compose", "-f", str(self.compose_path), "up", "-d"]
        if force_recreate:
            cmd.append("--force-recreate")
        subprocess.run(cmd, check=True)

    def stop(self) -> None:
        if self.compose_path.exists():
            subprocess.run(["docker", "compose", "-f", str(self.compose_path), "down"], check=False)

    def get_client_keys(self, env: Dict[str, str]) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["docker", "exec", "opsairlock-core", "warpgate", "--config", "/data/warpgate.yaml", "client-keys"],
            capture_output=True,
            text=True,
            check=False,
        )

    def status(self) -> Dict[str, Any]:
        if shutil.which("docker") is None:
            return {"runtime": "docker", "running": False, "detail": "docker CLI not found"}
        try:
            proc = subprocess.run(
                ["docker", "inspect", "-f", "{{.State.Running}}", "opsairlock-core"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            running = proc.returncode == 0 and proc.stdout.strip().lower() == "true"
            return {
                "runtime": "docker",
                "running": running,
                "detail": "container opsairlock-core running" if running else "container opsairlock-core stopped",
            }
        except (OSError, subprocess.SubprocessError) as exc:
            return {"runtime": "docker", "running": False, "detail": str(exc)}


class NativeRuntime(WarpgateRuntime):
    """Docker-free native Warpgate runtime for non-Docker VPS, Kaggle, Colab, and RunPod."""

    mode = "native"

    def __init__(self, home: Path) -> None:
        super().__init__(home)
        self.proc_manager = PidProcessManager(home, "warpgate", "warpgate")

    @property
    def binary_path(self) -> Path:
        override = os.environ.get("OPSAIRLOCK_WARPGATE_BIN", "").strip()
        if override:
            return Path(override).expanduser()
        return self.home / "bin" / "warpgate"

    @property
    def data_dir(self) -> Path:
        return self.home / "warpgate-data"

    @property
    def config_path(self) -> Path:
        return self.data_dir / "warpgate.yaml"

    def _child_env(self, env: Dict[str, str], include_admin_password: bool = False) -> Dict[str, str]:
        child = os.environ.copy()
        enc_key = env.get("WARPGATE_ENCRYPTION_KEY", "").strip()
        if enc_key:
            child["WARPGATE_ENCRYPTION_KEY"] = enc_key
        if include_admin_password and env.get("WARPGATE_ADMIN_PASSWORD"):
            child["WARPGATE_ADMIN_PASSWORD"] = env["WARPGATE_ADMIN_PASSWORD"]
        return child

    def ensure_prerequisites(self) -> None:
        download_warpgate_binary(self.binary_path)

    def setup(self, env: Dict[str, str]) -> None:
        bin_path = download_warpgate_binary(self.binary_path)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if not self.config_path.exists():
            listen_port = str(env.get("LISTEN_PORT", "8888"))
            subprocess.run(
                [
                    str(bin_path),
                    "--config", str(self.config_path),
                    "unattended-setup",
                    "--data-path", str(self.data_dir),
                    "--http-port", listen_port,
                ],
                env=self._child_env(env, include_admin_password=True),
                check=True,
            )

    def start(self, env: Dict[str, str], force_recreate: bool = False) -> None:
        bin_path = download_warpgate_binary(self.binary_path)
        self.proc_manager.start(
            [str(bin_path), "--config", str(self.config_path), "run"],
            env=self._child_env(env),
            force_recreate=force_recreate,
        )

    def stop(self) -> None:
        self.proc_manager.stop()

    def get_client_keys(self, env: Dict[str, str]) -> subprocess.CompletedProcess:
        bin_path = self.binary_path
        return subprocess.run(
            [str(bin_path), "--config", str(self.config_path), "client-keys"],
            env=self._child_env(env),
            capture_output=True,
            text=True,
            check=False,
        )

    def status(self) -> Dict[str, Any]:
        pid = self.proc_manager.get_pid()
        if pid is not None:
            return {
                "runtime": "native",
                "running": True,
                "pid": pid,
                "detail": f"native warpgate running (pid {pid}, log {self.proc_manager.log_file})",
            }
        return {
            "runtime": "native",
            "running": False,
            "pid": None,
            "detail": "native warpgate stopped",
        }


def get_runtime(env: Optional[Dict[str, str]], home: Path) -> WarpgateRuntime:
    """Return DockerRuntime or NativeRuntime based on env['RUNTIME_MODE']."""
    mode = resolve_runtime_mode(None, env)
    if mode == "native":
        return NativeRuntime(home)
    return DockerRuntime(home)


class DaemonManager:
    """Unified opsairlock-daemon lifecycle manager (systemd --user with PID-file fallback)."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.proc_manager = PidProcessManager(home, "daemon", "opsairlock")

    @property
    def user_unit_path(self) -> Path:
        return Path.home() / ".config" / "systemd" / "user" / "opsairlock-daemon.service"

    def install_and_start(
        self,
        opsairlock_bin: str,
        unit_text: str,
        current_user: str,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        unit_path = self.home / "opsairlock-daemon.service"
        unit_path.write_text(unit_text, encoding="utf-8")
        if dry_run:
            return {"manager": "dry-run", "path": unit_path, "pid": None}

        if is_systemd_user_available():
            self.user_unit_path.parent.mkdir(parents=True, exist_ok=True)
            self.user_unit_path.write_text(unit_text, encoding="utf-8")
            subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
            subprocess.run(["systemctl", "--user", "enable", "opsairlock-daemon.service"], check=False)
            subprocess.run(["systemctl", "--user", "restart", "opsairlock-daemon.service"], check=False)
            if shutil.which("loginctl") is not None:
                subprocess.run(maybe_sudo(["sudo", "loginctl", "enable-linger", current_user]), check=False)
            return {"manager": "systemd", "path": unit_path, "pid": None}

        child_env = os.environ.copy()
        child_env["OPSAIRLOCK_HOME"] = str(self.home)
        pid = self.proc_manager.start(
            [opsairlock_bin, "daemon"],
            env=child_env,
            force_recreate=True,
        )
        return {"manager": "pid", "path": self.proc_manager.pid_file, "pid": pid}

    def restart(self, opsairlock_bin: str) -> None:
        if self.user_unit_path.exists() and is_systemd_user_available():
            subprocess.run(["systemctl", "--user", "restart", "opsairlock-daemon.service"], check=False)
            return
        if self.proc_manager.is_running() or self.proc_manager.pid_file.exists():
            child_env = os.environ.copy()
            child_env["OPSAIRLOCK_HOME"] = str(self.home)
            self.proc_manager.start([opsairlock_bin, "daemon"], env=child_env, force_recreate=True)

    def stop(self) -> None:
        if is_systemd_user_available():
            subprocess.run(["systemctl", "--user", "disable", "--now", "opsairlock-daemon.service"], check=False)
        if self.user_unit_path.exists():
            try:
                self.user_unit_path.unlink()
            except OSError:
                pass
        if is_systemd_user_available():
            subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
        self.proc_manager.stop()

    def reload(self) -> bool:
        """Send SIGHUP to running daemon for live capability sync; returns False if offline or PID stale."""
        if self.user_unit_path.exists() and is_systemd_user_available():
            try:
                chk = subprocess.run(
                    ["systemctl", "--user", "is-active", "opsairlock-daemon.service"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                if chk.returncode == 0 and chk.stdout.strip() == "active":
                    res = subprocess.run(
                        ["systemctl", "--user", "kill", "-s", "HUP", "opsairlock-daemon.service"],
                        capture_output=True,
                        text=True,
                        timeout=3,
                        check=False,
                    )
                    return res.returncode == 0
            except (OSError, subprocess.SubprocessError):
                pass
        pid = self.proc_manager.get_pid()
        if pid is None:
            return False
        sig = getattr(signal, "SIGHUP", None)
        if sig is None:
            return False
        try:
            os.kill(pid, sig)
            return True
        except (ProcessLookupError, PermissionError, OSError):
            return False

    def status(self) -> Dict[str, Any]:
        if self.user_unit_path.exists() and is_systemd_user_available():
            try:
                proc = subprocess.run(
                    ["systemctl", "--user", "is-active", "opsairlock-daemon.service"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                running = proc.returncode == 0 and proc.stdout.strip() == "active"
                return {
                    "manager": "systemd",
                    "running": running,
                    "pid": None,
                    "detail": "systemd user service active" if running else "systemd user service inactive",
                }
            except (OSError, subprocess.SubprocessError):
                pass
        pid = self.proc_manager.get_pid()
        if pid is not None:
            return {
                "manager": "pid",
                "running": True,
                "pid": pid,
                "detail": f"background daemon running (pid {pid}, log {self.proc_manager.log_file})",
            }
        return {"manager": "none", "running": False, "pid": None, "detail": "daemon not running"}


class LoopbackSshdManager:
    """Auto-start a loopback-only (127.0.0.1) sshd in root container environments (Kaggle/Colab/RunPod)
    when no host sshd is listening, without modifying /etc/ssh/sshd_config or touching host sshd."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.proc_manager = PidProcessManager(home, "sshd", "sshd")

    @staticmethod
    def _tcp_listening(host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return True
        except OSError:
            return False

    def ensure_running(
        self,
        port: int = 22,
        probe_fn: Optional[Callable[[str, int], bool]] = None,
    ) -> Dict[str, Any]:
        probe = probe_fn or self._tcp_listening
        if probe("127.0.0.1", port):
            pid = self.proc_manager.get_pid()
            return {
                "managed": pid is not None,
                "running": True,
                "pid": pid,
                "detail": (
                    f"managed loopback sshd running on 127.0.0.1:{port} (pid {pid})"
                    if pid is not None
                    else f"host sshd listening on 127.0.0.1:{port}"
                ),
            }

        sshd_bin = shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").is_file() else None)
        if not sshd_bin:
            return {
                "managed": False,
                "running": False,
                "pid": None,
                "detail": (
                    f"sshd not found and 127.0.0.1:{port} is not listening. "
                    "Install openssh-server (e.g. 'apt-get update && apt-get install -y openssh-server') "
                    "and re-run 'opsairlock install --runtime native'."
                ),
            }

        if hasattr(os, "geteuid") and os.geteuid() != 0:
            return {
                "managed": False,
                "running": False,
                "pid": None,
                "detail": (
                    f"Local sshd is not listening on 127.0.0.1:{port}. "
                    "Start sshd as root (e.g. 'sudo service ssh start') before granting SSH passes."
                ),
            }

        Path("/run/sshd").mkdir(parents=True, exist_ok=True)
        ssh_dir = Path("/etc/ssh")
        if ssh_dir.is_dir() and not list(ssh_dir.glob("ssh_host_*_key")):
            if shutil.which("ssh-keygen") is not None:
                subprocess.run(["ssh-keygen", "-A"], capture_output=True, check=False)

        cmd = [
            sshd_bin,
            "-D",
            "-e",
            "-o", f"Port={port}",
            "-o", "ListenAddress=127.0.0.1",
            "-o", "PubkeyAuthentication=yes",
            "-o", "PasswordAuthentication=no",
            "-o", "UsePAM=no",
        ]
        pid = self.proc_manager.start(cmd, force_recreate=True)
        deadline = time.monotonic() + 2.0
        ok = False
        while time.monotonic() < deadline:
            if probe("127.0.0.1", port):
                ok = True
                break
            time.sleep(0.1)
        return {
            "managed": True,
            "running": ok,
            "pid": pid if ok else None,
            "detail": (
                f"auto-started loopback sshd on 127.0.0.1:{port} (pid {pid}, log {self.proc_manager.log_file})"
                if ok
                else f"failed to start loopback sshd on 127.0.0.1:{port} (see {self.proc_manager.log_file})"
            ),
        }

    def stop(self) -> bool:
        return self.proc_manager.stop()


def sanitize_host_summary(raw: Any) -> str:
    """Sanitize host_summary to safe ASCII subset [A-Za-z0-9._/| -] and clamp to 64 chars."""
    import re as _re
    s = str(raw or "").strip()
    if not s:
        return ""
    s = _re.sub(r"[^A-Za-z0-9._/| -]+", "", s)
    s = _re.sub(r"\s+", " ", s).strip()
    return s[:64]


def _detect_ram_gb() -> int:
    try:
        with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        kb = int(parts[1])
                        return max(1, int(round(kb / (1024 * 1024))))
    except Exception:
        pass
    try:
        if hasattr(os, "sysconf"):
            pages = os.sysconf("SC_PHYS_PAGES")
            page_size = os.sysconf("SC_PAGE_SIZE")
            if pages > 0 and page_size > 0:
                return max(1, int(round((pages * page_size) / (1024 ** 3))))
    except Exception:
        pass
    return 0


def _detect_gpu_label(
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    run_fn: Callable[..., Any] = subprocess.run,
) -> str:
    """Probe nvidia-smi (PATH then /usr/local/nvidia/bin/nvidia-smi) and return compact GPU label."""
    import re as _re
    smi = which_fn("nvidia-smi")
    if not smi and Path("/usr/local/nvidia/bin/nvidia-smi").is_file():
        smi = "/usr/local/nvidia/bin/nvidia-smi"
    if not smi:
        return "none"
    try:
        proc = run_fn(
            [smi, "--query-gpu=name", "--format=csv,noheader"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if getattr(proc, "returncode", 1) != 0:
            return "none"
        lines = [ln.strip() for ln in str(getattr(proc, "stdout", "") or "").splitlines() if ln.strip()]
        if not lines:
            return "none"
        first = _re.sub(r"^(?:NVIDIA|Tesla|GeForce)\s+", "", lines[0], flags=_re.IGNORECASE).strip()
        first = _re.sub(r"^(?:Tesla|GeForce)\s+", "", first, flags=_re.IGNORECASE).strip()
        first = _re.sub(r"[^A-Za-z0-9._-]+", "", first)[:12] or "GPU"
        if len(lines) > 1:
            suffix = f"x{len(lines)}"
            return f"{first[: max(1, 12 - len(suffix))]}{suffix}"
        return first
    except Exception:
        return "none"


def collect_host_summary(
    hostname_fn: Callable[[], str] = socket.gethostname,
    cpu_count_fn: Callable[[], Optional[int]] = os.cpu_count,
    ram_gb_fn: Callable[[], int] = _detect_ram_gb,
    gpu_fn: Callable[[], str] = _detect_gpu_label,
) -> str:
    """Collect compact, safe host fingerprint '<short_host> | <cores>c/<ram>G/<gpu>' (<=64 chars, never raises)."""
    try:
        raw_host = str(hostname_fn() or "host").strip().split(".")[0][:20] or "host"
    except Exception:
        raw_host = "host"
    try:
        cores = int(cpu_count_fn() or 1)
    except Exception:
        cores = 1
    try:
        ram_gb = int(ram_gb_fn() or 0)
    except Exception:
        ram_gb = 0
    try:
        gpu = str(gpu_fn() or "none").strip() or "none"
    except Exception:
        gpu = "none"
    return sanitize_host_summary(f"{raw_host} | {cores}c/{ram_gb}G/{gpu}")
