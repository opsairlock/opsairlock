"""100% local, read-only VPS production posture checker (zero network calls)."""

from __future__ import annotations

import os
import re
import shutil
import socket
import stat
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import HARDENING_SERVICE_URL
from .config import env_file_path

HIGH_RISK_DB_PORTS = {
    5432: "PostgreSQL",
    6379: "Redis",
    3306: "MySQL/MariaDB",
    27017: "MongoDB",
}


def _default_run(cmd: List[str]) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return proc.stdout + "\n" + proc.stderr
    except (OSError, subprocess.SubprocessError):
        return ""


def check_sshd_config(sshd_text: Optional[str] = None) -> Dict[str, str]:
    if sshd_text is None:
        p = Path("/etc/ssh/sshd_config")
        if not p.exists():
            return {
                "id": "SSH_ROOT_PASSWORD_AUTH",
                "status": "GREEN",
                "detail": "/etc/ssh/sshd_config not found (skipped).",
            }
        try:
            sshd_text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return {
                "id": "SSH_ROOT_PASSWORD_AUTH",
                "status": "YELLOW",
                "detail": "Unable to read /etc/ssh/sshd_config (run with sufficient permissions).",
            }
        conf_d = Path("/etc/ssh/sshd_config.d")
        if conf_d.is_dir():
            for drop_in in sorted(conf_d.glob("*.conf")):
                try:
                    sshd_text += "\n" + drop_in.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    pass

    risky = []
    for raw in sshd_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"^PermitRootLogin\s+yes\b", line, re.IGNORECASE):
            risky.append("PermitRootLogin yes")
        if re.match(r"^PasswordAuthentication\s+yes\b", line, re.IGNORECASE):
            risky.append("PasswordAuthentication yes")

    if risky:
        return {
            "id": "SSH_ROOT_PASSWORD_AUTH",
            "status": "RED",
            "detail": f"Weak SSH host settings active: {', '.join(risky)}.",
        }
    return {
        "id": "SSH_ROOT_PASSWORD_AUTH",
        "status": "GREEN",
        "detail": "Root login and password authentication are not explicitly enabled.",
    }


def check_firewall(runner: Callable[[List[str]], str] = _default_run) -> Dict[str, str]:
    if shutil.which("ufw"):
        out = runner(["ufw", "status"])
        if "Status: active" in out:
            return {
                "id": "FIREWALL_ACTIVE",
                "status": "GREEN",
                "detail": "UFW firewall is active.",
            }
        return {
            "id": "FIREWALL_ACTIVE",
            "status": "RED",
            "detail": "UFW is installed but not active.",
        }
    if shutil.which("nft"):
        out = runner(["nft", "list", "ruleset"])
        if "table " in out:
            return {
                "id": "FIREWALL_ACTIVE",
                "status": "GREEN",
                "detail": "nftables ruleset detected.",
            }
    return {
        "id": "FIREWALL_ACTIVE",
        "status": "YELLOW",
        "detail": "No active UFW/nftables firewall confirmed.",
    }


def check_exposed_db_ports(ss_output: Optional[str] = None) -> Dict[str, str]:
    if ss_output is None:
        ss_output = _default_run(["ss", "-tln"]) if shutil.which("ss") else ""

    exposed: List[str] = []
    for line in ss_output.splitlines():
        for port, name in HIGH_RISK_DB_PORTS.items():
            if re.search(rf"(0\.0\.0\.0|\*|\[::\]|::):{port}\b", line):
                exposed.append(f"{name} (:{port})")

    if exposed:
        return {
            "id": "EXPOSED_DB_PORTS",
            "status": "RED",
            "detail": f"Database ports bound to public interface: {', '.join(sorted(set(exposed)))}.",
        }
    return {
        "id": "EXPOSED_DB_PORTS",
        "status": "GREEN",
        "detail": "No high-risk database ports (5432/6379/3306/27017) exposed publicly.",
    }


def check_env_perms(home: Optional[Path] = None) -> Dict[str, str]:
    path = env_file_path(home)
    if not path.exists():
        return {
            "id": "AIRLOCK_ENCRYPTION_KEY_PERMS",
            "status": "YELLOW",
            "detail": ".env.airlock not initialized yet (run 'opsairlock init').",
        }
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode == 0o600:
        return {
            "id": "AIRLOCK_ENCRYPTION_KEY_PERMS",
            "status": "GREEN",
            "detail": ".env.airlock permissions locked to 0600.",
        }
    return {
        "id": "AIRLOCK_ENCRYPTION_KEY_PERMS",
        "status": "RED",
        "detail": f".env.airlock permissions are {oct(mode)}; expected 0o600.",
    }


def check_backup_cron(cron_text: Optional[str] = None) -> Dict[str, str]:
    if cron_text is None:
        cron_text = _default_run(["crontab", "-l"]) if shutil.which("crontab") else ""
    if re.search(r"(backup|pg_dump|restic|borg)", cron_text, re.IGNORECASE):
        return {
            "id": "BACKUP_CRON_DETECTED",
            "status": "GREEN",
            "detail": "Local backup job detected in crontab.",
        }
    return {
        "id": "BACKUP_CRON_DETECTED",
        "status": "YELLOW",
        "detail": "No automated backup job (backup/pg_dump/restic/borg) detected in user crontab.",
    }




def check_sshd_listening(
    ss_output: Optional[str] = None,
    host: str = "127.0.0.1",
    port: int = 22,
    tcp_probe: Optional[Callable[[str, int], bool]] = None,
) -> Dict[str, str]:
    """Verify local sshd is listening on port 22 (required for native Warpgate loopback SSH)."""
    if ss_output is not None:
        if re.search(rf"(0\.0\.0\.0|127\.0\.0\.1|\*|\[::\]|::1?):{port}\b", ss_output):
            return {
                "id": "SSHD_LISTENING",
                "status": "GREEN",
                "detail": f"Local SSH daemon is listening on port {port}.",
            }
        return {
            "id": "SSHD_LISTENING",
            "status": "YELLOW",
            "detail": f"No SSH daemon detected on port {port}. Start sshd (e.g. 'service ssh start' or '/usr/sbin/sshd') before granting SSH passes.",
        }

    def _default_probe(h: str, p: int) -> bool:
        try:
            with socket.create_connection((h, p), timeout=1.5):
                return True
        except OSError:
            return False

    probe = tcp_probe or _default_probe
    if probe(host, port):
        return {
            "id": "SSHD_LISTENING",
            "status": "GREEN",
            "detail": f"Local SSH daemon is reachable at {host}:{port}.",
        }
    return {
        "id": "SSHD_LISTENING",
        "status": "YELLOW",
        "detail": f"Local SSH daemon is not reachable at {host}:{port}. Start sshd (e.g. 'service ssh start' or '/usr/sbin/sshd') before granting SSH passes.",
    }


def run_doctor(
    home: Optional[Path] = None,
    sshd_text: Optional[str] = None,
    ss_output: Optional[str] = None,
    cron_text: Optional[str] = None,
    runner: Callable[[List[str]], str] = _default_run,
) -> Dict[str, Any]:
    checks = [
        check_sshd_config(sshd_text=sshd_text),
        check_sshd_listening(ss_output=ss_output),
        check_firewall(runner=runner),
        check_exposed_db_ports(ss_output=ss_output),
        check_env_perms(home=home),
        check_backup_cron(cron_text=cron_text),
    ]
    has_risks = any(c["status"] in ("RED", "YELLOW") for c in checks)
    return {
        "checks": checks,
        "has_risks": has_risks,
        "overall": "RED"
        if any(c["status"] == "RED" for c in checks)
        else ("YELLOW" if has_risks else "GREEN"),
    }


def render_doctor(result: Dict[str, Any]) -> str:
    lines = ["=== OpsAirlock Local Security Doctor (100% Local Read-Only) ==="]
    for item in result["checks"]:
        lines.append(f"  [{item['status']:6}] {item['id']}: {item['detail']}")
    if result["has_risks"]:
        lines.append("")
        lines.append(
            "Note: Production risks detected on this host. Need zero-data-contact "
            f"production hardening (n8n, Supabase, Docker)? -> {HARDENING_SERVICE_URL}"
        )
    return "\n".join(lines)
