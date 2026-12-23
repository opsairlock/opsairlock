"""TTL duration parsing, local grant registry, and auto-revoke scheduling."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import grants_file_path, write_secret_file

TTL_PATTERN = re.compile(r"^(\d+)([mhd])$")
MIN_TTL_SECONDS = 5 * 60          # 5m
MAX_TTL_SECONDS = 30 * 24 * 3600  # 30d


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(ts: str) -> datetime:
    s = str(ts or "").strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_iso_utc(raw: str) -> datetime:
    return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def parse_ttl(ttl_str: str) -> timedelta:
    """Parse duration strings like 30m, 4h, 7d within [5m, 30d]."""
    match = TTL_PATTERN.match(ttl_str.strip().lower())
    if not match:
        raise ValueError(
            f"Invalid TTL '{ttl_str}'. Use <number><m|h|d>, e.g., 30m, 4h, 2d."
        )
    amount = int(match.group(1))
    unit = match.group(2)
    multiplier = {"m": 60, "h": 3600, "d": 86400}[unit]
    seconds = amount * multiplier
    if seconds < MIN_TTL_SECONDS or seconds > MAX_TTL_SECONDS:
        raise ValueError(
            f"TTL '{ttl_str}' out of range. Allowed range is 5m to 30d."
        )
    return timedelta(seconds=seconds)


class GrantRegistry:
    """Persists active and revoked time-boxed grants in grants.json (0600)."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path or grants_file_path()

    def _load(self) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        raw = self.path.read_text(encoding="utf-8").strip()
        if not raw:
            return []
        data = json.loads(raw)
        return data if isinstance(data, list) else []

    def _with_lock(self, fn):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        try:
            import fcntl
            with open(lock_path, "a+", encoding="utf-8") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
                try:
                    return fn()
                finally:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        except ImportError:
            return fn()

    def _save(self, records: List[Dict[str, Any]]) -> None:
        write_secret_file(self.path, json.dumps(records, indent=2) + "\n")

    def add_grant(
        self,
        username: str,
        mode: str,
        target: str,
        ttl_str: str,
        profile: str = "readonly",
        workdir: Optional[str] = None,
        note: str = "",
        now: Optional[datetime] = None,
        expires_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        delta = parse_ttl(ttl_str)
        created = now or utc_now()
        expires = parse_iso(expires_at) if expires_at else (created + delta)
        record = {
            "username": username,
            "mode": mode,
            "target": target,
            "profile": profile,
            "workdir": workdir,
            "ttl": ttl_str,
            "created_at": iso_utc(created),
            "expires_at": iso_utc(expires),
            "status": "active",
            "revoked_at": None,
            "note": note,
        }
        def _do():
            records = self._load()
            records.append(record)
            self._save(records)
            return record
        return self._with_lock(_do)

    def list_all(self) -> List[Dict[str, Any]]:
        return self._load()

    def list_active(self) -> List[Dict[str, Any]]:
        return [r for r in self._load() if r.get("status") == "active"]

    def list_expired(self, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        ref = now or utc_now()
        expired = []
        for rec in self.list_active():
            raw_exp = rec.get("expires_at")
            if not raw_exp:
                continue
            try:
                exp_dt = parse_iso(str(raw_exp))
            except ValueError:
                continue
            if exp_dt <= ref:
                expired.append(rec)
        return expired

    def mark_revoked(
        self,
        username: str,
        now: Optional[datetime] = None,
    ) -> bool:
        def _do():
            records = self._load()
            updated = False
            revoked_ts = iso_utc(now or utc_now())
            for rec in records:
                if rec.get("username") == username and rec.get("status") == "active":
                    rec["status"] = "revoked"
                    rec["revoked_at"] = revoked_ts
                    updated = True
            if updated:
                self._save(records)
            return updated
        return self._with_lock(_do)

    def has_active_agent_grants(self) -> bool:
        return any(r.get("mode") == "agent" for r in self.list_active())


def schedule_auto_revoke(
    username: str,
    ttl_seconds: int,
    cli_bin: str = "opsairlock",
    dry_run: bool = False,
) -> Dict[str, str]:
    """Schedule automatic local revocation via systemd-run or crontab fallback."""
    if dry_run:
        return {
            "scheduler": "dry-run",
            "command": f"{cli_bin} revoke {username}",
            "delay_seconds": str(ttl_seconds),
        }

    if not re.match(r"^[a-zA-Z0-9._-]{1,48}$", username):
        raise ValueError(f"Unsafe username for auto-revoke scheduler: {username!r}")

    if shutil.which("systemd-run"):
        import secrets
        from .config import get_home
        unit_name = f"opsairlock-revoke-{username}-{secrets.token_hex(4)}"
        cmd = [
            "systemd-run",
            "--user",
            "--collect",
            f"--setenv=OPSAIRLOCK_HOME={get_home()}",
            f"--unit={unit_name}",
            f"--on-active={ttl_seconds}s",
            cli_bin,
            "revoke",
            username,
        ]
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            return {"scheduler": "systemd-run", "unit": unit_name}
        except subprocess.SubprocessError:
            pass
    if shutil.which("crontab"):
        import shlex
        from .config import get_home
        sweep_marker = "# opsairlock-auto-sweep"
        home_env = shlex.quote(str(get_home()))
        safe_bin = shlex.quote(cli_bin)
        cron_line = f"*/5 * * * * OPSAIRLOCK_HOME={home_env} {safe_bin} revoke --expired {sweep_marker}"
        existing = subprocess.run(
            ["crontab", "-l"], capture_output=True, text=True
        )
        current = existing.stdout if existing.returncode == 0 else ""
        kept = [
            ln for ln in current.splitlines()
            if ln.strip() and "# opsairlock:" not in ln and sweep_marker not in ln
        ]
        kept.append(cron_line)
        updated = "\n".join(kept) + "\n"
        proc = subprocess.run(
            ["crontab", "-"], input=updated, capture_output=True, text=True
        )
        if proc.returncode == 0:
            return {"scheduler": "crontab", "entry": cron_line}

    return {
        "scheduler": "manual-sweep",
        "hint": f"Run '{cli_bin} revoke --expired' periodically via cron.",
    }


def remove_auto_revoke_cron() -> bool:
    """Remove OpsAirlock auto-sweep entries from the current user crontab."""
    if not shutil.which("crontab"):
        return False
    existing = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    if existing.returncode != 0 or not existing.stdout.strip():
        return False
    orig_lines = existing.stdout.splitlines()
    kept = [
        ln for ln in orig_lines
        if "# opsairlock-auto-sweep" not in ln and "# opsairlock:" not in ln
    ]
    if len(kept) == len(orig_lines):
        return False
    updated = ("\n".join(kept) + "\n") if kept else ""
    proc = subprocess.run(["crontab", "-"], input=updated, capture_output=True, text=True)
    return proc.returncode == 0
