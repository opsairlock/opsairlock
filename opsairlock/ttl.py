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

from .config import grants_file_path

TTL_PATTERN = re.compile(r"^(\d+)([mhd])$")
MIN_TTL_SECONDS = 5 * 60          # 5m
MAX_TTL_SECONDS = 30 * 24 * 3600  # 30d


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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

    def _save(self, records: List[Dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        os.chmod(self.path, 0o600)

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
    ) -> Dict[str, Any]:
        delta = parse_ttl(ttl_str)
        created = now or utc_now()
        expires = created + delta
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
        records = self._load()
        records.append(record)
        self._save(records)
        return record

    def list_all(self) -> List[Dict[str, Any]]:
        return self._load()

    def list_active(self) -> List[Dict[str, Any]]:
        return [r for r in self._load() if r.get("status") == "active"]

    def list_expired(self, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        ref = now or utc_now()
        expired = []
        for rec in self.list_active():
            if parse_iso_utc(rec["expires_at"]) <= ref:
                expired.append(rec)
        return expired

    def mark_revoked(
        self,
        username: str,
        now: Optional[datetime] = None,
    ) -> bool:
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

    if shutil.which("systemd-run"):
        unit_name = f"opsairlock-revoke-{username}"
        cmd = [
            "systemd-run",
            "--user",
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
        run_at = utc_now() + timedelta(seconds=ttl_seconds)
        cron_line = (
            f"{run_at.minute} {run_at.hour} {run_at.day} {run_at.month} * "
            f"{cli_bin} revoke --expired # opsairlock:{username}"
        )
        existing = subprocess.run(
            ["crontab", "-l"], capture_output=True, text=True
        )
        current = existing.stdout if existing.returncode == 0 else ""
        updated = current.rstrip("\n") + "\n" + cron_line + "\n"
        proc = subprocess.run(
            ["crontab", "-"], input=updated, capture_output=True, text=True
        )
        if proc.returncode == 0:
            return {"scheduler": "crontab", "entry": cron_line}

    return {
        "scheduler": "manual-sweep",
        "hint": f"Run '{cli_bin} revoke --expired' periodically via cron.",
    }
