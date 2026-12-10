"""v0.5.28 pre-launch security & logic regression tests."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import socket
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.audit_engine import classify_command
from opsairlock.cli import main as cli_main
from opsairlock.config import load_env, save_env, write_secret_file
from opsairlock.sandbox import audit_deploy_compose_risks
from opsairlock.ttl import GrantRegistry


def _load_priv_helper():
    helper_path = Path(__file__).resolve().parent.parent / "bin" / "opsairlock-priv-helper"
    loader = importlib.machinery.SourceFileLoader("opsairlock_priv_helper_v0515", str(helper_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestV0515SecurityAndLogicFixes(unittest.TestCase):
    def test_version_is_0_5_15(self):
        self.assertEqual(__version__, "0.5.28")

    def test_json_and_quoted_key_compose_rejected(self):
        helper = _load_priv_helper()
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td)
            (wd / "workspace").mkdir()
            json_compose = json.dumps({
                "services": {
                    "app": {
                        "image": "alpine",
                        "privileged": True,
                        "cap_add": ["SYS_ADMIN"],
                        "network_mode": "host",
                    }
                }
            })
            cf = wd / "docker-compose.yml"
            cf.write_text(json_compose, encoding="utf-8")

            warns = audit_deploy_compose_risks(cf)
            joined = " ".join(warns).lower()
            self.assertIn("privileged", joined)
            self.assertIn("cap_add", joined)
            self.assertIn("network_mode", joined)

            with self.assertRaises(ValueError):
                helper._validate_deploy_workdir_and_compose(str(wd))

    def test_relative_bind_mount_symlink_rejected(self):
        helper = _load_priv_helper()
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td)
            (wd / "workspace").mkdir()
            os.symlink("/etc", wd / "data")
            cf = wd / "docker-compose.yml"
            cf.write_text(
                "services:\n  app:\n    image: alpine\n    volumes:\n      - ./data:/mnt/data:ro\n",
                encoding="utf-8",
            )
            warns = audit_deploy_compose_risks(cf)
            self.assertTrue(any("symlink" in w.lower() or "escapes" in w.lower() for w in warns), warns)
            with self.assertRaises(ValueError):
                helper._validate_deploy_workdir_and_compose(str(wd))

    def test_priv_helper_rejects_ssh_symlink(self):
        helper = _load_priv_helper()
        with mock.patch.object(os.path, "islink", side_effect=lambda p: str(p).endswith("/authorized_keys")):
            with self.assertRaises(ValueError) as ctx:
                helper.handle_provision(
                    {
                        "username": "human-ops-test",
                        "profile": "readonly",
                        "workdir": None,
                        "service_unit": None,
                        "bastion_pubkey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test@opsairlock",
                        "expire_date": None,
                    },
                    runner=lambda cmd, input_text=None: mock.Mock(returncode=0),
                )
            self.assertIn("Refusing symlink", str(ctx.exception))

    def test_ttl_list_expired_handles_offset_and_malformed_timestamps(self):
        with tempfile.TemporaryDirectory() as td:
            store = GrantRegistry(Path(td) / "grants.json")
            store._save([
                {
                    "username": "agent-ops-offset",
                    "status": "active",
                    "expires_at": "2020-01-01T00:00:00.123456+00:00",
                },
                {
                    "username": "agent-ops-bad",
                    "status": "active",
                    "expires_at": "not-a-timestamp",
                },
                {
                    "username": "agent-ops-future",
                    "status": "active",
                    "expires_at": "2099-01-01T00:00:00Z",
                },
            ])
            expired = store.list_expired()
            self.assertEqual([r["username"] for r in expired], ["agent-ops-offset"])

    def test_reinit_preserves_existing_router_and_policy_env(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            save_env(
                {
                    "OPSAIRLOCK_ROUTER_URL": "https://router.example.com",
                    "OPSAIRLOCK_ROUTER_TOKEN": "oar_keep_me_secret",
                    "OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "1",
                    "OPSAIRLOCK_ALLOWED_WORKDIRS": "/opt/app",
                    "OPSAIRLOCK_MCP_APPROVAL_MODE": "always",
                },
                home=home,
            )
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}):
                rc = cli_main(["init", "--non-interactive", "--dry-run"])
            self.assertEqual(rc, 0)
            after = load_env(home)
            self.assertEqual(after.get("OPSAIRLOCK_ROUTER_URL"), "https://router.example.com")
            self.assertEqual(after.get("OPSAIRLOCK_ROUTER_TOKEN"), "oar_keep_me_secret")
            self.assertEqual(after.get("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY"), "1")
            self.assertEqual(after.get("OPSAIRLOCK_ALLOWED_WORKDIRS"), "/opt/app")
            self.assertEqual(after.get("OPSAIRLOCK_MCP_APPROVAL_MODE"), "always")

    def test_audit_since_filters_old_events(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            now = datetime.now(timezone.utc)
            old_ts = (now - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
            new_ts = (now - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
            fixture = home / "fixture.json"
            fixture.write_text(
                json.dumps({
                    "sessions": [
                        {"session_id": "old-s", "actor": "agent-ops-1", "channel": "AGENT_SSH", "remote_ip": "1.2.3.4", "started_at": old_ts},
                        {"session_id": "new-s", "actor": "agent-ops-1", "channel": "AGENT_SSH", "remote_ip": "1.2.3.4", "started_at": new_ts},
                    ],
                    "commands": [
                        {"session_id": "old-s", "actor": "agent-ops-1", "channel": "AGENT_SSH", "command": "cat /etc/shadow", "timestamp": old_ts},
                        {"session_id": "new-s", "actor": "agent-ops-1", "channel": "AGENT_SSH", "command": "ls -la", "timestamp": new_ts},
                    ],
                }),
                encoding="utf-8",
            )
            out_json = home / "out.json"
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}):
                rc = cli_main(["audit", "--input-file", str(fixture), "--since", "24h", "--format", "json", "--export", str(out_json), "--dry-run"])
            self.assertEqual(rc, 0)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(rep["summary"]["total_sessions"], 1)
            self.assertEqual(rep["summary"]["total_commands"], 1)
            self.assertEqual(rep["summary"]["warning_count"], 0)

    def test_write_secret_file_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "real.txt"
            target.write_text("original", encoding="utf-8")
            link = Path(td) / "link.txt"
            os.symlink(target, link)
            with self.assertRaises(OSError):
                write_secret_file(link, "overwritten")
            self.assertEqual(target.read_text(encoding="utf-8"), "original")

    def test_audit_engine_catches_shell_obfuscation(self):
        for cmd in (
            "cat$IFS/etc/passwd",
            "echo cm0gLXJmIC8= | base64 -d | xargs sh -c",
            "cat /etc/shad?w",
        ):
            findings = classify_command(cmd)
            self.assertTrue(any(f["severity"] == "CRITICAL" for f in findings), f"Missed {cmd}: {findings}")

if __name__ == "__main__":
    unittest.main()
