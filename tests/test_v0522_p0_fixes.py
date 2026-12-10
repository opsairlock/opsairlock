"""Regression tests for OpsAirlock client v0.5.31 P0 fixes.

Covers:
1. ApprovalClient.revoke_agent_tokens propagates transport/HTTP errors instead
   of silently returning 0, so `opsairlock revoke` records failure and exits 1
   when remote Router revocation fails.
2. write_secret_file(append=False) performs atomic temp-file + os.replace with
   0600 permissions and symlink rejection, preventing torn/truncated reads of
   grants.json under concurrent daemon readers and writers.
3. _cmd_grant runs schedule_auto_revoke BEFORE GrantRegistry.add_grant so a
   scheduler failure rolls back cleanly without leaving a ghost active grant.
4. audit_deploy_compose_risks fails closed (returns non-empty warning) when
   reading docker-compose.yml raises OSError.
5. Version alignment matches v0.5.31.
"""

from __future__ import annotations

import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.approval import ApprovalClient
from opsairlock.cli import main as cli_main
from opsairlock.config import save_env, write_secret_file
from opsairlock.sandbox import audit_deploy_compose_risks
from opsairlock.ttl import GrantRegistry


class TestV0522P0Fixes(unittest.TestCase):
    def test_version_alignment(self) -> None:
        self.assertEqual(__version__, "0.5.31")

    def test_revoke_agent_tokens_propagates_errors_and_cli_exits_nonzero(self) -> None:
        client = ApprovalClient(
            router_url="https://router.opsairlock.com",
            router_token="oar_test_token_1234567890",
            server_label="prod-server",
        )
        with mock.patch.object(client, "_request", side_effect=OSError("connection refused")):
            with self.assertRaises(OSError):
                client.revoke_agent_tokens(revoke_all=True)

        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            save_env(
                {
                    "PROXY_MODE": "router",
                    "EXTERNAL_HOST": "s-abcd1234.opsairlock.com",
                    "EXTERNAL_PORT": "443",
                    "LISTEN_PORT": "8888",
                    "TARGET_NAME": "prod-server",
                    "OPSAIRLOCK_ROUTER_URL": "https://router.opsairlock.com",
                    "OPSAIRLOCK_ROUTER_TOKEN": "oar_test_token_1234567890",
                },
                home=home,
            )
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}), \
                 mock.patch("opsairlock.approval.ApprovalClient._request", side_effect=OSError("router down")):
                rc = cli_main(["revoke", "--all"])
                self.assertEqual(rc, 1)

    def test_write_secret_file_atomic_replace_perms_and_concurrent_reads(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            secret = base / "secret.json"
            write_secret_file(secret, '{"k": 1}\n')
            self.assertEqual(stat.S_IMODE(os.stat(secret).st_mode), 0o600)
            self.assertEqual(secret.read_text(encoding="utf-8"), '{"k": 1}\n')

            # Must refuse overwriting a symlink
            target = base / "real.txt"
            target.write_text("keep", encoding="utf-8")
            link = base / "link.json"
            os.symlink(target, link)
            with self.assertRaises(OSError):
                write_secret_file(link, "overwrite")
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")

            # Concurrent GrantRegistry writes and unlocked reads must never see empty/corrupt JSON
            reg = GrantRegistry(path=base / "grants.json")
            reg.add_grant("human-ops-seed", "human", "prod", "1h")
            errors: list[Exception] = []
            stop = threading.Event()

            def _reader() -> None:
                while not stop.is_set():
                    try:
                        active = reg.list_active()
                        if not any(r.get("username") == "human-ops-seed" for r in active):
                            errors.append(AssertionError("Missing seed grant during concurrent write"))
                            return
                    except Exception as exc:
                        errors.append(exc)
                        return

            t = threading.Thread(target=_reader, daemon=True)
            t.start()
            try:
                for i in range(40):
                    uname = f"agent-ops-r{i:02d}"
                    reg.add_grant(uname, "agent", "prod", "1h")
                    reg.mark_revoked(uname)
            finally:
                stop.set()
                t.join(timeout=5.0)
            self.assertEqual(errors, [])

    def test_grant_rollback_leaves_zero_ghost_entries_on_scheduler_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            save_env(
                {
                    "PROXY_MODE": "router",
                    "EXTERNAL_HOST": "s-abcd1234.opsairlock.com",
                    "EXTERNAL_PORT": "443",
                    "LISTEN_PORT": "8888",
                    "TARGET_NAME": "prod-server",
                    "OPSAIRLOCK_ROUTER_URL": "https://router.opsairlock.com",
                    "OPSAIRLOCK_ROUTER_TOKEN": "oar_test_token_1234567890",
                },
                home=home,
            )
            env_patch = {
                "OPSAIRLOCK_HOME": str(home),
                "OPSAIRLOCK_SLACK_DISPATCH": "1",
            }
            with mock.patch.dict(os.environ, env_patch), \
                 mock.patch(
                     "opsairlock.cli.ApprovalClient.mint_agent_token_details",
                     return_value={"agent_token": "oat_temp123", "expires_at": "2027-01-01T00:00:00Z"},
                 ), \
                 mock.patch("opsairlock.cli.ApprovalClient.revoke_agent_tokens", return_value=1), \
                 mock.patch("opsairlock.cli.apply_sandbox_plan", return_value=[]), \
                 mock.patch("opsairlock.cli.teardown_sandbox_user", return_value=[]), \
                 mock.patch("opsairlock.cli.schedule_auto_revoke", side_effect=RuntimeError("cron failed")):
                rc = cli_main(["grant", "agent", "--name", "ghost1", "--ttl", "1h"])
                self.assertEqual(rc, 1)
                reg = GrantRegistry(path=home / "grants.json")
                self.assertEqual(reg.list_active(), [])
                self.assertEqual(reg.list_all(), [])

    def test_audit_deploy_compose_risks_fails_closed_on_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            compose = Path(td) / "docker-compose.yml"
            compose.write_text("services:\n  web:\n    image: nginx:alpine\n", encoding="utf-8")
            with mock.patch.object(Path, "read_text", side_effect=PermissionError("permission denied")):
                warnings = audit_deploy_compose_risks(compose)
            self.assertTrue(warnings)
            self.assertTrue(any("fail-closed" in w.lower() for w in warnings))


if __name__ == "__main__":
    unittest.main()
