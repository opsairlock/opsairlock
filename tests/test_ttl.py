import os
import stat
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from opsairlock.ttl import GrantRegistry, parse_ttl, schedule_auto_revoke


class TestTTLAndRegistry(unittest.TestCase):
    def test_parse_ttl_valid(self):
        self.assertEqual(parse_ttl("30m"), timedelta(minutes=30))
        self.assertEqual(parse_ttl("4h"), timedelta(hours=4))
        self.assertEqual(parse_ttl("7d"), timedelta(days=7))

    def test_parse_ttl_invalid_or_out_of_range(self):
        for bad in ["1m", "4m", "31d", "abc", "0h", "-5h"]:
            with self.assertRaises(ValueError):
                parse_ttl(bad)

    def test_grant_registry_lifecycle_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = Path(tmp) / "grants.json"
            reg = GrantRegistry(path=reg_path)
            t0 = datetime(2026, 12, 3, 10, 0, 0, tzinfo=timezone.utc)

            rec = reg.add_grant(
                username="agent-ops-1234",
                mode="agent",
                target="prod-server",
                ttl_str="2h",
                note="Check docker logs",
                now=t0,
            )
            self.assertEqual(rec["expires_at"], "2026-12-03T12:00:00Z")
            self.assertEqual(stat.S_IMODE(os.stat(reg_path).st_mode), 0o600)
            self.assertTrue(reg.has_active_agent_grants())

            # Before expiration
            self.assertEqual(len(reg.list_expired(now=t0 + timedelta(hours=1))), 0)
            # After expiration
            expired = reg.list_expired(now=t0 + timedelta(hours=2, seconds=1))
            self.assertEqual(len(expired), 1)
            self.assertEqual(expired[0]["username"], "agent-ops-1234")

            # Revoke
            self.assertTrue(reg.mark_revoked("agent-ops-1234", now=t0 + timedelta(hours=2)))
            self.assertFalse(reg.has_active_agent_grants())
            self.assertEqual(len(reg.list_active()), 0)

    def test_schedule_auto_revoke_dry_run(self):
        res = schedule_auto_revoke("human-ops-abcd", 7200, dry_run=True)
        self.assertEqual(res["scheduler"], "dry-run")
        self.assertIn("revoke human-ops-abcd", res["command"])


if __name__ == "__main__":
    unittest.main()
