import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from opsairlock.cli import main


class TestCLIFlow(unittest.TestCase):
    def test_end_to_end_offline_cli_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_home = os.environ.get("OPSAIRLOCK_HOME")
            os.environ["OPSAIRLOCK_HOME"] = tmp
            try:
                # 1. init --dry-run
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main([
                        "init",
                        "--host", "bastion.test.local",
                        "--proxy", "caddy",
                        "--non-interactive",
                        "--dry-run",
                    ])
                self.assertEqual(rc, 0)
                self.assertTrue((Path(tmp) / ".env.airlock").exists())
                self.assertTrue((Path(tmp) / "docker-compose.yml").exists())
                self.assertTrue((Path(tmp) / "Caddyfile.airlock").exists())
                compose_txt = (Path(tmp) / "docker-compose.yml").read_text(encoding="utf-8")
                self.assertNotIn(":2222", compose_txt)

                # 2. grant human --dry-run
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["grant", "human", "--ttl", "4h", "--name", "alice", "--dry-run"])
                self.assertEqual(rc, 0)
                self.assertIn("human-ops-alice", buf.getvalue())
                self.assertIn("Secured by OpsAirlock", buf.getvalue())

                # 3. grant agent --dry-run
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["grant", "agent", "--ttl", "2h", "--name", "claude", "--dry-run"])
                self.assertEqual(rc, 0)
                self.assertIn("agent-ops-claude", buf.getvalue())
                self.assertIn("opsairlock-mcp", buf.getvalue())

                # 4. status
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["status"])
                self.assertEqual(rc, 0)
                self.assertIn("Active Grants : 2", buf.getvalue())

                # 5. audit with offline fixture + export
                fixture_path = Path(tmp) / "fixture.json"
                fixture_path.write_text(
                    json.dumps({
                        "sessions": [{"session_id": "s1", "actor": "agent-ops-claude", "channel": "AGENT_SSH"}],
                        "commands": [{"session_id": "s1", "actor": "agent-ops-claude", "channel": "AGENT_SSH", "command": "rm -rf /"}],
                    }),
                    encoding="utf-8",
                )
                export_path = Path(tmp) / "digest.md"
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["audit", "--input-file", str(fixture_path), "--export", str(export_path), "--dry-run"])
                self.assertEqual(rc, 0)
                self.assertIn("[RED - CRITICAL]", buf.getvalue())
                self.assertTrue(export_path.exists())
                self.assertIn("DESTRUCTIVE_OPS", export_path.read_text(encoding="utf-8"))

                # 6. revoke --all --dry-run
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["revoke", "--all", "--dry-run"])
                self.assertEqual(rc, 0)
                self.assertIn("[dry-run] Would revoke access for 'human-ops-alice'", buf.getvalue())
                self.assertIn("[dry-run] Would revoke access for 'agent-ops-claude'", buf.getvalue())
            finally:
                if old_home is None:
                    os.environ.pop("OPSAIRLOCK_HOME", None)
                else:
                    os.environ["OPSAIRLOCK_HOME"] = old_home


if __name__ == "__main__":
    unittest.main()
