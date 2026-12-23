import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from opsairlock.daemon import (
    _resolve_sandbox_initial_cwd,
    _run_jobs_cli_as_user,
    execute_mcp_command,
)


class _StubRegistry:
    def __init__(self, grant):
        self._grant = grant

    def list_active(self):
        return [self._grant]


class TestV0610SandboxCwd(unittest.TestCase):
    def test_resolve_sandbox_initial_cwd_total_function(self):
        self.assertEqual(_resolve_sandbox_initial_cwd(None), "/tmp")
        self.assertEqual(_resolve_sandbox_initial_cwd({}), "/tmp")
        self.assertEqual(
            _resolve_sandbox_initial_cwd({"profile": "readonly", "workdir": "/srv/opsairlock-work"}),
            "/tmp",
        )
        self.assertEqual(
            _resolve_sandbox_initial_cwd({"profile": "workspace", "workdir": "/srv/opsairlock-work"}),
            "/srv/opsairlock-work",
        )
        self.assertEqual(
            _resolve_sandbox_initial_cwd({"profile": "deploy", "workdir": "/srv/opsairlock-work"}),
            "/srv/opsairlock-work/workspace",
        )
        self.assertEqual(
            _resolve_sandbox_initial_cwd({"profile": "deploy", "workdir": "relative/path"}),
            "/tmp",
        )

    @patch("opsairlock.daemon._append_daemon_mcp_audit")
    @patch("opsairlock.daemon.subprocess.run")
    def test_execute_mcp_command_sets_tmp_cwd_and_passes_sandbox_dir(self, mock_run, _mock_audit):
        mock_proc = MagicMock(returncode=0, stdout="ok\n", stderr="")
        mock_run.return_value = mock_proc
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        grant = {
            "username": "agent-ops-cwd1",
            "status": "active",
            "expires_at": future,
            "profile": "deploy",
            "workdir": "/srv/opsairlock-work",
            "target": "prod-server",
        }
        res = execute_mcp_command(
            ["agent-ops-cwd1", "30", "pwd"],
            registry=_StubRegistry(grant),
        )
        self.assertEqual(res["status"], "COMPLETED")
        self.assertEqual(json.loads(res["result_text"])["exit_code"], 0)
        args, kwargs = mock_run.call_args
        self.assertEqual(kwargs.get("cwd"), "/tmp")
        cmd_list = args[0]
        self.assertEqual(cmd_list[-2], "pwd")
        self.assertEqual(cmd_list[-1], "/srv/opsairlock-work/workspace")
        self.assertIn('cd -- "$2" 2>/dev/null || cd /tmp', cmd_list[9])

    @patch("opsairlock.daemon.subprocess.run")
    def test_run_jobs_cli_as_user_sets_tmp_cwd(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout='{"ok": true}\n', stderr="")
        out = _run_jobs_cli_as_user("agent-ops-cwd2", ["status"])
        self.assertEqual(out, {"ok": True})
        _, kwargs = mock_run.call_args
        self.assertEqual(kwargs.get("cwd"), "/tmp")


if __name__ == "__main__":
    unittest.main()
