"""Contract tests for OpsAirlock v0.6.10 (airlock_exec timeout 1..120 alignment, poll_job log_path, local wait_sec)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.jobs import jobs_dir_for_user, poll_local_job
from opsairlock.mcp_server import OpsAirlockMCPServer


class _FakeApprovalClient:
    def __init__(self, responses):
        self.is_configured = True
        self._responses = list(responses)
        self.calls = []

    def poll_job_via_router(self, actor: str, job_id: str, tail_lines: int = 50):
        self.calls.append((actor, job_id, tail_lines))
        if len(self._responses) > 1:
            return self._responses.pop(0)
        return self._responses[0]


class V063SpecTests(unittest.TestCase):
    def test_version_alignment_0_6_3(self):
        root = Path(__file__).resolve().parent.parent
        self.assertEqual(__version__, "0.6.10")
        self.assertIn('version = "0.6.10"', (root / "pyproject.toml").read_text(encoding="utf-8"))
        sj = json.loads((root / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(sj["version"], "0.6.10")
        self.assertEqual(sj["packages"][0]["version"], "0.6.10")
        self.assertIn("v0.6.10", (root / "install.sh").read_text(encoding="utf-8"))

    def test_airlock_exec_timeout_schema_and_clamping(self):
        srv = OpsAirlockMCPServer(dry_run=True)
        tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tools = {t["name"]: t for t in tools_resp["result"]["tools"]}
        self.assertIn("1..120", tools["airlock_exec"]["inputSchema"]["properties"]["timeout"]["description"])
        self.assertIn("wait_sec", tools["poll_job"]["inputSchema"]["properties"])

        captured = []
        def _fake_exec(command, timeout=30):
            captured.append(timeout)
            return {"exit_code": 0, "stdout": "ok", "stderr": ""}

        with mock.patch.object(srv, "execute_remote_command", side_effect=_fake_exec):
            srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "airlock_exec", "arguments": {"command": "echo hi", "timeout": 90}}})
            srv.handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "airlock_exec", "arguments": {"command": "echo hi", "timeout": 500}}})
        self.assertEqual(captured, [90, 120])

        bad = srv.handle_request({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "airlock_exec", "arguments": {"command": "echo hi", "timeout": "abc"}}})
        self.assertEqual(bad["error"]["code"], -32602)
        self.assertIn("1 and 120", bad["error"]["message"])

    def test_poll_local_job_includes_log_path_only_on_success(self):
        with tempfile.TemporaryDirectory() as td:
            jdir = Path(jobs_dir_for_user("u1", base_dir=td))
            jdir.mkdir(mode=0o700, parents=True, exist_ok=True)
            jid = "job_0123456789ab"
            (jdir / f"{jid}.meta.json").write_text(json.dumps({
                "job_id": jid,
                "actor": "agent-ops-1",
                "status": "exited",
                "exit_code": 0,
                "started_at": "2026-12-21T00:00:00+00:00",
                "ended_at": "2026-12-21T00:00:05+00:00",
                "log_truncated": False,
            }), encoding="utf-8")
            (jdir / f"{jid}.log").write_text("line1\nline2\n", encoding="utf-8")

            res = poll_local_job("u1", "agent-ops-1", jid, tail_lines=10, base_dir=td)
            self.assertEqual(res["log_path"], f"{jdir}/{jid}.log")
            self.assertEqual(res["status"], "exited")
            self.assertEqual(res["tail_output"], "line1\nline2")

            err = poll_local_job("u1", "agent-ops-1", "bad", base_dir=td)
            self.assertEqual(err["error_code"], "INVALID_JOB_ID")
            self.assertNotIn("log_path", err)

            nf = poll_local_job("u1", "agent-ops-1", "job_ffffffffffff", base_dir=td)
            self.assertEqual(nf["error_code"], "JOB_NOT_FOUND")
            self.assertNotIn("log_path", nf)

    def test_poll_job_wait_sec_default_zero_calls_once(self):
        fake = _FakeApprovalClient([{"job_id": "job_0123456789ab", "status": "running", "exit_code": None}])
        srv = OpsAirlockMCPServer(dry_run=False, approval_client=fake)
        res = srv.poll_job("job_0123456789ab", tail_lines=50, wait_sec=0)
        self.assertEqual(res["status"], "running")
        self.assertEqual(len(fake.calls), 1)

    def test_poll_job_wait_sec_exits_early_when_finished(self):
        fake = _FakeApprovalClient([
            {"job_id": "job_0123456789ab", "status": "running", "exit_code": None},
            {"job_id": "job_0123456789ab", "status": "exited", "exit_code": 0, "tail_output": "done"},
        ])
        srv = OpsAirlockMCPServer(dry_run=False, approval_client=fake)
        with mock.patch("opsairlock.mcp_server.time.sleep") as m_sleep:
            res = srv.poll_job("job_0123456789ab", tail_lines=50, wait_sec=15)
        self.assertEqual(res["status"], "exited")
        self.assertEqual(res["tail_output"], "done")
        self.assertEqual(len(fake.calls), 2)
        self.assertEqual(m_sleep.call_count, 1)

    def test_poll_job_wait_sec_returns_running_on_deadline_without_error(self):
        fake = _FakeApprovalClient([{"job_id": "job_0123456789ab", "status": "running", "exit_code": None}])
        srv = OpsAirlockMCPServer(dry_run=False, approval_client=fake)
        clock = [100.0]
        def _fake_mono():
            return clock[0]
        def _fake_sleep(sec):
            clock[0] += sec

        with mock.patch("opsairlock.mcp_server.time.monotonic", side_effect=_fake_mono),              mock.patch("opsairlock.mcp_server.time.sleep", side_effect=_fake_sleep):
            resp = srv.handle_request({
                "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                "params": {"name": "poll_job", "arguments": {"job_id": "job_0123456789ab", "wait_sec": 2}},
            })
        self.assertFalse(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(payload["status"], "running")
        self.assertGreaterEqual(len(fake.calls), 2)

    def test_poll_job_wait_sec_error_early_exit_and_validation(self):
        fake = _FakeApprovalClient([{"exit_code": 2, "error_code": "JOB_NOT_FOUND", "stderr": "missing"}])
        srv = OpsAirlockMCPServer(dry_run=False, approval_client=fake)
        with mock.patch("opsairlock.mcp_server.time.sleep") as m_sleep:
            res = srv.poll_job("job_0123456789ab", wait_sec=30)
        self.assertEqual(res["error_code"], "JOB_NOT_FOUND")
        self.assertEqual(len(fake.calls), 1)
        m_sleep.assert_not_called()

        bad = srv.handle_request({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": {"name": "poll_job", "arguments": {"job_id": "job_0123456789ab", "wait_sec": "x"}},
        })
        self.assertEqual(bad["error"]["code"], -32602)

        # Clamping wait_sec=999 -> 60 and dry_run does not sleep
        dry_srv = OpsAirlockMCPServer(dry_run=True)
        with mock.patch("opsairlock.mcp_server.time.sleep") as m_sleep2:
            r_dry = dry_srv.poll_job("job_0123456789ab", wait_sec=999)
        self.assertEqual(r_dry["transport"], "dry_run")
        m_sleep2.assert_not_called()


if __name__ == "__main__":
    unittest.main()
