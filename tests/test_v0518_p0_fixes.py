"""Regression tests for OpsAirlock client v0.5.31 P0 fixes.

Covers:
- P0-2: Free-port install (`--proxy standalone` / `--proxy caddy`) completes cleanly
  without calling `_cmd_connect` or installing/starting the Router systemd daemon.
- P0-3 (Option A): Free-port direct SSH MCP (`OPSAIRLOCK_TRANSPORT=ssh` with no Router)
  executes OS-sandboxed commands directly without failing closed with `DENIED_NO_ROUTER`,
  while still auditing rule_ids. Router/default (`transport=auto`) stays strictly fail-closed.
- P0-4: Removed dead `opsairlock tunnel` CLI subcommand and `opsairlock/tunnel.py`.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.approval import ApprovalClient
from opsairlock.cli import build_parser, main as cli_main
from opsairlock.config import save_env
from opsairlock.handover import render_agent_handover
from opsairlock.mcp_server import OpsAirlockMCPServer


class TestV0518P0Fixes(unittest.TestCase):
    def test_version_is_0_5_18(self) -> None:
        self.assertEqual(__version__, "0.5.31")

    def test_p0_2_free_port_install_skips_connect_and_daemon(self) -> None:
        for proxy_mode in ("standalone", "caddy"):
            with self.subTest(proxy_mode=proxy_mode):
                with tempfile.TemporaryDirectory() as td:
                    home = Path(td)

                    def _fake_init(args):
                        save_env(
                            {
                                "PROXY_MODE": proxy_mode,
                                "PUBLIC_HOST": "vps.example.com",
                                "PUBLIC_PORT": "8443",
                                "LISTEN_PORT": "8888",
                            },
                            home=home,
                        )
                        return 0

                    with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": td}):
                        with mock.patch("opsairlock.cli._cmd_init", side_effect=_fake_init) as m_init:
                            with mock.patch("opsairlock.cli._cmd_connect") as m_conn:
                                with mock.patch("opsairlock.cli._install_systemd_daemon") as m_sysd:
                                    rc = cli_main([
                                        "install",
                                        "--proxy",
                                        proxy_mode,
                                        "--host",
                                        "vps.example.com",
                                        "--port",
                                        "8443",
                                    ])
                                    self.assertEqual(rc, 0)
                                    m_init.assert_called_once()
                                    m_conn.assert_not_called()
                                    m_sysd.assert_not_called()

    def test_p0_3_direct_ssh_free_port_mcp_allows_sandboxed_critical_and_secret_commands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit_log = Path(td) / "mcp_audit.jsonl"
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_TRANSPORT": "ssh"}, clear=False):
                srv = OpsAirlockMCPServer(
                    host="vps.example.com",
                    ssh_port=2222,
                    user="agent-ops-deploy",
                    target="prod-agent-ops-deploy",
                    audit_log=audit_log,
                    dry_run=False,
                    approval_client=ApprovalClient(router_url="", router_token=""),
                )
            fake_proc = mock.Mock(returncode=0, stdout="restarted\n", stderr="")
            with mock.patch("opsairlock.mcp_server.subprocess.run", return_value=fake_proc) as m_run:
                res1 = srv.execute_remote_command("sudo docker compose restart")
                self.assertEqual(res1["exit_code"], 0)
                self.assertEqual(res1["verdict"], "ALLOWED_LOCAL_SANDBOX")
                self.assertEqual(res1["stdout"], "restarted\n")

                res2 = srv.execute_remote_command("cat /opt/app/.env")
                self.assertEqual(res2["exit_code"], 0)
                self.assertEqual(res2["verdict"], "ALLOWED_LOCAL_SANDBOX")
                self.assertEqual(m_run.call_count, 2)

            lines = [json.loads(ln) for ln in audit_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[0]["verdict"], "ALLOWED_LOCAL_SANDBOX")
            self.assertTrue(len(lines[0]["rule_ids"]) > 0)
            self.assertIn("SECRET_ACCESS", lines[1]["rule_ids"])

    def test_p0_3_non_ssh_transport_without_router_remains_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit_log = Path(td) / "mcp_audit.jsonl"
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_TRANSPORT": "auto"}, clear=False):
                srv = OpsAirlockMCPServer(
                    host="vps.example.com",
                    ssh_port=2222,
                    user="agent-ops-auto",
                    target="prod-agent-ops-auto",
                    audit_log=audit_log,
                    dry_run=False,
                    approval_client=ApprovalClient(router_url="", router_token=""),
                )
            with mock.patch("opsairlock.mcp_server.subprocess.run") as m_run:
                res = srv.execute_remote_command("sudo docker compose restart")
                self.assertEqual(res["exit_code"], 126)
                self.assertEqual(res["verdict"], "DENIED_NO_ROUTER")
                m_run.assert_not_called()

    def test_p0_3_direct_ssh_with_router_configured_still_requires_approval(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit_log = Path(td) / "mcp_audit.jsonl"
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_TRANSPORT": "ssh"}, clear=False):
                srv = OpsAirlockMCPServer(
                    host="vps.example.com",
                    ssh_port=2222,
                    user="agent-ops-hybrid",
                    target="prod-agent-ops-hybrid",
                    audit_log=audit_log,
                    dry_run=False,
                    approval_client=ApprovalClient(
                        router_url="https://router.opsairlock.com",
                        router_token="oat_test_token",
                    ),
                )
            with mock.patch.object(
                srv.approval_client,
                "request_approval",
                return_value={"approved": False, "verdict": "DENIED_BY_HUMAN", "reason": "Denied in Slack"},
            ) as m_apr:
                res = srv.execute_remote_command("sudo docker compose restart")
                self.assertEqual(res["exit_code"], 126)
                self.assertEqual(res["verdict"], "DENIED_BY_HUMAN")
                m_apr.assert_called_once()

    def test_p0_3_handover_notice_reflects_free_port_direct_ssh(self) -> None:
        card = render_agent_handover(
            host="vps.example.com",
            ssh_port=2222,
            username="agent-ops-local",
            password="pw",
            target="prod-agent-ops-local",
            expires_at="2026-12-10T00:00:00Z",
            profile="deploy",
            workdir="/opt/app",
            direct_transport=True,
        )
        self.assertIn("Free-port direct SSH mode", card)
        self.assertIn('"OPSAIRLOCK_TRANSPORT": "ssh"', card)

    def test_p0_4_tunnel_subcommand_and_module_removed(self) -> None:
        parser = build_parser()
        with self.assertRaises(SystemExit) as ctx:
            parser.parse_args(["tunnel"])
        self.assertEqual(ctx.exception.code, 2)
        tunnel_mod = Path(__file__).resolve().parent.parent / "opsairlock" / "tunnel.py"
        self.assertFalse(tunnel_mod.exists())


if __name__ == "__main__":
    unittest.main()
