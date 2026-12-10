import importlib.machinery
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from opsairlock.approval import ApprovalClient
from opsairlock.cli import _cmd_daemon
from opsairlock.config import save_env
from opsairlock.daemon import execute_mcp_command
from opsairlock.mcp_server import OpsAirlockMCPServer
from opsairlock.sandbox import build_sandbox_plan
from opsairlock.ttl import GrantRegistry, iso_utc, utc_now
from datetime import timedelta


def _load_priv_helper():
    helper_path = Path(__file__).resolve().parent.parent / "bin" / "opsairlock-priv-helper"
    loader = importlib.machinery.SourceFileLoader("opsairlock_priv_helper_v0510", str(helper_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestV0510P0AuditFixes(unittest.TestCase):
    def test_daemon_loads_mcp_policy_from_env_airlock(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            save_env(
                {
                    "OPSAIRLOCK_ROUTER_URL": "https://router.opsairlock.com",
                    "OPSAIRLOCK_ROUTER_TOKEN": "tok_test_123",
                    "OPSAIRLOCK_MCP_APPROVAL_MODE": "all",
                    "OPSAIRLOCK_MCP_ALLOWED_PREFIXES": "ls,cat",
                },
                home=home,
            )
            captured = {}

            def fake_loop(client, **kwargs):
                captured["mode"] = os.environ.get("OPSAIRLOCK_MCP_APPROVAL_MODE")
                captured["prefixes"] = os.environ.get("OPSAIRLOCK_MCP_ALLOWED_PREFIXES")
                return 0

            ns = mock.MagicMock(poll_interval=0.1, once=True)
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}, clear=False):
                os.environ.pop("OPSAIRLOCK_MCP_APPROVAL_MODE", None)
                os.environ.pop("OPSAIRLOCK_MCP_ALLOWED_PREFIXES", None)
                with mock.patch("opsairlock.cli.run_daemon_loop", side_effect=fake_loop):
                    rc = _cmd_daemon(ns)
            self.assertEqual(rc, 0)
            self.assertEqual(captured["mode"], "all")
            self.assertEqual(captured["prefixes"], "ls,cat")

    def test_daemon_policy_all_and_mcp_server_approval_handshake_no_deadlock(self):
        with tempfile.TemporaryDirectory() as td:
            reg = GrantRegistry(Path(td) / "grants.json")
            reg.add_grant("agent-ops-a1", "agent", "prod-agent-ops-a1", "1h")

            class FakeApprovalClient(ApprovalClient):
                def __init__(self):
                    super().__init__(router_url="https://router.opsairlock.com", router_token="oat_test")
                    self.approvals = {}
                    self.request_calls = 0

                def request_approval(self, actor, channel, command, rule_ids, severity):
                    self.request_calls += 1
                    req_id = f"apr_{self.request_calls}"
                    self.approvals[req_id] = (actor, command)
                    return {"verdict": "APPROVED", "approved": True, "request_id": req_id}

                def consume_approval(self, approval_id, actor, command):
                    return self.approvals.pop(approval_id, None) == (actor, command)

                def execute_via_router(self, actor, command, timeout=30, poll_interval=0.5, approval_id=""):
                    res = execute_mcp_command(
                        [actor, str(timeout), command, approval_id],
                        registry=reg,
                        approval_client=self,
                        command_runner=lambda u, c, t: {"exit_code": 0, "stdout": f"ran:{c}", "stderr": ""},
                    )
                    return json.loads(res["result_text"])

            fake_client = FakeApprovalClient()
            mcp = OpsAirlockMCPServer(
                user="agent-ops-a1",
                host="router.opsairlock.com",
                target="prod-agent-ops-a1",
                audit_log=Path(td) / "mcp_audit.jsonl",
                approval_client=fake_client,
            )
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_MCP_APPROVAL_MODE": "all"}, clear=False):
                out = mcp.execute_remote_command("ls -la")
            self.assertEqual(out["exit_code"], 0)
            self.assertEqual(out["stdout"], "ran:ls -la")
            self.assertEqual(fake_client.request_calls, 1)

    def test_workspace_profile_uses_non_destructive_setfacl_and_cleans_up_on_teardown(self):
        plan = build_sandbox_plan("workspace", "human-ops-w1", workdir="/srv/myapp")
        flat = " ".join(" ".join(c) for c in plan["commands"])
        self.assertNotIn("chown -R", flat)
        self.assertIn("setfacl -R -P -m u:human-ops-w1:rwX /srv/myapp", flat)
        self.assertIn("setfacl -R -P -d -m u:human-ops-w1:rwX /srv/myapp", flat)

        mod = _load_priv_helper()
        with tempfile.TemporaryDirectory() as td:
            prov_cmds = []
            td_cmds = []
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_WORKSPACE_STATE_DIR": td}, clear=False):
                mod.handle_provision(
                    {"username": "human-ops-w1", "profile": "workspace", "workdir": "/srv/myapp"},
                    runner=lambda cmd, input_text=None: prov_cmds.append(cmd),
                )
                prov_flat = " ".join(" ".join(c) for c in prov_cmds)
                self.assertNotIn("chown -R", prov_flat)
                self.assertIn("setfacl -R -P -m u:human-ops-w1:rwX /srv/myapp", prov_flat)

                mod.handle_teardown("human-ops-w1", runner=lambda cmd: td_cmds.append(cmd))
                td_flat = " ".join(" ".join(c) for c in td_cmds)
                self.assertIn("setfacl -R -P -x u:human-ops-w1 /srv/myapp", td_flat)
                self.assertIn("setfacl -R -P -d -x u:human-ops-w1 /srv/myapp", td_flat)


if __name__ == "__main__":
    unittest.main()
