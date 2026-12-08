import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from opsairlock.approval import ApprovalClient
from opsairlock.config import save_env, validate_uninstall_home, write_secret_file
from opsairlock.daemon import _build_safe_local_url, execute_mcp_command
from opsairlock.mcp_server import OpsAirlockMCPServer
from opsairlock.sandbox import apply_sandbox_plan, build_sandbox_plan, render_sudoers_whitelist, validate_workdir
from opsairlock.ttl import GrantRegistry
from opsairlock.ws_codec import MAX_WS_FRAME_BYTES, client_ws_handshake, read_ws_frame


class TestSecurityHardeningV040(unittest.TestCase):
    def test_deploy_profile_never_chowns_compose_dir_to_sandbox_user_and_no_logs_wildcard(self):
        plan = build_sandbox_plan("deploy", "agent-ops-1234", workdir="/srv/myapp")
        cmds = plan["commands"]
        # Root owns /srv/myapp and docker-compose.yml; sandbox user only owns /srv/myapp/workspace
        self.assertIn(["sudo", "chown", "root:root", "/srv/myapp"], cmds)
        self.assertIn(["sudo", "chown", "root:root", "/srv/myapp/docker-compose.yml"], cmds)
        self.assertIn(["sudo", "chown", "-R", "agent-ops-1234:agent-ops-1234", "/srv/myapp/workspace"], cmds)
        self.assertNotIn(["sudo", "chown", "-R", "agent-ops-1234:agent-ops-1234", "/srv/myapp"], cmds)
        sudoers = str(plan["sudoers_content"])
        self.assertNotIn("logs *", sudoers)
        self.assertIn("logs --tail=200", sudoers)

    def test_workdir_blocks_sudoers_injection_and_visudo_runs_before_install(self):
        for bad in ["/tmp/x, ALL, #", "/tmp/a b", "/srv/app\nALL", "/srv/../etc", "/etc", "/"]:
            with self.assertRaises(ValueError):
                validate_workdir(bad)
        plan = build_sandbox_plan("deploy", "agent-ops-v1", workdir="/srv/safe-app")
        executed = apply_sandbox_plan(plan, runner=lambda cmd, input_text=None: None)
        self.assertTrue(any(c[:3] == ["sudo", "visudo", "-cf"] for c in executed))
        self.assertTrue(any(c[:2] == ["sudo", "mv"] and c[-1] == "/etc/sudoers.d/opsairlock-agent-ops-v1" for c in executed))

    def test_daemon_proxy_blocks_ssrf_paths(self):
        base = "https://127.0.0.1:8888"
        self.assertEqual(_build_safe_local_url(base, "/@warpgate/api"), "https://127.0.0.1:8888/@warpgate/api")
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "@169.254.169.254/latest/meta-data/",
            "//169.254.169.254/latest",
            "/ok\r\nX-Injected: 1",
        ]:
            with self.assertRaises(ValueError):
                _build_safe_local_url(base, bad)

    def test_daemon_enforces_hitl_gate_on_critical_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg = GrantRegistry(Path(tmp) / "grants.json")
            reg.add_grant("agent-ops-h1", "agent", "prod-server", "1h", profile="readonly")
            # Missing approval_id -> MUST block CRITICAL command on daemon side
            res = execute_mcp_command(
                ["agent-ops-h1", "30", "cat ~/.ssh/authorized_keys"],
                registry=reg,
                command_runner=lambda u, c, t: {"exit_code": 0, "stdout": "LEAKED", "stderr": ""},
            )
            self.assertEqual(res["status"], "FAILED")
            parsed = json.loads(res["result_text"])
            self.assertEqual(parsed["exit_code"], 126)
            self.assertIn("HITL guardrail", parsed["stderr"])

            # With verified approval_id -> allowed
            class _FakeApprovedClient:
                def verify_approval(self, aid, actor, command):
                    return aid == "apr_ok" and actor == "agent-ops-h1"

            res_ok = execute_mcp_command(
                ["agent-ops-h1", "30", "cat ~/.ssh/authorized_keys", "apr_ok"],
                registry=reg,
                command_runner=lambda u, c, t: {"exit_code": 0, "stdout": "OK", "stderr": ""},
                approval_client=_FakeApprovedClient(),
            )
            self.assertEqual(res_ok["status"], "COMPLETED")

    def test_router_url_rejects_plaintext_http_for_remote_hosts(self):
        client = ApprovalClient(router_url="http://router.opsairlock.com", router_token="oar_test")
        with self.assertRaises(ValueError):
            client._validate_router_url_scheme()
        # Localhost HTTP remains allowed for local tests
        local_client = ApprovalClient(router_url="http://127.0.0.1:8787", router_token="oar_test")
        local_client._validate_router_url_scheme()

    def test_uninstall_blocks_root_and_unsafe_paths(self):
        for bad in [Path("/"), Path("/etc"), Path.home(), Path("/tmp/random-dir")]:
            with self.assertRaises(ValueError):
                validate_uninstall_home(bad)
        with tempfile.TemporaryDirectory(prefix="opsairlock-test-") as tmp:
            p = Path(tmp)
            self.assertEqual(validate_uninstall_home(p), p.resolve())

    def test_atomic_0600_permissions_and_mcp_invalid_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_p = Path(tmp) / "mcp-audit.jsonl"
            write_secret_file(log_p, "{\"ok\": true}\n", append=True)
            mode = stat.S_IMODE(os.stat(log_p).st_mode)
            self.assertEqual(mode, 0o600)

            srv = OpsAirlockMCPServer(host="127.0.0.1", user="agent-ops-1", target="t", dry_run=True, audit_log=log_p)
            resp = srv.handle_request({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "airlock_exec", "arguments": {"command": "id", "timeout": "not-an-int"}},
            })
            self.assertIn("error", resp)
            self.assertEqual(resp["error"]["code"], -32602)

    def test_ws_codec_rejects_oversized_frame_and_crlf_headers(self):
        import struct

        class _FakeSock:
            def __init__(self, data: bytes):
                self._buf = io.BytesIO(data)
            def recv(self, n: int) -> bytes:
                return self._buf.read(n)

        # Frame claiming 32 MiB payload (> 16 MiB limit)
        hdr = bytes([0x82, 127]) + struct.pack("!Q", MAX_WS_FRAME_BYTES + 1)
        with self.assertRaises(ValueError):
            read_ws_frame(_FakeSock(hdr))

        with self.assertRaises(ValueError):
            client_ws_handshake(_FakeSock(b""), "127.0.0.1:8888", "/bad\r\nInjected: 1")


if __name__ == "__main__":
    unittest.main()
