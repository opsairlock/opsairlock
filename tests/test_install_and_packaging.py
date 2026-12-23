import io
import os
import tempfile
import unittest
import unittest.mock
from contextlib import redirect_stdout
from pathlib import Path

from opsairlock.cli import main
from opsairlock.sandbox import apply_sandbox_plan, build_sandbox_plan, teardown_sandbox_user


class TestInstallPackagingAndRealSandbox(unittest.TestCase):
    def test_pyproject_and_install_script_present(self):
        root = Path(__file__).resolve().parent.parent
        pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('name = "opsairlock"', pyproject)
        self.assertIn('version = "0.6.10"', pyproject)
        self.assertIn('dependencies = ["PyYAML>=6.0"]', pyproject)
        self.assertIn('opsairlock = "opsairlock.cli:main"', pyproject)
        self.assertIn('opsairlock-mcp = "opsairlock.mcp_server:main"', pyproject)
        self.assertTrue((root / "install.sh").exists())

    def test_unified_install_command_generates_systemd_unit_and_config(self):
        with tempfile.TemporaryDirectory(prefix="opsairlock-test-") as tmp:
            old_home = os.environ.get("OPSAIRLOCK_HOME")
            os.environ["OPSAIRLOCK_HOME"] = tmp
            try:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main([
                        "install",
                        "--proxy", "router",
                        "--channel", "slack",
                        "--token", "oar_preissued_tok",
                        "--non-interactive",
                        "--dry-run",
                    ])
                self.assertEqual(rc, 0)
                out = buf.getvalue()
                self.assertIn("Setup complete!", out)
                self.assertIn("/airlock", out)
                unit_file = Path(tmp) / "opsairlock-daemon.service"
                self.assertTrue(unit_file.exists())
                from opsairlock.cli import _resolve_opsairlock_bin
                self.assertIn(f"ExecStart={_resolve_opsairlock_bin()} daemon", unit_file.read_text(encoding="utf-8"))
                env_txt = (Path(tmp) / ".env.airlock").read_text(encoding="utf-8")
                self.assertIn("OPSAIRLOCK_ROUTER_TOKEN=oar_preissued_tok", env_txt)
            finally:
                if old_home is None:
                    os.environ.pop("OPSAIRLOCK_HOME", None)
                else:
                    os.environ["OPSAIRLOCK_HOME"] = old_home

    def test_sandbox_apply_and_teardown_commands(self):
        plan = build_sandbox_plan("deploy", "human-ops-z9", workdir="/srv/n8n", service_unit="caddy")
        calls = []
        apply_sandbox_plan(
            plan,
            bastion_pubkey="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey opsairlock",
            runner=lambda cmd, input_text=None: calls.append((cmd, input_text)),
        )
        flat = [" ".join(c[0]) for c in calls]
        self.assertTrue(any("useradd" in line for line in flat))
        self.assertTrue(any("/etc/sudoers.d/opsairlock-human-ops-z9" in line for line in flat))
        self.assertTrue(any("/home/human-ops-z9/.ssh/authorized_keys" in line for line in flat))

        td_calls = []
        teardown_sandbox_user("human-ops-z9", runner=lambda cmd: td_calls.append(" ".join(cmd)))
        self.assertTrue(any("usermod -L human-ops-z9" in line for line in td_calls))
        self.assertTrue(any("rm -f /etc/sudoers.d/opsairlock-human-ops-z9" in line for line in td_calls))



    def test_symlink_realpath_and_uninstall_dry_run(self):
        root = Path(__file__).resolve().parent.parent
        bin_txt = (root / "bin" / "opsairlock").read_text(encoding="utf-8")
        self.assertIn("os.path.realpath(__file__)", bin_txt)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["uninstall", "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertIn("uninstalled", buf.getvalue())


    def test_mcp_registry_metadata_compliance(self):
        import json
        root = Path(__file__).resolve().parent.parent
        sj = json.loads((root / "server.json").read_text(encoding="utf-8"))
        self.assertLessEqual(len(sj["description"]), 100)
        self.assertEqual(sj["version"], "0.6.10")
        self.assertEqual(sj["packages"][0]["version"], "0.6.10")
        readme = (root / "README.md").read_text(encoding="utf-8")
        self.assertIn("mcp-name: io.github.opsairlock/opsairlock-mcp", readme)


    def test_daemon_uses_dynamic_version_and_mcp_supports_version_flag(self):
        import io
        from contextlib import redirect_stdout
        from opsairlock import __version__
        from opsairlock.mcp_server import main as mcp_main

        root = Path(__file__).resolve().parent.parent
        daemon_src = (root / "opsairlock" / "daemon.py").read_text(encoding="utf-8")
        self.assertIn('f"OpsAirlock-CLI/{__version__}"', daemon_src)
        self.assertNotIn("OpsAirlock-CLI/0.", daemon_src)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mcp_main(["--version"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(), f"opsairlock-mcp {__version__}")

    def test_oidc_release_workflow_present(self):
        root = Path(__file__).resolve().parent.parent
        wf = (root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("pypa/gh-action-pypi-publish@release/v1", wf)
        self.assertIn("mcp-publisher login github-oidc", wf)
        self.assertIn("id-token: write", wf)


    def test_default_install_uses_zero_port_router_mode(self):
        from opsairlock.cli import main as cli_main
        with tempfile.TemporaryDirectory(prefix="opsairlock-test-") as tmp:
            old_home = os.environ.get("OPSAIRLOCK_HOME")
            os.environ["OPSAIRLOCK_HOME"] = tmp
            try:
                rc = cli_main(["install", "--skip-connect", "--dry-run"])
                self.assertEqual(rc, 0)
                env_txt = (Path(tmp) / ".env.airlock").read_text(encoding="utf-8")
                compose_txt = (Path(tmp) / "docker-compose.yml").read_text(encoding="utf-8")
                self.assertIn("PROXY_MODE=router", env_txt)
                self.assertIn("127.0.0.1:8888:8888", compose_txt)
                self.assertNotIn("0.0.0.0:", compose_txt)
                self.assertFalse((Path(tmp) / "Caddyfile.airlock").exists())
            finally:
                if old_home is None:
                    os.environ.pop("OPSAIRLOCK_HOME", None)
                else:
                    os.environ["OPSAIRLOCK_HOME"] = old_home

    def test_explicit_config_file_enables_standalone_port(self):
        from opsairlock.cli import main as cli_main
        with tempfile.TemporaryDirectory(prefix="opsairlock-test-") as tmp:
            old_home = os.environ.get("OPSAIRLOCK_HOME")
            os.environ["OPSAIRLOCK_HOME"] = tmp
            try:
                (Path(tmp) / ".env.airlock").write_text(
                    "PROXY_MODE=standalone\nEXTERNAL_HOST=1.2.3.4\nEXTERNAL_PORT=8899\n",
                    encoding="utf-8",
                )
                rc = cli_main(["install", "--skip-connect", "--dry-run"])
                self.assertEqual(rc, 0)
                compose_txt = (Path(tmp) / "docker-compose.yml").read_text(encoding="utf-8")
                self.assertIn("0.0.0.0:8899:8888", compose_txt)
            finally:
                if old_home is None:
                    os.environ.pop("OPSAIRLOCK_HOME", None)
                else:
                    os.environ["OPSAIRLOCK_HOME"] = old_home


    def test_connect_updates_external_host_to_assigned_subdomain_in_router_mode(self):
        import argparse
        from unittest.mock import patch
        from opsairlock.cli import _cmd_connect, main as cli_main
        from opsairlock.config import load_env

        with tempfile.TemporaryDirectory(prefix="opsairlock-test-") as tmp:
            old_home = os.environ.get("OPSAIRLOCK_HOME")
            os.environ["OPSAIRLOCK_HOME"] = tmp
            try:
                self.assertEqual(cli_main(["install", "--skip-connect", "--dry-run"]), 0)
                self.assertEqual(load_env(Path(tmp))["EXTERNAL_HOST"], "router.opsairlock.com")
                conn_args = argparse.Namespace(
                    router_url="https://router.opsairlock.com",
                    channel="slack",
                    token=None,
                    poll_interval=0.01,
                    timeout=5.0,
                )
                fake_paired = {
                    "token": "oar_test_tok",
                    "subdomain": "srv-demo99",
                    "channel_user": "U123",
                }
                with patch("opsairlock.cli.ApprovalClient.start_pairing", return_value=fake_paired),                      patch("opsairlock.cli.subprocess.run"),                      patch("opsairlock.cli._wait_until_ready", return_value=True):
                    rc = _cmd_connect(conn_args)
                self.assertEqual(rc, 0)
                updated = load_env(Path(tmp))
                self.assertEqual(updated["EXTERNAL_HOST"], "srv-demo99.opsairlock.com")
                self.assertEqual(updated["EXTERNAL_PORT"], "443")
            finally:
                if old_home is None:
                    os.environ.pop("OPSAIRLOCK_HOME", None)
                else:
                    os.environ["OPSAIRLOCK_HOME"] = old_home


    def test_install_and_connect_always_restart_systemd_daemon(self):
        root = Path(__file__).resolve().parent.parent
        cli_src = (root / "opsairlock" / "cli.py").read_text(encoding="utf-8") + "\n" + (root / "opsairlock" / "runtime.py").read_text(encoding="utf-8")
        self.assertNotIn('"enable", "--now"', cli_src)
        self.assertGreaterEqual(cli_src.count('"restart", "opsairlock-daemon.service"'), 2)


    def test_mcp_exec_via_router_https_443_and_backtick_sanitization(self):
        from unittest.mock import patch
        from opsairlock.approval import ApprovalClient
        from opsairlock.daemon import execute_mcp_command
        from opsairlock.mcp_server import OpsAirlockMCPServer
        from opsairlock.ttl import GrantRegistry

        ac = ApprovalClient(
            router_url="` https://router.opsairlock.com/ `",
            router_token="`<oar_tok_123>`",
            server_label="`prod-server`",
        )
        self.assertEqual(ac.router_url, "https://router.opsairlock.com")
        self.assertEqual(ac.router_token, "oar_tok_123")
        self.assertEqual(ac.server_label, "prod-server")

        with tempfile.TemporaryDirectory(prefix="opsairlock-test-") as tmp:
            audit_path = Path(tmp) / "mcp-audit.jsonl"
            srv = OpsAirlockMCPServer(
                host="s-demo.opsairlock.com",
                user="agent-ops-1",
                target="prod-server",
                audit_log=audit_path,
                dry_run=False,
                approval_client=ac,
            )
            with patch.object(
                ac,
                "execute_via_router",
                return_value={"exit_code": 0, "stdout": "/dev/vda1 40G\n", "stderr": ""},
            ) as mock_exec:
                res = srv.execute_remote_command("df -h", timeout=10)
            mock_exec.assert_called_once_with(actor="agent-ops-1", command="df -h", timeout=10)
            self.assertEqual(res["transport"], "router_https_443")
            self.assertEqual(res["exit_code"], 0)
            self.assertIn("/dev/vda1 40G", res["stdout"])

            reg = GrantRegistry(Path(tmp) / "grants.json")
            reg.add_grant("agent-ops-1", "agent", "prod-server", "1h", profile="readonly")
            ok_out = execute_mcp_command(
                ["agent-ops-1", "10", "df -h"],
                registry=reg,
                command_runner=lambda u, c, t: {"exit_code": 0, "stdout": f"{u}:{c}", "stderr": ""},
            )
            self.assertEqual(ok_out["status"], "COMPLETED")
            self.assertIn("agent-ops-1:df -h", ok_out["result_text"])

            bad_out = execute_mcp_command(["agent-ops-revoked", "10", "df -h"], registry=reg)
            self.assertEqual(bad_out["status"], "FAILED")
            self.assertIn("126", bad_out["result_text"])


    def test_approval_client_execute_via_router_real_http_roundtrip(self):
        import json
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from opsairlock.approval import ApprovalClient

        seen = {"auth_headers": []}

        class MockRouterHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                seen["auth_headers"].append(self.headers.get("Authorization"))
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"exec_id": "cmd_test1", "status": "PENDING", "echo": body}).encode("utf-8"))

            def do_GET(self):
                seen["auth_headers"].append(self.headers.get("Authorization"))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                payload = json.dumps({"exit_code": 0, "stdout": "Filesystem / 20G\n", "stderr": ""})
                self.wfile.write(json.dumps({"exec_id": "cmd_test1", "status": "COMPLETED", "result_text": payload}).encode("utf-8"))

        srv = HTTPServer(("127.0.0.1", 0), MockRouterHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            ac = ApprovalClient(router_url=f"http://127.0.0.1:{srv.server_address[1]}", router_token="oar_live_tok")
            res = ac.execute_via_router(actor="agent-ops-1", command="df -h", timeout=10, poll_interval=0.05)
            self.assertEqual(res["exit_code"], 0)
            self.assertIn("Filesystem / 20G", res["stdout"])
            self.assertEqual(seen["auth_headers"], ["Bearer oar_live_tok", "Bearer oar_live_tok"])
        finally:
            srv.shutdown()
            srv.server_close()


    def test_cross_platform_tls_context_and_router_handover_omits_2222(self):
        from opsairlock.approval import OS_CA_BUNDLE_CANDIDATES, build_tls_context
        from opsairlock.handover import render_agent_handover

        self.assertIn("/etc/ssl/cert.pem", OS_CA_BUNDLE_CANDIDATES)
        self.assertIn("/etc/ssl/certs/ca-certificates.crt", OS_CA_BUNDLE_CANDIDATES)
        ctx = build_tls_context()
        self.assertGreater(ctx.cert_store_stats().get("x509_ca", 0), 0)

        card_router = render_agent_handover(
            host="s-abc123.opsairlock.com",
            ssh_port=2222,
            username="agent-ops-1",
            password="pw",
            target="prod-server",
            expires_at="2026-12-08T00:00:00Z",
            router_url="https://router.opsairlock.com",
            router_token="oar_tok",
        )
        self.assertIn("Zero-Port HTTPS 443", card_router)
        self.assertNotIn("ssh -p 2222", card_router)

        card_direct = render_agent_handover(
            host="203.0.113.10",
            ssh_port=2222,
            username="agent-ops-1",
            password="pw",
            target="prod-server",
            expires_at="2026-12-08T00:00:00Z",
        )
        self.assertIn("ssh -p 2222", card_direct)


    def test_direct_ssh_ephemeral_key_identities_only_and_warpgate_pubkey_api(self):
        import base64
        from unittest.mock import MagicMock
        from opsairlock.handover import render_agent_handover
        from opsairlock.mcp_server import OpsAirlockMCPServer
        from opsairlock.warpgate_api import WarpgateClient

        wg = WarpgateClient("https://127.0.0.1:8080", admin_password="pw")
        wg._authenticated = True
        wg._request = MagicMock(return_value={"id": "pk-1"})
        wg.add_public_key_credential("usr-123", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest comment", label="opsairlock-agent")
        wg._request.assert_called_once_with(
            "POST",
            "/@warpgate/admin/api/users/usr-123/credentials/public-keys",
            {"label": "opsairlock-agent", "openssh_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest comment"},
        )

        fake_b64 = base64.b64encode(b"-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n-----END OPENSSH PRIVATE KEY-----\n").decode("ascii")
        card = render_agent_handover(
            host="203.0.113.10",
            ssh_port=3000,
            username="agent-ops-z1",
            password="pw",
            target="prod-server",
            expires_at="2026-12-08T00:00:00Z",
            router_url="https://router.opsairlock.com",
            router_token="oar_tok",
            direct_transport=True,
            ssh_key_b64=fake_b64,
        )
        self.assertIn('"OPSAIRLOCK_TRANSPORT": "ssh"', card)
        self.assertIn('"OPSAIRLOCK_SSH_KEY_B64":', card)

        with tempfile.TemporaryDirectory(prefix="opsairlock-test-") as tmp:
            old_b64 = os.environ.get("OPSAIRLOCK_SSH_KEY_B64")
            old_tr = os.environ.get("OPSAIRLOCK_TRANSPORT")
            os.environ["OPSAIRLOCK_SSH_KEY_B64"] = fake_b64
            os.environ["OPSAIRLOCK_TRANSPORT"] = "ssh"
            try:
                srv = OpsAirlockMCPServer(
                    host="203.0.113.10",
                    ssh_port=3000,
                    user="agent-ops-z1",
                    target="prod-server",
                    audit_log=Path(tmp) / "mcp-audit.jsonl",
                )
                cmd = srv._build_direct_ssh_cmd("df -h")
                self.assertIn("-i", cmd)
                self.assertIn("IdentitiesOnly=yes", cmd)
                key_idx = cmd.index("-i") + 1
                key_path = Path(cmd[key_idx])
                self.assertTrue(key_path.exists())
                self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
            finally:
                if old_b64 is None:
                    os.environ.pop("OPSAIRLOCK_SSH_KEY_B64", None)
                else:
                    os.environ["OPSAIRLOCK_SSH_KEY_B64"] = old_b64
                if old_tr is None:
                    os.environ.pop("OPSAIRLOCK_TRANSPORT", None)
                else:
                    os.environ["OPSAIRLOCK_TRANSPORT"] = old_tr


    def test_grant_agent_uses_scoped_warpgate_target_name(self):
        import io
        from contextlib import redirect_stdout
        from opsairlock.cli import main as cli_main

        with tempfile.TemporaryDirectory(prefix="opsairlock-test-") as tmp:
            old_home = os.environ.get("OPSAIRLOCK_HOME")
            os.environ["OPSAIRLOCK_HOME"] = tmp
            try:
                self.assertEqual(cli_main(["install", "--proxy", "standalone", "--host", "203.0.113.10", "--port", "8080", "--agent-ssh-port", "3000", "--skip-connect", "--dry-run"]), 0)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(["grant", "agent", "--name", "z9", "--ttl", "1h", "--dry-run"])
                self.assertEqual(rc, 0)
                out = buf.getvalue()
                self.assertIn('"OPSAIRLOCK_TARGET": "prod-server-agent-ops-z9"', out)
                self.assertIn("agent-ops-z9:prod-server-agent-ops-z9@203.0.113.10", out)
            finally:
                if old_home is None:
                    os.environ.pop("OPSAIRLOCK_HOME", None)
                else:
                    os.environ["OPSAIRLOCK_HOME"] = old_home


    def test_warpgate_enable_ssh_auto_accept_updates_parameters_api(self):
        from unittest.mock import MagicMock
        from opsairlock.warpgate_api import WarpgateClient

        wg = WarpgateClient("https://127.0.0.1:8080", admin_password="pw")
        wg._authenticated = True
        calls = []

        def fake_req(method, path, payload=None, allow_conflict=False):
            calls.append((method, path, payload))
            if method == "GET":
                return {"allow_own_credential_management": True, "ssh_host_key_verification": "Prompt"}
            return {}

        wg._request = fake_req
        wg.enable_ssh_auto_accept()
        self.assertEqual(calls[0][0], "GET")
        self.assertEqual(calls[0][1], "/@warpgate/admin/api/parameters")
        self.assertEqual(calls[1][0], "PUT")
        self.assertEqual(calls[1][1], "/@warpgate/admin/api/parameters")
        self.assertEqual(calls[1][2]["ssh_host_key_verification"], "AutoAccept")


    def test_revoke_prints_four_dimension_verification_commands(self):
        import io
        from contextlib import redirect_stdout
        from opsairlock.cli import main as cli_main

        with tempfile.TemporaryDirectory(prefix="opsairlock-test-") as tmp:
            old_home = os.environ.get("OPSAIRLOCK_HOME")
            os.environ["OPSAIRLOCK_HOME"] = tmp
            try:
                self.assertEqual(cli_main(["install", "--skip-connect", "--dry-run"]), 0)
                with unittest.mock.patch.dict(os.environ, {"OPSAIRLOCK_SLACK_DISPATCH": "1"}):
                    self.assertEqual(cli_main(["grant", "agent", "--name", "r1", "--ttl", "1h", "--dry-run"]), 0)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(["revoke", "--all", "--dry-run"])
                self.assertEqual(rc, 0)
                out = buf.getvalue()
                self.assertIn("Verify Clean Teardown", out)
                self.assertIn("Temp OS users", out)
                self.assertIn("Residual processes", out)
                self.assertIn("Temp sudoers rules", out)
                self.assertIn("Listening ports", out)
                from opsairlock.sandbox import list_os_sandbox_users, teardown_sandbox_user
                cmds = teardown_sandbox_user("human-ops-test", runner=lambda c: None)
                self.assertIn(["sudo", "pkill", "-9", "-u", "human-ops-test"], cmds)
                self.assertIn(["sudo", "userdel", "-r", "-f", "human-ops-test"], cmds)
                fake_passwd = Path(tmp) / "passwd"
                fake_passwd.write_text("root:x:0:0::/root:/bin/bash\nagent-ops-ca6f:x:1002:1002::/home/agent-ops-ca6f:/bin/bash\n", encoding="utf-8")
                self.assertEqual(list_os_sandbox_users(str(fake_passwd)), ["agent-ops-ca6f"])
            finally:
                if old_home is None:
                    os.environ.pop("OPSAIRLOCK_HOME", None)
                else:
                    os.environ["OPSAIRLOCK_HOME"] = old_home



    def test_glama_smithery_and_dockerfile_metadata_present(self):
        import json
        root = Path(__file__).resolve().parent.parent
        glama = json.loads((root / "glama.json").read_text(encoding="utf-8"))
        self.assertEqual(glama["$schema"], "https://glama.ai/mcp/schemas/server.json")
        self.assertIn("wu00112238", glama["maintainers"])
        smithery = (root / "smithery.yaml").read_text(encoding="utf-8")
        self.assertIn("type: stdio", smithery)
        self.assertIn("opsairlock-mcp", smithery)
        dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn('ENTRYPOINT ["opsairlock-mcp"]', dockerfile)

if __name__ == "__main__":
    unittest.main()
