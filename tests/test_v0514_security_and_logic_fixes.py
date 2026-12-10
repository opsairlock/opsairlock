"""v0.5.14 pre-launch security & logic regression tests."""

from __future__ import annotations

import base64
import importlib.machinery
import importlib.util
import io
import json
import os
import socket
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.approval import ApprovalClient
from opsairlock.audit_engine import classify_command
from opsairlock.cli import main as cli_main
from opsairlock.daemon import _handle_http_proxy_item, run_daemon_loop
from opsairlock.mcp_server import OpsAirlockMCPServer
from opsairlock.sandbox import audit_deploy_compose_risks
from opsairlock.ttl import schedule_auto_revoke


def _load_priv_helper():
    helper_path = Path(__file__).resolve().parents[1] / "bin" / "opsairlock-priv-helper"
    loader = importlib.machinery.SourceFileLoader("opsairlock_priv_helper_v0514", str(helper_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestV0514SecurityAndLogicFixes(unittest.TestCase):
    def test_deploy_compose_blocks_all_absolute_and_home_bind_mounts(self) -> None:
        ph = _load_priv_helper()
        with tempfile.TemporaryDirectory() as td:
            # Put workdir under a realistic /srv-like path for sandbox.py and test priv-helper directly
            wd = Path(td) / "app"
            wd.mkdir()
            (wd / "workspace").mkdir()
            compose = wd / "docker-compose.yml"

            bad_cases = [
                # Short-syntax absolute paths outside /etc,/var etc.
                "services:\n  web:\n    image: nginx:alpine\n    volumes:\n      - /srv/myapp/workspace:/app\n",
                "services:\n  web:\n    image: nginx:alpine\n    volumes:\n      - /srv/myapp:/app\n",
                "services:\n  web:\n    image: nginx:alpine\n    volumes:\n      - /data/postgres:/var/lib/postgresql/data\n",
                "services:\n  web:\n    image: nginx:alpine\n    volumes:\n      - ~/secrets:/app/secrets\n",
                # Long-syntax absolute path
                "services:\n  web:\n    image: nginx:alpine\n    volumes:\n      - type: bind\n        source: /srv/myapp/workspace\n        target: /app\n",
                # Flow-style absolute path
                'services:\n  web:\n    image: nginx:alpine\n    volumes: ["/data/app:/app"]\n',
            ]
            for yaml_txt in bad_cases:
                compose.write_text(yaml_txt, encoding="utf-8")
                warns = audit_deploy_compose_risks(compose)
                self.assertTrue(warns, f"sandbox.py failed to block: {yaml_txt}")
                with self.assertRaises(ValueError, msg=f"priv-helper failed to block: {yaml_txt}"):
                    ph._validate_deploy_workdir_and_compose(str(wd))

            # Safe named volume and safe non-workspace relative file mount remain allowed
            safe_yaml = (
                "services:\n"
                "  web:\n"
                "    image: nginx:alpine\n"
                "    volumes:\n"
                "      - pgdata:/var/lib/postgresql/data\n"
                "      - ./nginx.conf:/etc/nginx/nginx.conf:ro\n"
                "volumes:\n"
                "  pgdata: {}\n"
            )
            compose.write_text(safe_yaml, encoding="utf-8")
            self.assertEqual(audit_deploy_compose_risks(compose), [])
            ph._validate_deploy_workdir_and_compose(str(wd))

    def test_priv_helper_teardown_checks_exit_codes_and_preserves_state_on_setfacl_fail(self) -> None:
        ph = _load_priv_helper()
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            state_dir.mkdir()
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_WORKSPACE_STATE_DIR": str(state_dir)}):
                ph._record_workspace_path("agent-ops-acl1", "/srv/demo")
                state_file = state_dir / "agent-ops-acl1.path"
                self.assertTrue(state_file.exists())

                def failing_setfacl_runner(cmd, input_text=None):
                    rc = 1 if os.path.basename(cmd[0]) == "setfacl" else 0
                    return subprocess.CompletedProcess(cmd, rc)

                with self.assertRaises(RuntimeError):
                    ph.handle_teardown("agent-ops-acl1", runner=failing_setfacl_runner)
                # State file MUST remain on disk so retry can remove ACLs
                self.assertTrue(state_file.exists())

                # When setfacl succeeds and userdel returns 6 (user already gone), teardown succeeds and cleans state file
                def ok_idempotent_runner(cmd, input_text=None):
                    rc = 6 if cmd[0] == "/usr/sbin/userdel" else 0
                    return subprocess.CompletedProcess(cmd, rc)

                ph.handle_teardown("agent-ops-acl1", runner=ok_idempotent_runner)
                self.assertFalse(state_file.exists())

                # userdel returning 8 (user currently logged in) MUST fail
                def failing_userdel_runner(cmd, input_text=None):
                    rc = 8 if cmd[0] == "/usr/sbin/userdel" else 0
                    return subprocess.CompletedProcess(cmd, rc)

                with self.assertRaises(RuntimeError):
                    ph.handle_teardown("agent-ops-acl1", runner=failing_userdel_runner)

    def test_priv_helper_provision_fails_closed_on_workspace_setfacl_error(self) -> None:
        ph = _load_priv_helper()
        seen = []

        def runner(cmd, input_text=None):
            seen.append(cmd)
            rc = 1 if os.path.basename(cmd[0]) == "setfacl" and "-m" in cmd else 0
            return subprocess.CompletedProcess(cmd, rc)

        with self.assertRaises(RuntimeError):
            ph.handle_provision(
                {"username": "agent-ops-wsf1", "profile": "workspace", "workdir": "/srv/app"},
                runner=runner,
            )
        # Verify teardown rollback ran
        self.assertTrue(any(c[0] == "/usr/sbin/userdel" for c in seen))

    def test_audit_engine_catches_home_ssh_and_rm_rf_wildcards(self) -> None:
        r1 = [m["rule_id"] for m in classify_command("cat /home/ubuntu/.ssh/id_rsa")]
        self.assertIn("SSH_KEY_TAMPER", r1)
        r2 = [m["rule_id"] for m in classify_command("echo x >> $HOME/.ssh/config")]
        self.assertIn("SSH_KEY_TAMPER", r2)
        r3 = [m["rule_id"] for m in classify_command("rm -rf *")]
        self.assertIn("DESTRUCTIVE_OPS", r3)
        r4 = [m["rule_id"] for m in classify_command("rm -rf /srv/myapp")]
        self.assertIn("DESTRUCTIVE_OPS", r4)

    def test_daemon_loop_survives_transient_poll_and_post_errors(self) -> None:
        calls = {"poll": 0, "post": 0}

        class _FlakyClient:
            is_configured = True
            def poll_next_command(self):
                calls["poll"] += 1
                if calls["poll"] == 1:
                    raise ConnectionError("502 Bad Gateway")
                if calls["poll"] == 2:
                    return {"cmd_id": "cmd_1", "action": "status", "args": []}
                raise KeyboardInterrupt("stop test loop")

            def post_command_result(self, cmd_id, status, result_text):
                calls["post"] += 1
                raise TimeoutError("transient post timeout")

        with mock.patch("opsairlock.daemon.time.sleep", return_value=None):
            with self.assertRaises(KeyboardInterrupt):
                run_daemon_loop(
                    _FlakyClient(),  # type: ignore[arg-type]
                    poll_interval=0.01,
                    once=False,
                    cli_runner=lambda argv: (0, "ok"),
                    local_base_url="",
                )
        self.assertEqual(calls["poll"], 3)
        self.assertEqual(calls["post"], 1)

    def test_daemon_http_proxy_handles_invalid_base64_cleanly(self) -> None:
        posted = []

        class _StubClient:
            def post_proxy_response(self, req_id, status, headers, body_b64):
                posted.append((req_id, status, base64.b64decode(body_b64).decode("utf-8")))

        _handle_http_proxy_item(
            _StubClient(),  # type: ignore[arg-type]
            "https://127.0.0.1:8888",
            "s-abc.opsairlock.com",
            {"req_id": "req_bad_b64", "method": "POST", "path": "/api", "body_b64": "!!!not-valid-base64!!!"},
        )
        self.assertEqual(len(posted), 1)
        self.assertEqual(posted[0][0], "req_bad_b64")
        self.assertEqual(posted[0][1], 400)
        self.assertIn("Invalid base64", posted[0][2])

    def test_mcp_server_handles_non_dict_json_without_crashing(self) -> None:
        srv = OpsAirlockMCPServer()
        in_buf = io.StringIO(
            '[]\n'
            '"just-a-string"\n'
            '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["bad"]}\n'
            '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"airlock_exec","arguments":"bad"}}\n'
            '{"jsonrpc":"2.0","id":3,"method":"initialize","params":{}}\n'
        )
        out_buf = io.StringIO()
        srv.serve_stdio(stdin=in_buf, stdout=out_buf)
        lines = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 5)
        self.assertEqual(lines[0]["error"]["code"], -32600)
        self.assertEqual(lines[1]["error"]["code"], -32600)
        self.assertEqual(lines[2]["error"]["code"], -32602)
        self.assertEqual(lines[3]["error"]["code"], -32602)
        self.assertIn("result", lines[4])

    def test_systemd_run_includes_home_env_collect_and_unique_suffix(self) -> None:
        captured = []

        def fake_run(cmd, **kwargs):
            captured.append(cmd)
            return subprocess.CompletedProcess(cmd, 0)

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": td}):
                with mock.patch("opsairlock.ttl.shutil.which", side_effect=lambda x: "/usr/bin/systemd-run" if x == "systemd-run" else None):
                    with mock.patch("opsairlock.ttl.subprocess.run", side_effect=fake_run):
                        r1 = schedule_auto_revoke("agent-ops-ttl1", 600)
                        r2 = schedule_auto_revoke("agent-ops-ttl1", 600)
        self.assertEqual(r1["scheduler"], "systemd-run")
        self.assertNotEqual(r1["unit"], r2["unit"])
        self.assertIn("--collect", captured[0])
        self.assertIn(f"--setenv=OPSAIRLOCK_HOME={td}", captured[0])

    def test_cli_install_propagates_connect_failure_and_grant_human_rejects_missing_bastion_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": td}):
                with mock.patch("opsairlock.cli._cmd_init", return_value=0):
                    with mock.patch("opsairlock.cli._cmd_connect", return_value=1):
                        rc = cli_main(["install"])
                        self.assertEqual(rc, 1)

        # Grant human with empty warpgate client-keys output must fail closed
        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / ".env.airlock"
            env_file.write_text(
                "PROXY_MODE=standalone\nPUBLIC_HOST=127.0.0.1\nHTTPS_PORT=8888\nWARPGATE_ADMIN_PASSWORD=pw\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": td}):
                with mock.patch("opsairlock.cli.WarpgateClient") as wg_cls:
                    wg_cls.return_value.enable_ssh_auto_accept.return_value = None
                    with mock.patch("opsairlock.cli.subprocess.run", return_value=subprocess.CompletedProcess([], 1, stdout="", stderr="container stopped")):
                        with mock.patch("opsairlock.cli.apply_sandbox_plan") as mock_apply:
                            rc = cli_main(["grant", "human", "--ttl", "1h"])
                            self.assertEqual(rc, 1)
                            mock_apply.assert_not_called()

    def test_cli_grant_agent_applies_clamped_ttl_to_sandbox_expire_date(self) -> None:
        captured_plans = []
        clamped_exp = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        expected_os_exp = (datetime.now(timezone.utc) + timedelta(hours=2) + timedelta(days=1)).strftime("%Y-%m-%d")

        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / ".env.airlock"
            env_file.write_text(
                "PROXY_MODE=router\nOPSAIRLOCK_ROUTER_URL=https://router.opsairlock.com\n"
                "OPSAIRLOCK_ROUTER_TOKEN=oar_test\nWARPGATE_ADMIN_PASSWORD=pw\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": td, "OPSAIRLOCK_SLACK_DISPATCH": "1"}):
                with mock.patch("opsairlock.cli.ApprovalClient.mint_agent_token_details", return_value={"agent_token": "oat_clamped", "expires_at": clamped_exp}):
                    with mock.patch("opsairlock.cli.WarpgateClient") as wg_cls:
                        wg_cls.return_value.ensure_role.return_value = {"id": "r1"}
                        wg_cls.return_value.ensure_ssh_target.return_value = {"id": "t1"}
                        wg_cls.return_value.create_scoped_user.return_value = {"id": "u1"}
                        with mock.patch("opsairlock.cli.subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout="ssh-ed25519 AAAA test\n", stderr="")):
                            with mock.patch("opsairlock.cli.apply_sandbox_plan", side_effect=lambda plan, **kw: captured_plans.append(plan)):
                                with mock.patch("opsairlock.cli.schedule_auto_revoke", return_value={"scheduler": "dry-run"}):
                                    rc = cli_main(["grant", "agent", "--ttl", "7d"])
                                    self.assertEqual(rc, 0)
        self.assertEqual(len(captured_plans), 1)
        self.assertEqual(captured_plans[0]["expire_date"], expected_os_exp)

    def test_approval_client_url_validation_and_version(self) -> None:
        self.assertEqual(__version__, "0.5.29")
        c = ApprovalClient("http://evil.example.com", "oar_tok")
        with self.assertRaises(ValueError):
            c._validate_router_url_scheme()


if __name__ == "__main__":
    unittest.main()
