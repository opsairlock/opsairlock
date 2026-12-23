"""Contract tests for OpsAirlock v0.6.10 Remote Deploy Capability Spec v1.0."""

from __future__ import annotations

import io
import json
import os
import signal
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.approval import ApprovalClient
from opsairlock.cli import main
from opsairlock.config import (
    REMOTE_DEPLOY_DISABLED_ERROR_CODE,
    REMOTE_DEPLOY_DISABLED_MESSAGE,
    load_env,
    resolve_allow_remote_deploy,
    save_env,
)
from opsairlock.daemon import execute_remote_action, run_daemon_loop
from opsairlock.runtime import DaemonManager


class TestV064RemoteDeploy(unittest.TestCase):
    def test_version_alignment(self) -> None:
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(__version__, "0.6.10")
        self.assertIn('version = "0.6.10"', (root / "pyproject.toml").read_text(encoding="utf-8"))
        sj = json.loads((root / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(sj["version"], "0.6.10")
        self.assertEqual(sj["packages"][0]["version"], "0.6.10")
        self.assertIn("v0.6.10", (root / "install.sh").read_text(encoding="utf-8"))

    def test_ac07_total_function_precedence_and_invalid_env(self) -> None:
        # Default fail-closed
        self.assertEqual(resolve_allow_remote_deploy({}, {}), (False, "default"))
        # Config true / false
        self.assertEqual(resolve_allow_remote_deploy({"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "1"}, {}), (True, "config"))
        self.assertEqual(resolve_allow_remote_deploy({"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "true"}, {}), (True, "config"))
        self.assertEqual(resolve_allow_remote_deploy({"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "0"}, {}), (False, "config"))
        self.assertEqual(resolve_allow_remote_deploy({"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "false"}, {}), (False, "config"))
        self.assertEqual(resolve_allow_remote_deploy({"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "garbage"}, {}), (False, "default"))
        # Env overrides config
        self.assertEqual(
            resolve_allow_remote_deploy({"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "1"}, {"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "0"}),
            (False, "env_override"),
        )
        self.assertEqual(
            resolve_allow_remote_deploy({"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "0"}, {"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "true"}),
            (True, "env_override"),
        )
        # Invalid env fails closed with env_override_invalid (Golden Sample 3B)
        self.assertEqual(
            resolve_allow_remote_deploy({"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "1"}, {"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "maybe"}),
            (False, "env_override_invalid"),
        )
        self.assertEqual(
            resolve_allow_remote_deploy({"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "1"}, {"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "yes"}),
            (False, "env_override_invalid"),
        )

    def test_ac01_ac02_install_default_and_deploy_flag(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as td:
            home = Path(td) / "home"
            home.mkdir()
            fake_wd = str((Path(td) / "srv_work").resolve(strict=False))
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}, clear=False), \
                 mock.patch("opsairlock.config.default_deploy_workdir", return_value=fake_wd), \
                 mock.patch("opsairlock.sandbox.validate_deploy_ancestors", return_value=None), mock.patch("opsairlock.cli._ensure_deploy_host_prerequisites", return_value=None):
                os.environ.pop("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY", None)
                os.environ.pop("OPSAIRLOCK_ALLOWED_WORKDIRS", None)
                with mock.patch("opsairlock.cli._cmd_init", side_effect=lambda a: (save_env({**load_env(home), "PROXY_MODE": "router"}, home=home), 0)[1]), \
                     mock.patch("opsairlock.cli._install_systemd_daemon", return_value=home / "daemon.pid"):
                    # AC-01: default install writes 0
                    rc1 = main(["install", "--skip-connect", "--non-interactive"])
                    self.assertEqual(rc1, 0)
                    self.assertEqual(load_env(home).get("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY"), "0")

                    # AC-02: install --deploy writes 1
                    rc2 = main(["install", "--deploy", "--skip-connect", "--non-interactive"])
                    self.assertEqual(rc2, 0)
                    self.assertEqual(load_env(home).get("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY"), "1")

                    # Re-running install without --deploy preserves existing value (no silent flip)
                    rc3 = main(["install", "--skip-connect", "--non-interactive"])
                    self.assertEqual(rc3, 0)
                    self.assertEqual(load_env(home).get("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY"), "1")

    def test_ac03_ac04_ac06_deploy_cli_idempotent_offline_stale_pid_and_env_warning(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as td:
            home = Path(td) / "home"
            home.mkdir()
            fake_wd = str((Path(td) / "srv_work").resolve(strict=False))
            save_env({"PROXY_MODE": "router"}, home=home)
            # Write stale PID to simulate ESRCH
            pid_dir = home / "run"
            pid_dir.mkdir(parents=True, exist_ok=True)
            (pid_dir / "daemon.pid").write_text("999999\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}, clear=False), \
                 mock.patch("opsairlock.config.default_deploy_workdir", return_value=fake_wd), \
                 mock.patch("opsairlock.sandbox.validate_deploy_ancestors", return_value=None), mock.patch("opsairlock.cli._ensure_deploy_host_prerequisites", return_value=None):
                os.environ.pop("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY", None)
                os.environ.pop("OPSAIRLOCK_ALLOWED_WORKDIRS", None)

                # Offline / stale PID enable returns 0 and saves
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = main(["deploy", "enable"])
                self.assertEqual(rc, 0)
                self.assertEqual(load_env(home).get("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY"), "1")
                self.assertIn("daemon offline; will sync on next start", out.getvalue())

                # Status reports enabled + config + daemon_offline
                out_st = io.StringIO()
                with redirect_stdout(out_st):
                    rc_st = main(["deploy", "status"])
                self.assertEqual(rc_st, 0)
                self.assertIn("enabled", out_st.getvalue())
                self.assertIn("config", out_st.getvalue())
                self.assertIn("daemon_offline", out_st.getvalue())

                # Disable returns 0 and reminds about opsairlock revoke
                out_d = io.StringIO()
                with redirect_stdout(out_d):
                    rc_d = main(["deploy", "disable"])
                self.assertEqual(rc_d, 0)
                self.assertEqual(load_env(home).get("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY"), "0")
                self.assertIn("opsairlock revoke", out_d.getvalue())

                # Env conflict warns on stderr but still writes config & returns 0
                with mock.patch.dict(os.environ, {"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "0"}, clear=False):
                    out_c, err_c = io.StringIO(), io.StringIO()
                    with redirect_stdout(out_c), redirect_stderr(err_c):
                        rc_c = main(["deploy", "enable"])
                    self.assertEqual(rc_c, 0)
                    self.assertEqual(load_env(home).get("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY"), "1")
                    self.assertIn("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY", err_c.getvalue())

                # Golden Sample 3B: invalid env value in deploy status
                with mock.patch.dict(os.environ, {"OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "maybe"}, clear=False):
                    out_inv = io.StringIO()
                    with redirect_stdout(out_inv):
                        rc_inv = main(["deploy", "status"])
                    self.assertEqual(rc_inv, 0)
                    self.assertIn("disabled", out_inv.getvalue())
                    self.assertIn("env_override_invalid", out_inv.getvalue())

    def test_daemon_grant_enforcement_and_poll_header(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            save_env({"PROXY_MODE": "router", "OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "0"}, home=home)
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}, clear=False):
                os.environ.pop("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY", None)
                # Blocked when disabled
                res = execute_remote_action("grant", ["agent", "--profile", "deploy", "--workdir", "/srv/app"], lambda a: 0)
                self.assertEqual(res["status"], "FAILED")
                self.assertEqual(res.get("error_code"), REMOTE_DEPLOY_DISABLED_ERROR_CODE)
                self.assertIn(REMOTE_DEPLOY_DISABLED_MESSAGE, res["result_text"])

                # Allowed when enabled via config
                save_env({"PROXY_MODE": "router", "OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "1", "OPSAIRLOCK_REQUIRE_ALLOWED_WORKDIRS": "0"}, home=home)
                res_ok = execute_remote_action("grant", ["agent", "--profile", "deploy", "--workdir", "/srv/app"], lambda a: 0)
                self.assertEqual(res_ok["status"], "COMPLETED")

                # Poll loop sends allow_remote_deploy=True to client
                captured = {}
                class FakeClient:
                    is_configured = True
                    def poll_next_command(self, wait=0, host_summary="", allow_remote_deploy=None):
                        captured["allow_remote_deploy"] = allow_remote_deploy
                        return None
                run_daemon_loop(FakeClient(), cli_runner=lambda a: 0, once=True, host_summary="h1")
                self.assertIs(captured["allow_remote_deploy"], True)

    def test_approval_client_headers_and_pair_payload(self) -> None:
        client = ApprovalClient(router_url="https://router.example", router_token="tok", server_label="srv1")
        seen = []
        def fake_req(method, path, payload=None, with_auth=True, extra_headers=None, timeout=None):
            seen.append((method, path, payload, extra_headers))
            if path == "/api/v1/pair/start":
                return {"pair_code": "p1", "poll_secret": "s1"}
            if path == "/api/v1/pair/p1":
                return {"status": "COMPLETED", "token": "t1"}
            return {"command": None}

        with mock.patch.object(client, "_request", side_effect=fake_req):
            client.start_pairing(host_summary="ubuntu-arm | 2c/12G/none", allow_remote_deploy=True)
            client.poll_next_command(wait=0, host_summary="ubuntu-arm | 2c/12G/none", allow_remote_deploy=True)
            client.sync_capabilities(host_summary="ubuntu-arm | 2c/12G/none", allow_remote_deploy=False)

        self.assertIs(seen[0][2]["allow_remote_deploy"], True)
        self.assertEqual(seen[2][3]["X-OpsAirlock-Allow-Remote-Deploy"], "1")
        self.assertEqual(seen[3][3]["X-OpsAirlock-Sync-Only"], "1")
        self.assertEqual(seen[3][3]["X-OpsAirlock-Allow-Remote-Deploy"], "0")


if __name__ == "__main__":
    unittest.main()
