"""Contract tests for OpsAirlock v0.6.5 Remote Deploy & Workdir Whitelist Sync (Spec v1.1)."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.approval import ApprovalClient
from opsairlock.cli import main
from opsairlock.config import default_deploy_workdir, load_env, resolve_allowed_workdirs, save_env
from opsairlock.daemon import run_daemon_loop


class TestV065DeployWorkdirs(unittest.TestCase):
    def test_version_065(self) -> None:
        self.assertEqual(__version__, "0.6.5")

    def test_ac02_zero_arg_deploy_enable_auto_provisions_default_workdir(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as td:
            home = Path(td) / "airlock_home"
            fake_user_home = Path(td) / "user_home"
            home.mkdir()
            fake_user_home.mkdir()
            save_env({"PROXY_MODE": "router"}, home=home)
            expected_wd = str((fake_user_home / "opsairlock-work").resolve(strict=False))

            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}, clear=False),                  mock.patch("opsairlock.config.Path.home", return_value=fake_user_home),                  mock.patch("opsairlock.sandbox.Path.home", return_value=fake_user_home):
                os.environ.pop("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY", None)
                os.environ.pop("OPSAIRLOCK_ALLOWED_WORKDIRS", None)

                out = io.StringIO()
                with redirect_stdout(out):
                    rc = main(["deploy", "enable"])
                self.assertEqual(rc, 0)
                self.assertTrue(Path(expected_wd).is_dir())
                env_after = load_env(home)
                self.assertEqual(env_after.get("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY"), "1")
                self.assertEqual(env_after.get("OPSAIRLOCK_ALLOWED_WORKDIRS"), expected_wd)
                self.assertIn(expected_wd, out.getvalue())

                # Status displays allowed workdirs
                out_st = io.StringIO()
                with redirect_stdout(out_st):
                    rc_st = main(["deploy", "status"])
                self.assertEqual(rc_st, 0)
                self.assertIn(expected_wd, out_st.getvalue())

    def test_ac03_explicit_workdir_and_forbidden_path_rejection(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as td:
            home = Path(td) / "airlock_home"
            fake_user_home = Path(td) / "user_home"
            home.mkdir()
            fake_user_home.mkdir()
            proj_dir = fake_user_home / "ep3-bench"
            save_env({"PROXY_MODE": "router"}, home=home)

            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}, clear=False),                  mock.patch("opsairlock.config.Path.home", return_value=fake_user_home),                  mock.patch("opsairlock.sandbox.Path.home", return_value=fake_user_home):
                os.environ.pop("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY", None)
                os.environ.pop("OPSAIRLOCK_ALLOWED_WORKDIRS", None)

                # Forbidden path (/tmp/hack) rejected cleanly without writing config
                err = io.StringIO()
                with redirect_stderr(err):
                    rc_bad = main(["deploy", "enable", "/tmp/hack"])
                self.assertNotEqual(rc_bad, 0)
                self.assertNotIn("OPSAIRLOCK_ALLOWED_WORKDIRS", load_env(home))

                # Valid path auto-created and saved
                rc_ok = main(["deploy", "enable", str(proj_dir)])
                self.assertEqual(rc_ok, 0)
                self.assertTrue(proj_dir.is_dir())
                self.assertEqual(resolve_allowed_workdirs(load_env(home)), [str(proj_dir.resolve())])

    def test_daemon_and_approval_client_sync_allowed_workdirs(self) -> None:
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
            client.start_pairing(host_summary="h1", allow_remote_deploy=True, allowed_workdirs=["/srv/ep3-bench"])
            client.poll_next_command(wait=0, host_summary="h1", allow_remote_deploy=True, allowed_workdirs=["/srv/ep3-bench"])
            client.sync_capabilities(host_summary="h1", allow_remote_deploy=False, allowed_workdirs=[])

        self.assertEqual(seen[0][2]["allowed_workdirs"], ["/srv/ep3-bench"])
        self.assertEqual(seen[2][3]["X-OpsAirlock-Allowed-Workdirs"], "/srv/ep3-bench")
        self.assertEqual(seen[3][3]["X-OpsAirlock-Allowed-Workdirs"], "")


if __name__ == "__main__":
    unittest.main()
