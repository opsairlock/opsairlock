"""Regression tests for OpsAirlock client v0.5.30 P0 fixes.

Covers:
- C-P0-1: Direct-SSH MCP `_build_direct_ssh_cmd` places `--` BEFORE destination.
- C-P0-2: Deploy profile blocks `device_cgroup_rules`, enforces ancestor root-ownership
          check, and re-validates after `chown` before writing sudoers (TOCTOU fix).
- C-P0-3: `handle_teardown` does not run `userdel` when `setfacl` fails (prevents
          permanent deadlock), and cleans stale `.path` if workspace was deleted.
- C-P0-4: `_cmd_revoke` in `router` mode skips `_sync_warpgate_yaml` / compose restart.
- C-P0-5: `relay_ws_pair` uses single-threaded `select.select` loop (SSLSocket-safe).
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.cli import main as cli_main
from opsairlock.mcp_server import OpsAirlockMCPServer
from opsairlock.sandbox import audit_deploy_compose_risks
from opsairlock.ttl import GrantRegistry
from opsairlock.ws_codec import read_ws_frame, relay_ws_pair, write_ws_frame


def _load_priv_helper():
    helper_path = Path(__file__).resolve().parents[1] / "bin" / "opsairlock-priv-helper"
    loader = importlib.machinery.SourceFileLoader("opsairlock_priv_helper_v0520", str(helper_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class V0520P0FixesTests(unittest.TestCase):
    def test_version_is_0520(self) -> None:
        self.assertEqual(__version__, "0.5.30")

    def test_c_p0_1_direct_ssh_places_double_dash_before_destination(self) -> None:
        srv = OpsAirlockMCPServer(host="vps.example.com", ssh_port=2222, user="agent-ops-a1", target="prod")
        cmd = srv._build_direct_ssh_cmd("uname -a")
        dest_idx = cmd.index("agent-ops-a1:prod@vps.example.com")
        self.assertEqual(cmd[dest_idx - 1], "--")
        self.assertEqual(cmd[dest_idx + 1], "uname -a")

    def test_c_p0_2_device_cgroup_rules_and_ancestor_ownership_blocked(self) -> None:
        ph = _load_priv_helper()
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td) / "app"
            wd.mkdir()
            compose = wd / "docker-compose.yml"
            compose.write_text(
                "services:\n  web:\n    image: nginx:alpine\n    device_cgroup_rules:\n      - 'c 1:3 rwm'\n",
                encoding="utf-8",
            )
            warnings = audit_deploy_compose_risks(compose)
            self.assertTrue(any("device_cgroup_rules" in w for w in warnings))
            with self.assertRaises(ValueError) as ctx:
                ph._validate_deploy_workdir_and_compose(str(wd), require_root_ownership=False)
            self.assertIn("device_cgroup_rules", str(ctx.exception))

            # Benign compose under non-root temp ancestor MUST be rejected when require_root_ownership=True
            compose.write_text("services:\n  web:\n    image: nginx:alpine\n", encoding="utf-8")
            if os.geteuid() != 0:
                with self.assertRaises(ValueError) as ctx2:
                    ph._validate_deploy_workdir_and_compose(str(wd), require_root_ownership=True)
                self.assertIn("ancestor", str(ctx2.exception).lower())

    def test_c_p0_2_post_chown_toctou_revalidation_before_sudoers(self) -> None:
        ph = _load_priv_helper()
        base = Path(__file__).resolve().parents[1] / "opsairlock_v0520_toctou_test"
        wd = base / "app"
        try:
            wd.mkdir(parents=True, exist_ok=True)
            compose = wd / "docker-compose.yml"
            compose.write_text("services:\n  web:\n    image: nginx:alpine\n", encoding="utf-8")

            def tamper_during_chown(cmd, input_text=None):
                if cmd[0] == "/bin/chown" and str(cmd[-1]).endswith("docker-compose.yml"):
                    compose.write_text(
                        "services:\n  web:\n    image: nginx:alpine\n    privileged: true\n",
                        encoding="utf-8",
                    )
                return subprocess.CompletedProcess(cmd, 0)

            with self.assertRaises(ValueError) as ctx:
                ph.handle_provision(
                    {"username": "agent-ops-t1", "profile": "deploy", "workdir": str(wd)},
                    runner=tamper_during_chown,
                )
            self.assertIn("privileged", str(ctx.exception).lower())
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_c_p0_3_teardown_skips_userdel_on_setfacl_failure(self) -> None:
        ph = _load_priv_helper()
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            state_dir.mkdir()
            seen = []

            def failing_setfacl(cmd, input_text=None):
                seen.append(cmd)
                rc = 1 if os.path.basename(cmd[0]) == "setfacl" else 0
                return subprocess.CompletedProcess(cmd, rc)

            with mock.patch.dict(os.environ, {"OPSAIRLOCK_WORKSPACE_STATE_DIR": str(state_dir)}):
                ph._record_workspace_path("agent-ops-acl9", "/srv/demo")
                with self.assertRaises(RuntimeError):
                    ph.handle_teardown("agent-ops-acl9", runner=failing_setfacl)
                # userdel must NOT have run while setfacl failed
                self.assertFalse(any(c[0] == "/usr/sbin/userdel" for c in seen))
                self.assertTrue((state_dir / "agent-ops-acl9.path").exists())

    def test_c_p0_4_router_mode_revoke_skips_warpgate_yaml_sync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".env.airlock").write_text(
                "PROXY_MODE=router\nEXTERNAL_HOST=s-demo.opsairlock.com\nEXTERNAL_PORT=443\n"
                "TARGET_NAME=prod\nADMIN_USERNAME=admin\n",
                encoding="utf-8",
            )
            reg = GrantRegistry(home / "grants.json")
            reg.add_grant("agent-ops-r1", "agent", "prod", "1h")
            with mock.patch.dict(
                os.environ,
                {"OPSAIRLOCK_HOME": str(home), "OPSAIRLOCK_ALLOW_INSECURE_LOOPBACK_TLS": "1"},
            ), mock.patch("opsairlock.cli.teardown_sandbox_user"), \
               mock.patch("opsairlock.cli.WarpgateClient"), \
               mock.patch("opsairlock.cli._sync_warpgate_yaml") as mock_sync:
                rc = cli_main(["revoke", "agent-ops-r1"])
            self.assertEqual(rc, 0)
            mock_sync.assert_not_called()

    def test_c_p0_5_relay_ws_pair_single_threaded_bidirectional(self) -> None:
        a_client, a_relay = socket.socketpair()
        b_relay, b_client = socket.socketpair()
        try:
            t = threading.Thread(
                target=relay_ws_pair,
                args=(a_relay, b_relay),
                kwargs={"mask_to_a": False, "mask_to_b": True, "idle_timeout": 5.0},
                daemon=True,
            )
            t.start()
            write_ws_frame(a_client, 0x1, b"ping-from-a", mask=True)
            op, payload, fin = read_ws_frame(b_client)
            self.assertEqual((op, payload, fin), (0x1, b"ping-from-a", True))

            write_ws_frame(b_client, 0x1, b"pong-from-b", mask=False)
            op2, payload2, fin2 = read_ws_frame(a_client)
            self.assertEqual((op2, payload2, fin2), (0x1, b"pong-from-b", True))

            write_ws_frame(a_client, 0x8, b"", mask=True)
            t.join(timeout=3.0)
            self.assertFalse(t.is_alive())
        finally:
            for s in (a_client, a_relay, b_relay, b_client):
                try:
                    s.close()
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
