"""Regression tests for OpsAirlock client v0.5.24 P0 fixes.

Covers:
1. caddy mode binds Agent SSH port (2222) on 0.0.0.0 when enable_agent_ssh=True,
   while keeping HTTP (8888) bound to 127.0.0.1 and router mode strictly 127.0.0.1.
2. Direct-mode (standalone/caddy) `grant agent` fails closed when Warpgate
   `client-keys` cannot provide `bastion_pub`, instead of issuing a broken pass.
"""

import argparse
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.cli import _cmd_grant
from opsairlock.config import render_docker_compose, save_env


class TestV0519P0Fixes(unittest.TestCase):
    def test_version_bumped_to_0_5_19(self):
        self.assertEqual(__version__, "0.5.24")

    def test_caddy_mode_exposes_agent_ssh_port_while_keeping_http_local(self):
        caddy_compose = render_docker_compose(
            {"PROXY_MODE": "caddy", "AGENT_SSH_PORT": "2222"},
            enable_agent_ssh=True,
        )
        self.assertIn('"127.0.0.1:8888:8888"', caddy_compose)
        self.assertIn('"0.0.0.0:2222:2222"', caddy_compose)

        standalone_compose = render_docker_compose(
            {"PROXY_MODE": "standalone", "EXTERNAL_PORT": "8443", "AGENT_SSH_PORT": "2222"},
            enable_agent_ssh=True,
        )
        self.assertIn('"0.0.0.0:8443:8888"', standalone_compose)
        self.assertIn('"0.0.0.0:2222:2222"', standalone_compose)

        router_compose = render_docker_compose(
            {"PROXY_MODE": "router", "AGENT_SSH_PORT": "2222"},
            enable_agent_ssh=True,
        )
        self.assertIn('"127.0.0.1:8888:8888"', router_compose)
        self.assertIn('"127.0.0.1:2222:2222"', router_compose)

    def test_direct_agent_grant_fails_closed_when_bastion_pubkey_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            save_env(
                {
                    "PROXY_MODE": "caddy",
                    "EXTERNAL_HOST": "bastion.example.com",
                    "EXTERNAL_PORT": "443",
                    "LISTEN_PORT": "8888",
                    "AGENT_SSH_PORT": "2222",
                    "ADMIN_USERNAME": "admin",
                    "WARPGATE_ADMIN_PASSWORD": "TestPassword12345678",
                    "WARPGATE_ENCRYPTION_KEY": "A" * 44,
                    "TARGET_HOST": "127.0.0.1",
                    "SSH_PORT": "22",
                },
                home=home,
            )
            args = argparse.Namespace(
                mode="agent",
                name=None,
                target="prod",
                ttl="1h",
                profile="readonly",
                workdir=None,
                service=None,
                note="test",
                dry_run=False,
                format="text",
                json=False,
            )

            def fake_run(cmd, *a, **kw):
                if isinstance(cmd, list) and "client-keys" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="container error")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}), \
                 mock.patch("opsairlock.cli._generate_ephemeral_ed25519_keypair", return_value=("cHJpdg==", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest agent")), \
                 mock.patch("opsairlock.cli._sync_warpgate_yaml"), \
                 mock.patch("opsairlock.cli._wait_until_ready"), \
                 mock.patch("opsairlock.cli.WarpgateClient") as mock_wg_cls, \
                 mock.patch("opsairlock.cli.apply_sandbox_plan") as mock_apply, \
                 mock.patch("opsairlock.cli.subprocess.run", side_effect=fake_run):
                mock_wg_cls.return_value.enable_ssh_auto_accept.return_value = None
                rc = _cmd_grant(args)

            self.assertEqual(rc, 1)
            mock_apply.assert_not_called()


if __name__ == "__main__":
    unittest.main()
