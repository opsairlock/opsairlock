"""v0.5.30 pre-launch P0/P1 security regression tests."""

from __future__ import annotations

import argparse
import builtins
import importlib.machinery
import importlib.util
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from opsairlock import __version__, cli
from opsairlock.handover import render_agent_handover
from opsairlock.sandbox import apply_sandbox_plan, audit_deploy_compose_risks, build_sandbox_plan
from opsairlock.ttl import GrantRegistry


def _load_priv_helper():
    helper_path = Path(__file__).resolve().parent.parent / "bin" / "opsairlock-priv-helper"
    loader = importlib.machinery.SourceFileLoader("opsairlock_priv_helper_v0517", str(helper_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestV0517SecurityFixes(unittest.TestCase):
    def test_version_and_pyyaml_dependency(self):
        self.assertEqual(__version__, "0.5.30")
        pyproject = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('dependencies = ["PyYAML>=6.0"]', pyproject)

    def test_p0_1_router_agent_grant_skips_warpgate_and_omits_password(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".env.airlock").write_text(
                "PROXY_MODE=router\n"
                "EXTERNAL_HOST=s-abcd1234.opsairlock.com\n"
                "OPSAIRLOCK_ROUTER_URL=https://router.opsairlock.com\n"
                "OPSAIRLOCK_ROUTER_TOKEN=oar_admin_test\n"
                "TARGET_NAME=prod\n",
                encoding="utf-8",
            )
            seen_pubkeys = []

            class FakeApprovalClient:
                def __init__(self, **kwargs):
                    pass

                def mint_agent_token_details(self, actor: str, expires_at: str):
                    return {"agent_token": "oat_scoped_v0517", "expires_at": expires_at}

            class ForbiddenWarpgateClient:
                def __init__(self, *args, **kwargs):
                    raise AssertionError("Router-mode agent grant MUST NOT instantiate WarpgateClient")

            def fake_apply_plan(plan, bastion_pubkey=None):
                seen_pubkeys.append(bastion_pubkey)

            args = argparse.Namespace(
                mode="agent",
                profile="readonly",
                workdir=None,
                service=None,
                ttl="1h",
                name="no_wg_bypass",
                target="prod",
                note="strict hitl",
                dry_run=False,
            )
            buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"OPSAIRLOCK_SLACK_DISPATCH": "1"}, clear=False),
                mock.patch.object(cli, "get_home", return_value=home),
                mock.patch.object(cli, "ApprovalClient", FakeApprovalClient),
                mock.patch.object(cli, "WarpgateClient", ForbiddenWarpgateClient),
                mock.patch.object(cli, "apply_sandbox_plan", side_effect=fake_apply_plan),
                mock.patch.object(cli, "schedule_auto_revoke", return_value={"scheduler": "dry-run"}),
                mock.patch.object(cli, "GrantRegistry", lambda: GrantRegistry(home / "grants.json")),
                redirect_stdout(buf),
            ):
                rc = cli._cmd_grant(args)

            self.assertEqual(rc, 0)
            self.assertEqual(seen_pubkeys, [None])
            out = buf.getvalue()
            self.assertNotIn("Password     :", out)
            self.assertIn("oat_scoped_v0517", out)

        card = render_agent_handover(
            host="s-demo.opsairlock.com",
            ssh_port=2222,
            username="agent-ops-demo",
            password="should-never-appear",
            target="prod-agent-ops-demo",
            expires_at="2026-12-10T12:00:00Z",
            router_url="https://router.opsairlock.com",
            router_token="oat_demo",
            direct_transport=False,
        )
        self.assertNotIn("Password", card)
        self.assertNotIn("should-never-appear", card)

    def test_p0_2_priv_helper_and_sandbox_fail_closed_without_pyyaml(self):
        helper = _load_priv_helper()
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td)
            compose = wd / "docker-compose.yml"
            compose.write_text("services:\n  app:\n    image: nginx:alpine\n", encoding="utf-8")

            real_import = builtins.__import__

            def block_yaml(name, *args, **kwargs):
                if name == "yaml":
                    raise ImportError("simulated missing PyYAML")
                return real_import(name, *args, **kwargs)

            with mock.patch("builtins.__import__", side_effect=block_yaml):
                with self.assertRaises(ValueError) as ctx:
                    helper._validate_deploy_workdir_and_compose(str(wd))
                self.assertIn("PyYAML", str(ctx.exception))

                warnings = audit_deploy_compose_risks(compose)
                self.assertTrue(any("PyYAML" in w for w in warnings))

    def test_p0_2_cli_removes_allow_risky_deploy_override(self):
        cli_src = (Path(__file__).resolve().parent.parent / "opsairlock" / "cli.py").read_text(encoding="utf-8")
        self.assertNotIn("OPSAIRLOCK_ALLOW_RISKY_DEPLOY", cli_src)

    def test_p1_1_useradd_rejects_exit_code_9_existing_user(self):
        helper = _load_priv_helper()

        def fake_runner_rc9(cmd, input_text=None):
            rc = 9 if cmd[0] == "/usr/sbin/useradd" else 0
            return mock.Mock(returncode=rc)

        with self.assertRaises(RuntimeError) as ctx:
            helper.handle_provision(
                {"username": "human-ops-dup", "profile": "readonly"},
                runner=fake_runner_rc9,
            )
        self.assertIn("9", str(ctx.exception))

        plan = build_sandbox_plan(profile="readonly", username="human-ops-dup")
        with self.assertRaises(RuntimeError) as ctx2:
            apply_sandbox_plan(plan, runner=lambda cmd, input_text=None: mock.Mock(returncode=9 if cmd[:2] == ["sudo", "useradd"] else 0))
        self.assertIn("9", str(ctx2.exception))


if __name__ == "__main__":
    unittest.main()
