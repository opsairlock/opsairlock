"""v0.5.29 pre-launch P0 security & logic regression tests."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.cli import main as cli_main
from opsairlock.config import save_env
from opsairlock.sandbox import apply_sandbox_plan, build_sandbox_plan


def _load_priv_helper():
    helper_path = Path(__file__).resolve().parent.parent / "bin" / "opsairlock-priv-helper"
    loader = importlib.machinery.SourceFileLoader("opsairlock_priv_helper_v0516", str(helper_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestV0516SecurityAndLogicFixes(unittest.TestCase):
    def test_version_is_0_5_16(self) -> None:
        self.assertEqual(__version__, "0.5.29")

    def test_priv_helper_visudo_failure_triggers_teardown(self) -> None:
        helper = _load_priv_helper()
        called = []

        def fake_runner(cmd, input_text=None):
            called.append(cmd)
            if cmd[:2] == ["/usr/sbin/visudo", "-cf"]:
                return mock.Mock(returncode=1)
            return mock.Mock(returncode=0)

        with tempfile.TemporaryDirectory(dir=str(Path.home()), prefix="opsairlock_test_") as td:
            wd = Path(td)
            (wd / "workspace").mkdir()
            (wd / "docker-compose.yml").write_text("services:\n  app:\n    image: alpine\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                helper.handle_provision(
                    {
                        "username": "human-ops-visudo",
                        "profile": "deploy",
                        "workdir": str(wd),
                        "service_unit": None,
                        "bastion_pubkey": None,
                        "expire_date": None,
                    },
                    runner=fake_runner,
                )
            self.assertIn("visudo syntax validation failed", str(ctx.exception))
            self.assertTrue(any(c[0] == "/usr/sbin/userdel" and "human-ops-visudo" in c for c in called), called)
            self.assertTrue(any(c[:2] == ["/bin/rm", "-f"] and ".tmp" in c[-1] for c in called), called)

    def test_priv_helper_ssh_symlink_failure_triggers_teardown(self) -> None:
        helper = _load_priv_helper()
        called = []

        def fake_runner(cmd, input_text=None):
            called.append(cmd)
            return mock.Mock(returncode=0)

        with mock.patch.object(os.path, "islink", side_effect=lambda p: str(p).endswith("/.ssh")):
            with self.assertRaises(ValueError) as ctx:
                helper.handle_provision(
                    {
                        "username": "human-ops-sym",
                        "profile": "readonly",
                        "workdir": None,
                        "service_unit": None,
                        "bastion_pubkey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test@opsairlock",
                        "expire_date": None,
                    },
                    runner=fake_runner,
                )
        self.assertIn("Refusing symlink", str(ctx.exception))
        self.assertTrue(any(c[0] == "/usr/sbin/userdel" and "human-ops-sym" in c for c in called), called)

    def test_sandbox_fallback_visudo_failure_triggers_teardown(self) -> None:
        called = []

        def fake_runner(cmd, input_text=None):
            called.append(cmd)
            if cmd[:3] == ["sudo", "visudo", "-cf"]:
                return mock.Mock(returncode=1)
            return mock.Mock(returncode=0)

        with tempfile.TemporaryDirectory(dir=str(Path.home()), prefix="opsairlock_test_") as td:
            wd = Path(td)
            (wd / "workspace").mkdir()
            (wd / "docker-compose.yml").write_text("services:\n  app:\n    image: alpine\n", encoding="utf-8")
            plan = build_sandbox_plan(profile="deploy", username="agent-ops-fb", workdir=str(wd))
            with self.assertRaises(RuntimeError) as ctx:
                apply_sandbox_plan(plan, runner=fake_runner)
            self.assertIn("visudo syntax validation failed", str(ctx.exception))
            self.assertTrue(any(c[:2] == ["sudo", "userdel"] and "agent-ops-fb" in c for c in called), called)
            self.assertTrue(any(c[:3] == ["sudo", "rm", "-f"] and ".tmp" in c[-1] for c in called), called)

    def test_grant_agent_in_router_mode_fails_closed_when_router_token_missing(self) -> None:
        with tempfile.TemporaryDirectory(dir=str(Path.home()), prefix="opsairlock_test_") as td:
            home = Path(td)
            save_env(
                {
                    "PROXY_MODE": "router",
                    "OPSAIRLOCK_ROUTER_URL": "https://router.opsairlock.com",
                    "OPSAIRLOCK_ROUTER_TOKEN": "",
                    "TARGET_NAME": "prod-vps",
                    "TARGET_HOST": "127.0.0.1",
                    "WARPGATE_ADMIN_PASSWORD": "test",
                },
                home=home,
            )
            err_buf = io.StringIO()
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home), "OPSAIRLOCK_SLACK_DISPATCH": "1"}, clear=False):
                with mock.patch("opsairlock.cli.apply_sandbox_plan") as mock_apply:
                    with redirect_stderr(err_buf):
                        rc = cli_main(["grant", "agent", "--ttl", "1h"])
            self.assertEqual(rc, 1)
            self.assertIn("fail-closed", err_buf.getvalue().lower())
            mock_apply.assert_not_called()


if __name__ == "__main__":
    unittest.main()
