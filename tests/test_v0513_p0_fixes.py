"""v0.5.13 P0 regression tests: deploy compose 256 KiB fail-closed gate & grant partial-failure rollback."""

from __future__ import annotations

import argparse
import importlib.machinery
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock


def _load_priv_helper():
    helper_path = Path(__file__).resolve().parent.parent / "bin" / "opsairlock-priv-helper"
    loader = importlib.machinery.SourceFileLoader("opsairlock_priv_helper_v0513", str(helper_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestV0513P0Fixes(unittest.TestCase):
    def test_p0_1_deploy_compose_over_256kb_rejected_fail_closed(self) -> None:
        from opsairlock.sandbox import audit_deploy_compose_risks

        ph = _load_priv_helper()
        padding = "# safe padding line\n" * 14000  # > 262,144 bytes
        oversized_compose = (
            "services:\n  app:\n    image: nginx:alpine\n"
            + padding
            + "    privileged: true\n"
        )
        self.assertGreater(len(oversized_compose.encode("utf-8")), 262144)

        with tempfile.TemporaryDirectory() as td:
            wd = Path(td) / "app"
            wd.mkdir()
            cf = wd / "docker-compose.yml"
            cf.write_text(oversized_compose, encoding="utf-8")

            warns = audit_deploy_compose_risks(cf)
            self.assertTrue(any("256 KiB" in w for w in warns), f"Expected 256 KiB warning, got: {warns}")

            with self.assertRaises(ValueError) as ctx:
                ph._validate_deploy_workdir_and_compose(str(wd))
            self.assertIn("256 KiB", str(ctx.exception))

    def test_p0_2_grant_partial_failure_rolls_back_os_user_warpgate_and_router_token(self) -> None:
        from opsairlock import cli
        from opsairlock.ttl import GrantRegistry

        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".env.airlock").write_text(
                "PROXY_MODE=router\n"
                "OPSAIRLOCK_ROUTER_URL=https://router.example.test\n"
                "OPSAIRLOCK_ROUTER_TOKEN=oar_test_master_token\n"
                "TARGET_NAME=prod\n"
                "EXTERNAL_HOST=s-test123.opsairlock.com\n"
                "ADMIN_USERNAME=admin\n"
                "WARPGATE_ADMIN_PASSWORD=testpass\n",
                encoding="utf-8",
            )

            events = []

            class FakeApprovalClient:
                def __init__(self, **kwargs):
                    pass

                def mint_agent_token_details(self, actor: str, expires_at: str):
                    events.append(f"mint:{actor}")
                    return {"agent_token": "oat_scoped_rollback_test", "expires_at": expires_at}

                def revoke_agent_tokens(self, actor: str = "", revoke_all: bool = False):
                    events.append(f"revoke_router:{actor}")
                    return 1

            class FailingWarpgateClient:
                def __init__(self, **kwargs):
                    pass

                def enable_ssh_auto_accept(self):
                    pass

                def ensure_role(self, name: str):
                    events.append(f"ensure_role:{name}")
                    return {"id": "role-1"}

                def ensure_ssh_target(self, name: str, **kwargs):
                    events.append(f"ensure_target:{name}")
                    return {"id": "tgt-1"}

                def bind_target_role(self, tgt_id: str, role_id: str):
                    events.append("bind_target_role")

                def create_scoped_user(self, username: str, password: str, role_id: str):
                    raise RuntimeError("simulated Warpgate 500 error")

                def delete_user_by_name(self, name: str):
                    events.append(f"del_wg_user:{name}")

                def delete_role_by_name(self, name: str):
                    events.append(f"del_wg_role:{name}")

                def delete_target_by_name(self, name: str):
                    events.append(f"del_wg_target:{name}")

            def fake_apply_plan(plan, bastion_pubkey=None):
                events.append(f"apply_os:{plan['os_user']}")

            def fake_teardown(os_user: str):
                events.append(f"teardown_os:{os_user}")

            args = argparse.Namespace(
                mode="agent",
                profile="readonly",
                workdir=None,
                service=None,
                ttl="1h",
                name="rollbacktest",
                target="prod",
                note="test rollback",
                dry_run=False,
            )

            with (
                mock.patch.dict(os.environ, {"OPSAIRLOCK_SLACK_DISPATCH": "1"}, clear=False),
                mock.patch.object(cli, "get_home", return_value=home),
                mock.patch.object(cli, "ApprovalClient", FakeApprovalClient),
                mock.patch.object(cli, "WarpgateClient", FailingWarpgateClient),
                mock.patch.object(cli, "apply_sandbox_plan", side_effect=fake_apply_plan),
                mock.patch.object(cli, "teardown_sandbox_user", side_effect=fake_teardown),
                mock.patch.object(cli, "schedule_auto_revoke", side_effect=RuntimeError("simulated scheduler error")),
                mock.patch.object(cli, "GrantRegistry", lambda: GrantRegistry(home / "grants.json")),
                mock.patch("subprocess.run", return_value=mock.Mock(stdout="", returncode=0)),
            ):
                rc = cli._cmd_grant(args)

            self.assertEqual(rc, 1)
            self.assertIn("mint:agent-ops-rollbacktest", events)
            self.assertIn("apply_os:agent-ops-rollbacktest", events)
            self.assertIn("revoke_router:agent-ops-rollbacktest", events)
            self.assertIn("teardown_os:agent-ops-rollbacktest", events)
            # v0.5.17 P0-1: Router-mode agent grants never touch Warpgate
            self.assertNotIn("bind_target_role", events)


if __name__ == "__main__":
    unittest.main()
