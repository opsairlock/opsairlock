"""v0.5.12 P0 regression tests: deploy compose mount/interpolation bypasses, revoke isolation, multi Set-Cookie."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest import mock


def _load_priv_helper():
    helper_path = Path(__file__).resolve().parent.parent / "bin" / "opsairlock-priv-helper"
    loader = importlib.machinery.SourceFileLoader("opsairlock_priv_helper_v0512", str(helper_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestV0512P0Fixes(unittest.TestCase):
    def test_p0_s1_deploy_blocks_whole_workdir_unbraced_var_and_driver_opts(self) -> None:
        from opsairlock.sandbox import audit_deploy_compose_risks

        ph = _load_priv_helper()
        cases = {
            "dot_short": "services:\n  app:\n    image: nginx\n    volumes:\n      - .:/app\n",
            "dotslash_short": "services:\n  app:\n    image: nginx\n    volumes:\n      - ./:/app\n",
            "dot_long": (
                "services:\n  app:\n    image: nginx\n    volumes:\n"
                "      - type: bind\n        source: .\n        target: /app\n"
            ),
            "unbraced_var": "services:\n  app:\n    image: nginx\n    volumes:\n      - $HOST_DIR:/mnt\n",
            "driver_opts": (
                "services:\n  app:\n    image: nginx\n    volumes:\n      - data:/mnt\n"
                "volumes:\n  data:\n    driver_opts:\n      type: none\n      o: bind\n      device: /\n"
            ),
        }
        for name, content in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                wd = Path(td) / "app"
                wd.mkdir()
                cf = wd / "docker-compose.yml"
                cf.write_text(content, encoding="utf-8")
                warns = audit_deploy_compose_risks(cf)
                self.assertTrue(warns, f"sandbox.py failed to flag {name}")
                with self.assertRaises(ValueError, msg=f"priv-helper failed to reject {name}"):
                    ph._validate_deploy_workdir_and_compose(str(wd))

    def test_p0_s1_deploy_allows_safe_subdir_and_named_volume(self) -> None:
        from opsairlock.sandbox import audit_deploy_compose_risks

        ph = _load_priv_helper()
        safe_compose = (
            "services:\n"
            "  app:\n"
            "    image: nginx:alpine\n"
            "    volumes:\n"
            "      - ./config:/etc/nginx/conf.d:ro\n"
            "      - appdata:/var/lib/app\n"
            "volumes:\n"
            "  appdata: {}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td) / "app"
            wd.mkdir()
            cf = wd / "docker-compose.yml"
            cf.write_text(safe_compose, encoding="utf-8")
            self.assertEqual(audit_deploy_compose_risks(cf), [])
            ph._validate_deploy_workdir_and_compose(str(wd))

    def test_p0_l2_revoke_all_isolates_single_teardown_failure_and_cuts_router_first(self) -> None:
        from opsairlock import cli
        from opsairlock.ttl import GrantRegistry, iso_utc, utc_now
        from datetime import timedelta

        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".env.airlock").write_text(
                "PROXY_MODE=router\n"
                "OPSAIRLOCK_ROUTER_URL=https://router.example.test\n"
                "OPSAIRLOCK_ROUTER_TOKEN=oar_test_token_123456\n"
                "TARGET_NAME=prod\n",
                encoding="utf-8",
            )
            reg = GrantRegistry(home / "grants.json")
            exp = iso_utc(utc_now() + timedelta(hours=1))
            reg.add_grant(
                username="agent-ops-fail1",
                mode="agent",
                profile="readonly",
                target="prod",
                ttl_str="1h",
                expires_at=exp,
            )
            reg.add_grant(
                username="agent-ops-ok2",
                mode="agent",
                profile="readonly",
                target="prod",
                ttl_str="1h",
                expires_at=exp,
            )

            call_order = []

            def fake_teardown(os_user: str):
                call_order.append(f"teardown:{os_user}")
                if os_user == "agent-ops-fail1":
                    raise RuntimeError("simulated priv-helper failure")

            class FakeApprovalClient:
                def __init__(self, **kwargs):
                    pass

                def revoke_agent_tokens(self, actor: str = "", revoke_all: bool = False):
                    call_order.append(f"router_revoke:all={revoke_all}:actor={actor}")
                    return {"revoked": 2}

            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home), "OPSAIRLOCK_ALLOW_INSECURE_LOOPBACK_TLS": "1"}), \
                 mock.patch.object(cli, "teardown_sandbox_user", side_effect=fake_teardown), \
                 mock.patch.object(cli, "ApprovalClient", FakeApprovalClient), \
                 mock.patch.object(cli, "list_os_sandbox_users", return_value=[]):
                rc = cli.main(["revoke", "--all"])

            # Returns 1 because one teardown failed, yet BOTH router revoke_all AND second user teardown ran
            self.assertEqual(rc, 1)
            self.assertEqual(call_order[0], "router_revoke:all=True:actor=")
            self.assertIn("teardown:agent-ops-fail1", call_order)
            self.assertIn("teardown:agent-ops-ok2", call_order)
            # Second user marked revoked; first user kept active for retry
            active_names = [g["username"] for g in GrantRegistry(home / "grants.json").list_active()]
            self.assertEqual(active_names, ["agent-ops-fail1"])

    def test_p0_l3_rewrite_headers_preserves_multiple_set_cookies(self) -> None:
        from opsairlock.daemon import _rewrite_headers

        msg = Message()
        msg.add_header("Content-Type", "text/html")
        msg.add_header("Set-Cookie", "wg_session=abc; Path=/; HttpOnly")
        msg.add_header("Set-Cookie", "wg_csrf=xyz; Path=/; SameSite=Lax")
        msg.add_header("Location", "https://127.0.0.1:8888/@warpgate/login")

        rewritten = _rewrite_headers(msg, "https://127.0.0.1:8888", "s-demo.opsairlock.com")
        self.assertEqual(rewritten["Content-Type"], "text/html")
        self.assertEqual(rewritten["Location"], "https://s-demo.opsairlock.com/@warpgate/login")
        self.assertEqual(
            rewritten["Set-Cookie"],
            [
                "wg_session=abc; Path=/; HttpOnly",
                "wg_csrf=xyz; Path=/; SameSite=Lax",
            ],
        )


if __name__ == "__main__":
    unittest.main()
