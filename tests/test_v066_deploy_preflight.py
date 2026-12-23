"""Contract tests for OpsAirlock v0.6.10 Pre-Flight Deploy Audit & Root-Ancestor Alignment (Spec v1.2)."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.cli import main
from opsairlock.config import load_env, save_env
from opsairlock.sandbox import (
    DEFAULT_SAFE_DEPLOY_COMPOSE,
    audit_deploy_compose_risks,
    validate_deploy_ancestors,
)


class TestV066DeployPreflight(unittest.TestCase):
    def test_starter_compose_passes_audit_cleanly(self) -> None:
        self.assertEqual(__version__, "0.6.10")
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as td:
            cf = Path(td) / "docker-compose.yml"
            cf.write_text(DEFAULT_SAFE_DEPLOY_COMPOSE, encoding="utf-8")
            self.assertEqual(audit_deploy_compose_risks(cf), [])

    def test_ac03_non_root_ancestor_rejected_in_deploy_enable(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as td:
            home = Path(td) / "airlock_home"
            home.mkdir()
            save_env({"PROXY_MODE": "router"}, home=home)
            non_root_dir = Path(td) / "my-app"

            # Simulate non-root ancestor stat (uid=1000)
            fake_st = os.stat_result((0o40755, 0, 0, 1, 1000, 1000, 0, 0, 0, 0))
            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}, clear=False),                  mock.patch("os.lstat", return_value=fake_st), mock.patch("opsairlock.cli._ensure_deploy_host_prerequisites", return_value=None):
                os.environ.pop("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY", None)
                os.environ.pop("OPSAIRLOCK_ALLOWED_WORKDIRS", None)

                with self.assertRaises(ValueError) as ctx:
                    validate_deploy_ancestors(str(non_root_dir), require_root_ownership=True)
                self.assertIn("non-root-owned ancestor", str(ctx.exception))

                err = io.StringIO()
                with redirect_stderr(err):
                    rc = main(["deploy", "enable", str(non_root_dir)])
                self.assertNotEqual(rc, 0)
                self.assertIn("/srv/<project>", err.getvalue())
                self.assertNotIn("OPSAIRLOCK_ALLOWED_WORKDIRS", load_env(home))

    def test_ac03_legacy_non_root_workdir_migrated_on_zero_arg_enable(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as td:
            home = Path(td) / "airlock_home"
            home.mkdir()
            legacy_dir = "/home/ubuntu/opsairlock-work"
            new_default = str((Path(td) / "srv_opsairlock_work").resolve(strict=False))
            save_env(
                {
                    "PROXY_MODE": "router",
                    "OPSAIRLOCK_ALLOW_REMOTE_DEPLOY": "1",
                    "OPSAIRLOCK_ALLOWED_WORKDIRS": legacy_dir,
                },
                home=home,
            )

            def selective_ancestor_check(wd: str, require_root_ownership: bool = True) -> None:
                if wd == legacy_dir:
                    raise ValueError(f"Deploy workdir {wd!r} has non-root-owned ancestor '/home/ubuntu' (uid=1000).")

            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}, clear=False),                  mock.patch("opsairlock.config.default_deploy_workdir", return_value=new_default),                  mock.patch("opsairlock.sandbox.validate_deploy_ancestors", side_effect=selective_ancestor_check), mock.patch("opsairlock.cli._ensure_deploy_host_prerequisites", return_value=None):
                os.environ.pop("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY", None)
                os.environ.pop("OPSAIRLOCK_ALLOWED_WORKDIRS", None)
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = main(["deploy", "enable"])
                self.assertEqual(rc, 0)
                self.assertIn("migrated", err.getvalue())
                env_after = load_env(home)
                self.assertEqual(env_after.get("OPSAIRLOCK_ALLOWED_WORKDIRS"), new_default)
                self.assertTrue((Path(new_default) / "docker-compose.yml").is_file())

    def test_ac04_existing_safe_compose_preserved_and_unsafe_compose_rejected(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as td:
            home = Path(td) / "airlock_home"
            home.mkdir()
            save_env({"PROXY_MODE": "router"}, home=home)

            safe_dir = Path(td) / "safe-app"
            safe_dir.mkdir()
            safe_yaml = "services:\n  web:\n    image: nginx:alpine\n"
            (safe_dir / "docker-compose.yml").write_text(safe_yaml, encoding="utf-8")

            bad_dir = Path(td) / "bad-app"
            bad_dir.mkdir()
            bad_yaml = "services:\n  pwn:\n    image: alpine\n    privileged: true\n"
            (bad_dir / "docker-compose.yml").write_text(bad_yaml, encoding="utf-8")

            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}, clear=False),                  mock.patch("opsairlock.sandbox.validate_deploy_ancestors", return_value=None), mock.patch("opsairlock.cli._ensure_deploy_host_prerequisites", return_value=None):
                os.environ.pop("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY", None)
                os.environ.pop("OPSAIRLOCK_ALLOWED_WORKDIRS", None)

                # Unsafe compose rejected without modifying config or overwriting compose
                err = io.StringIO()
                with redirect_stderr(err):
                    rc_bad = main(["deploy", "enable", str(bad_dir)])
                self.assertNotEqual(rc_bad, 0)
                self.assertIn("privileged", err.getvalue())
                self.assertEqual((bad_dir / "docker-compose.yml").read_text(encoding="utf-8"), bad_yaml)
                self.assertNotIn("OPSAIRLOCK_ALLOWED_WORKDIRS", load_env(home))

                # Safe existing compose preserved verbatim and enabled cleanly
                out = io.StringIO()
                with redirect_stdout(out):
                    rc_ok = main(["deploy", "enable", str(safe_dir)])
                self.assertEqual(rc_ok, 0)
                self.assertEqual((safe_dir / "docker-compose.yml").read_text(encoding="utf-8"), safe_yaml)
                self.assertEqual(load_env(home).get("OPSAIRLOCK_ALLOWED_WORKDIRS"), str(safe_dir.resolve()))


if __name__ == "__main__":
    unittest.main()
