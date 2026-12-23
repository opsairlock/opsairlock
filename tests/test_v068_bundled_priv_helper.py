"""Contract tests for OpsAirlock v0.6.8 Bundled priv-helper & Auto-Provisioning (Spec v1.3)."""

from __future__ import annotations

import io
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.cli import _bundled_priv_helper_source, _ensure_deploy_host_prerequisites, main
from opsairlock.config import load_env, save_env


class TestV068BundledPrivHelper(unittest.TestCase):
    def test_bundled_priv_helper_byte_parity_and_packaging(self) -> None:
        self.assertEqual(__version__, "0.6.8")
        repo_root = Path(__file__).resolve().parent.parent
        bin_helper = repo_root / "bin" / "opsairlock-priv-helper"
        pkg_helper = repo_root / "opsairlock" / "data" / "opsairlock-priv-helper"
        self.assertTrue(pkg_helper.is_file())
        self.assertEqual(bin_helper.read_bytes(), pkg_helper.read_bytes())
        self.assertEqual(_bundled_priv_helper_source(), pkg_helper)
        pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("data/opsairlock-priv-helper", pyproject)

    def test_auto_installs_missing_priv_helper_and_checks_isolated_yaml(self) -> None:
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch("opsairlock.sandbox._resolve_priv_helper", return_value=None), \
             mock.patch("opsairlock.cli.subprocess.run", side_effect=fake_run):
            out = io.StringIO()
            with redirect_stdout(out):
                _ensure_deploy_host_prerequisites()

        self.assertTrue(any("/usr/local/sbin/opsairlock-priv-helper" in " ".join(c) for c in calls))
        self.assertTrue(any("-I" in c and "import yaml" in c for c in calls))
        self.assertIn("Installed root-owned helper", out.getvalue())

    def test_fail_closed_when_priv_helper_install_fails(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as td:
            home = Path(td) / "airlock_home"
            home.mkdir()
            save_env({"PROXY_MODE": "router"}, home=home)

            def fail_sudo(cmd, **kwargs):
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="sudo: permission denied")

            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}, clear=False), \
                 mock.patch("opsairlock.sandbox._resolve_priv_helper", return_value=None), \
                 mock.patch("opsairlock.cli.subprocess.run", side_effect=fail_sudo):
                os.environ.pop("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY", None)
                os.environ.pop("OPSAIRLOCK_ALLOWED_WORKDIRS", None)
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = main(["deploy", "enable"])
                self.assertNotEqual(rc, 0)
                self.assertIn("sudo", err.getvalue().lower())
                self.assertNotIn("OPSAIRLOCK_ALLOW_REMOTE_DEPLOY", load_env(home))


if __name__ == "__main__":
    unittest.main()
