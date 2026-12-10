"""Regression tests for OpsAirlock client v0.5.31 P0 security & logic fixes."""

import importlib.machinery
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.cli import main as cli_main
from opsairlock.daemon import execute_mcp_command
from opsairlock.doctor import check_sshd_config
from opsairlock.ttl import GrantRegistry, iso_utc, utc_now


def _load_priv_helper():
    path = Path(__file__).resolve().parent.parent / "bin" / "opsairlock-priv-helper"
    loader = importlib.machinery.SourceFileLoader("opsairlock_priv_helper_v0531", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestV0531P0Fixes(unittest.TestCase):
    def test_version_alignment(self):
        self.assertEqual(__version__, "0.5.31")

    def test_revoke_dry_run_is_strictly_read_only(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            env_file = home / ".env.airlock"
            env_file.write_text(
                "PROXY_MODE=caddy\nEXTERNAL_HOST=example.com\nTARGET_NAME=prod\nADMIN_USERNAME=admin\nWARPGATE_ADMIN_PASSWORD=pw\n",
                encoding="utf-8",
            )
            wg_yaml = home / "warpgate.yaml"
            wg_yaml.write_text("# original warpgate yaml\n", encoding="utf-8")
            compose_yaml = home / "docker-compose.yml"
            compose_yaml.write_text("# original compose yaml\n", encoding="utf-8")

            reg = GrantRegistry(path=home / "grants.json")
            exp = iso_utc(utc_now())
            reg.add_grant(
                username="agent-ops-dry1",
                mode="agent",
                profile="readonly",
                target="prod",
                ttl_str="1h",
                expires_at="2099-01-01T00:00:00Z",
            )
            before_grants = (home / "grants.json").read_text(encoding="utf-8")

            with mock.patch.dict(os.environ, {"OPSAIRLOCK_HOME": str(home)}):
                rc = cli_main(["revoke", "--all", "--dry-run"])
            self.assertEqual(rc, 0)
            self.assertEqual((home / "grants.json").read_text(encoding="utf-8"), before_grants)
            self.assertEqual(wg_yaml.read_text(encoding="utf-8"), "# original warpgate yaml\n")
            self.assertEqual(compose_yaml.read_text(encoding="utf-8"), "# original compose yaml\n")
            self.assertEqual(len(GrantRegistry(path=home / "grants.json").list_active()), 1)

    def test_workspace_priv_helper_rejects_symlink_ancestor(self):
        mod = _load_priv_helper()
        with tempfile.TemporaryDirectory() as td:
            real_base = Path(td) / "real_base"
            real_base.mkdir()
            sym_parent = Path(td) / "sym_parent"
            sym_parent.symlink_to(real_base)
            target_wd = sym_parent / "app"
            with self.assertRaises(ValueError):
                mod._validate_ancestors_no_symlink(target_wd, label="workspace workdir", ignore_missing=True)

    def test_mcp_whitelist_blocks_glob_and_var_expansion(self):
        with tempfile.TemporaryDirectory() as td:
            reg = GrantRegistry(path=Path(td) / "grants.json")
            reg.add_grant(
                username="agent-ops-wl1",
                mode="agent",
                profile="readonly",
                target="prod",
                ttl_str="1h",
                expires_at="2099-01-01T00:00:00Z",
            )
            with mock.patch.dict(
                os.environ,
                {"OPSAIRLOCK_MCP_ALLOWED_PREFIXES": "cat,ls", "OPSAIRLOCK_MCP_APPROVAL_MODE": "risk"},
                clear=False,
            ):
                for cmd in ("cat /opt/app/.en*", "cat /opt/app/.e?v", "cat /opt/app/[.]env", "ls $HOME"):
                    res = execute_mcp_command(
                        ["agent-ops-wl1", "10", cmd],
                        registry=reg,
                        command_runner=lambda u, c, t: {"exit_code": 0, "stdout": "ok", "stderr": ""},
                        approval_client=None,
                    )
                    self.assertEqual(res["status"], "FAILED")
                    body = json.loads(res["result_text"])
                    self.assertTrue(body.get("approval_required"), f"Expected HITL block for {cmd!r}")

    def test_doctor_sshd_config_d_helper_behavior(self):
        # Direct text parsing still detects PermitRootLogin / PasswordAuthentication
        res = check_sshd_config("PermitRootLogin no\nPasswordAuthentication yes\n")
        self.assertEqual(res["status"], "RED")


if __name__ == "__main__":
    unittest.main()
