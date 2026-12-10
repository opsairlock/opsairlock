"""Regression tests for OpsAirlock client v0.5.27 P0 fixes.

Covers:
1. Client P0-5: opsairlock-priv-helper deploy profile uses `chown -h -R` on
   `<workdir>/workspace` and rejects symlinked `<workdir>/workspace`.
2. Version alignment across __version__, pyproject.toml, server.json, and install.sh (v0.5.27).
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

from opsairlock import __version__


def _load_priv_helper():
    root = Path(__file__).resolve().parent.parent
    helper_path = root / "bin" / "opsairlock-priv-helper"
    loader = importlib.machinery.SourceFileLoader("opsairlock_priv_helper_v0523", str(helper_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestV0523P0Fixes(unittest.TestCase):
    def test_version_alignment(self) -> None:
        self.assertEqual(__version__, "0.5.27")
        root = Path(__file__).resolve().parent.parent
        self.assertIn('version = "0.5.27"', (root / "pyproject.toml").read_text(encoding="utf-8"))
        sj = json.loads((root / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(sj["version"], "0.5.27")
        self.assertIn("v0.5.27", (root / "install.sh").read_text(encoding="utf-8"))

    def test_p0_5_deploy_uses_chown_no_dereference_and_blocks_workspace_symlink(self) -> None:
        ph = _load_priv_helper()
        base_dir = Path(__file__).resolve().parent.parent
        if "=" in str(base_dir) or str(base_dir).startswith("/tmp"):
            base_dir = Path.home()
        with tempfile.TemporaryDirectory(dir=str(base_dir), prefix="opsairlock_v0523_") as td:
            wd = Path(td) / "app"
            wd.mkdir()
            (wd / "docker-compose.yml").write_text("services:\n  web:\n    image: nginx:alpine\n", encoding="utf-8")
            outside = Path(td) / "outside_dir"
            outside.mkdir()
            os.symlink(str(outside), str(wd / "workspace"))

            # Symlinked workspace must be rejected before any chown/sudoers
            with self.assertRaises(ValueError):
                ph.handle_provision(
                    {
                        "username": "agent-ops-sym1",
                        "profile": "deploy",
                        "workdir": str(wd),
                    },
                    runner=lambda cmd, input_text=None: type("R", (), {"returncode": 0})(),
                )

            # Replace with real workspace dir and verify chown uses -h -R
            os.unlink(str(wd / "workspace"))
            (wd / "workspace").mkdir()
            recorded = []

            def _fake_runner(cmd, input_text=None):
                recorded.append(list(cmd))
                return type("R", (), {"returncode": 0})()

            ph.handle_provision(
                {
                    "username": "agent-ops-ok1",
                    "profile": "deploy",
                    "workdir": str(wd),
                },
                runner=_fake_runner,
            )
            self.assertIn(
                ["/bin/chown", "-h", "-R", "agent-ops-ok1:agent-ops-ok1", f"{wd}/workspace"],
                recorded,
            )
            self.assertNotIn(
                ["/bin/chown", "-R", "agent-ops-ok1:agent-ops-ok1", f"{wd}/workspace"],
                recorded,
            )


if __name__ == "__main__":
    unittest.main()
