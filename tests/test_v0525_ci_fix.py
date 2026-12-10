"""Regression test for v0.5.29 release workflow dependency installation."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from opsairlock import __version__


class TestV0525CIFix(unittest.TestCase):
    def test_release_workflow_installs_deps_before_unittest(self) -> None:
        root = Path(__file__).resolve().parent.parent
        wf = (root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        idx_pip = wf.find("python3 -m pip install -e .")
        idx_test = wf.find("python3 -m unittest discover -s tests")
        self.assertGreater(idx_pip, -1, "release.yml must install package dependencies before running tests")
        self.assertGreater(idx_test, idx_pip, "pip install must run before unittest discovery")

    def test_version_alignment_v0525(self) -> None:
        root = Path(__file__).resolve().parent.parent
        self.assertEqual(__version__, "0.5.29")
        self.assertIn('version = "0.5.29"', (root / "pyproject.toml").read_text(encoding="utf-8"))
        sj = json.loads((root / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(sj["version"], "0.5.29")
        self.assertEqual(sj["packages"][0]["version"], "0.5.29")
        self.assertIn("v0.5.29", (root / "install.sh").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
