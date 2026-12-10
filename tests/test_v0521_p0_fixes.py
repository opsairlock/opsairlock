"""Regression tests for OpsAirlock client v0.5.28 P0 fixes.

Covers:
1. _has_active_human_grant returns False when there are no grants, only agent
   grants, or only expired/revoked human grants, and True when an active
   non-expired human grant exists.
2. run_daemon_loop's _proxy_bg does NOT poll /api/v1/proxy/next while idle
   (no active human grant), eliminating idle self-DDoS against Router.
3. Version alignment matches v0.5.28.
"""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

from opsairlock import __version__
from opsairlock.daemon import _has_active_human_grant, run_daemon_loop
from opsairlock.ttl import GrantRegistry, iso_utc, utc_now


class _FakeApprovalClient:
    def __init__(self) -> None:
        self.is_configured = True
        self.proxy_polls = 0
        self.cmd_polls = 0
        self.stop_event = threading.Event()

    def poll_next_proxy_request(self):
        self.proxy_polls += 1
        return None

    def poll_next_command(self):
        self.cmd_polls += 1
        if self.cmd_polls >= 3:
            self.stop_event.set()
            raise KeyboardInterrupt()
        return None

    def post_command_result(self, cmd_id: str, status: str, result_text: str):
        return {"ok": True}


class TestV0521P0Fixes(unittest.TestCase):
    def test_version_alignment(self) -> None:
        self.assertEqual(__version__, "0.5.28")

    def test_has_active_human_grant_gates_correctly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg = GrantRegistry(path=Path(td) / "grants.json")
            self.assertFalse(_has_active_human_grant(registry=reg))

            # Active agent grant alone must NOT trigger subdomain proxy polling
            reg.add_grant(
                username="agent-ops-a1b2",
                mode="agent",
                target="prod",
                ttl_str="2h",
                profile="readonly",
                workdir=None,
                expires_at=iso_utc(utc_now() + timedelta(hours=2)),
            )
            self.assertFalse(_has_active_human_grant(registry=reg))

            # Expired human grant must NOT trigger polling
            reg.add_grant(
                username="human-ops-old1",
                mode="human",
                target="prod",
                ttl_str="1h",
                profile="readonly",
                workdir=None,
                expires_at=iso_utc(utc_now() - timedelta(minutes=5)),
            )
            self.assertFalse(_has_active_human_grant(registry=reg))

            # Active non-expired human grant MUST enable polling
            reg.add_grant(
                username="human-ops-live",
                mode="human",
                target="prod",
                ttl_str="1h",
                profile="readonly",
                workdir=None,
                expires_at=iso_utc(utc_now() + timedelta(hours=1)),
            )
            self.assertTrue(_has_active_human_grant(registry=reg))

    def test_daemon_proxy_bg_skips_polling_when_no_active_human_grant(self) -> None:
        fake_client = _FakeApprovalClient()
        with mock.patch("opsairlock.daemon._has_active_human_grant", return_value=False):
            with self.assertRaises(KeyboardInterrupt):
                run_daemon_loop(
                    fake_client,  # type: ignore[arg-type]
                    cli_runner=lambda argv: 0,
                    poll_interval=0.05,
                    once=False,
                )
        time.sleep(0.1)
        self.assertEqual(fake_client.proxy_polls, 0)


if __name__ == "__main__":
    unittest.main()
