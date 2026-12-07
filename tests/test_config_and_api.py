import base64
import io
import json
import os
import stat
import tempfile
import unittest
import urllib.error
from pathlib import Path

from opsairlock.config import (
    generate_encryption_key_b64,
    generate_password,
    install_authorized_key,
    local_api_base_url,
    patch_warpgate_yaml,
)
from opsairlock.warpgate_api import WarpgateClient


class _FakeResp:
    def __init__(self, body):
        self._raw = json.dumps(body).encode("utf-8") if body is not None else b""

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _RecordingOpener:
    def __init__(self):
        self.calls = []

    def open(self, req, timeout=15):
        body = json.loads(req.data.decode("utf-8")) if req.data else None
        self.calls.append({
            "method": req.get_method(),
            "url": req.full_url,
            "headers": dict(req.header_items()),
            "body": body,
        })
        if req.full_url.endswith("/roles") and req.get_method() == "GET":
            return _FakeResp([])
        if req.full_url.endswith("/roles") and req.get_method() == "POST":
            return _FakeResp({"id": "role-1", "name": body["name"]})
        if req.full_url.endswith("/targets") and req.get_method() == "GET":
            return _FakeResp([])
        if req.full_url.endswith("/targets") and req.get_method() == "POST":
            return _FakeResp({"id": "tgt-1", "name": body["name"]})
        if "/roles/role-1" in req.full_url and req.get_method() == "POST":
            raise urllib.error.HTTPError(req.full_url, 409, "Conflict", {}, io.BytesIO(b"exists"))
        if req.full_url.endswith("/users") and req.get_method() == "GET":
            return _FakeResp([])
        if req.full_url.endswith("/users") and req.get_method() == "POST":
            return _FakeResp({"id": "usr-1", "username": body["username"]})
        return _FakeResp({})


class TestProductionWarpgateContracts(unittest.TestCase):
    def test_alphanumeric_password_and_base64_encryption_key(self):
        pwd = generate_password(20)
        self.assertEqual(len(pwd), 20)
        self.assertTrue(pwd.isalnum())

        key = generate_encryption_key_b64(32)
        self.assertEqual(len(base64.b64decode(key)), 32)

    def test_local_api_base_url_respects_listen_port(self):
        self.assertEqual(
            local_api_base_url({"PROXY_MODE": "standalone", "EXTERNAL_PORT": "8080", "LISTEN_PORT": "8080"}),
            "https://127.0.0.1:8080",
        )
        self.assertEqual(
            local_api_base_url({"PROXY_MODE": "caddy", "EXTERNAL_PORT": "443", "LISTEN_PORT": "8888"}),
            "https://127.0.0.1:8888",
        )

    def test_patch_warpgate_yaml(self):
        sample = (
            "external_host: null\n"
            "http:\n"
            "  enable: true\n"
            "  external_host: null\n"
            "  external_port: 8888\n"
            "  trust_x_forwarded_headers: false\n"
            "ssh:\n"
            "  enable: false\n"
            "  host_key_verification: prompt\n"
        )
        patched = patch_warpgate_yaml(
            sample,
            external_host="bastion.client.com",
            external_port=443,
            trust_x_forwarded=True,
            enable_agent_ssh=True,
        )
        self.assertIn("external_host: bastion.client.com", patched)
        self.assertIn("  external_port: 443", patched)
        self.assertIn("  external_host: bastion.client.com", patched)
        self.assertIn("  trust_x_forwarded_headers: true", patched)
        self.assertIn("  enable: true", patched)
        self.assertIn("  host_key_verification: auto_accept", patched)

    def test_authorized_keys_idempotent_and_locked_perms(self):
        with tempfile.TemporaryDirectory() as tmp:
            auth_file = Path(tmp) / ".ssh" / "authorized_keys"
            sample_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyBody comment"
            self.assertTrue(install_authorized_key(sample_key, authorized_keys_path=auth_file))
            self.assertFalse(install_authorized_key(sample_key, authorized_keys_path=auth_file))
            self.assertEqual(stat.S_IMODE(os.stat(auth_file.parent).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(auth_file).st_mode), 0o600)
            self.assertEqual(len(auth_file.read_text(encoding="utf-8").splitlines()), 1)

    def test_warpgate_030_api_headers_schema_plural_passwords_and_409(self):
        opener = _RecordingOpener()
        client = WarpgateClient(
            base_url="https://127.0.0.1:8080",
            admin_password="TestPassword12345678",
            opener=opener,
        )
        role = client.ensure_role("opsairlock-prod")
        tgt = client.ensure_ssh_target("prod", host="10.0.0.110", port=22, username="ubuntu")
        client.bind_target_role(tgt["id"], role["id"])  # 409 ignored idempotently
        client.create_scoped_user("human-ops-test", "Pass12345678901234", role["id"])

        # Verify Origin & Referer headers on all calls
        for call in opener.calls:
            self.assertEqual(call["headers"].get("Origin"), "https://127.0.0.1:8080")
            self.assertEqual(call["headers"].get("Referer"), "https://127.0.0.1:8080/@warpgate/admin")

        # Verify Warpgate 0.30+ SSH target schema
        tgt_call = next(c for c in opener.calls if c["url"].endswith("/targets") and c["method"] == "POST")
        self.assertTrue(tgt_call["body"]["ticket_requests_disabled"])
        self.assertTrue(tgt_call["body"]["ticket_require_approval"])
        self.assertFalse(tgt_call["body"]["require_approval"])
        self.assertFalse(tgt_call["body"]["options"]["allow_insecure_algos"])
        self.assertEqual(tgt_call["body"]["options"]["username"], "ubuntu")

        # Verify plural /credentials/passwords endpoint
        pwd_calls = [c for c in opener.calls if c["url"].endswith("/credentials/passwords")]
        self.assertEqual(len(pwd_calls), 1)


if __name__ == "__main__":
    unittest.main()
