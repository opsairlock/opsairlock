"""Minimal stdlib HTTPS client for Warpgate 0.30+ Admin API (zero external deps)."""

from __future__ import annotations

import http.cookiejar
import json
import ssl
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional


class WarpgateAPIError(RuntimeError):
    """Raised when a Warpgate Admin API call fails."""


class WarpgateClient:
    """Talks to local Warpgate 0.30+ Admin API over HTTPS with same-origin CSRF headers."""

    def __init__(
        self,
        base_url: str,
        admin_user: str = "admin",
        admin_password: str = "",
        verify_ssl: bool = False,
        timeout: int = 15,
        opener: Optional[urllib.request.OpenerDirector] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.admin_user = admin_user
        self.admin_password = admin_password
        self.timeout = timeout

        if opener is not None:
            self._opener = opener
        else:
            if not verify_ssl:
                from .config import build_local_warpgate_tls_context
                ctx = build_local_warpgate_tls_context()
            else:
                ctx = ssl.create_default_context()
            self._cookies = http.cookiejar.CookieJar()
            self._opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(self._cookies),
                urllib.request.HTTPSHandler(context=ctx),
            )
        self._authenticated = False

    def _build_headers(self, has_body: bool) -> Dict[str, str]:
        # Warpgate 0.30+ requires Origin matching the requested host/port for POST session cookies
        headers = {
            "Accept": "application/json",
            "Origin": self.base_url,
            "Referer": f"{self.base_url}/@warpgate/admin",
        }
        if has_body:
            headers["Content-Type"] = "application/json"
        return headers

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        allow_conflict: bool = False,
    ) -> Any:
        url = f"{self.base_url}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = self._build_headers(has_body=(data is not None))
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8").strip()
                if not raw:
                    return {}
                return json.loads(raw)
        except urllib.error.HTTPError as exc:
            if allow_conflict and exc.code == 409:
                return {}
            body = exc.read().decode("utf-8", errors="replace")
            raise WarpgateAPIError(f"HTTP {exc.code} on {method} {path}: {body}") from exc
        except urllib.error.URLError as exc:
            raise WarpgateAPIError(f"Connection error on {method} {path}: {exc}") from exc

    def login(self) -> None:
        self._request(
            "POST",
            "/@warpgate/api/auth/login",
            {"username": self.admin_user, "password": self.admin_password},
        )
        self._authenticated = True

    def ensure_login(self) -> None:
        if not self._authenticated:
            self.login()

    def ensure_role(self, role_name: str) -> Dict[str, Any]:
        self.ensure_login()
        roles = self._request("GET", "/@warpgate/admin/api/roles")
        for role in roles:
            if role.get("name") == role_name:
                return role
        return self._request("POST", "/@warpgate/admin/api/roles", {"name": role_name})

    def ensure_ssh_target(
        self,
        target_name: str,
        host: str,
        port: int = 22,
        username: str = "ubuntu",
        description: str = "OpsAirlock managed host",
    ) -> Dict[str, Any]:
        """Create or reuse SSH target conforming to Warpgate 0.30+ schema."""
        self.ensure_login()
        targets = self._request("GET", "/@warpgate/admin/api/targets")
        for target in targets:
            if target.get("name") == target_name:
                return target
        payload = {
            "name": target_name,
            "description": description,
            "ticket_requests_disabled": True,
            "ticket_require_approval": True,
            "require_approval": False,
            "options": {
                "kind": "Ssh",
                "host": host,
                "port": int(port),
                "username": username,
                "allow_insecure_algos": False,
                "auth": {"kind": "PublicKey"},
            },
        }
        return self._request("POST", "/@warpgate/admin/api/targets", payload)

    def bind_target_role(self, target_id: str, role_id: str) -> None:
        self.ensure_login()
        self._request(
            "POST",
            f"/@warpgate/admin/api/targets/{target_id}/roles/{role_id}",
            {},
            allow_conflict=True,
        )

    def create_scoped_user(
        self,
        username: str,
        password: str,
        role_id: str,
    ) -> Dict[str, Any]:
        """Create or reuse a non-admin user bound strictly to the scoped target role."""
        self.ensure_login()
        users = self._request("GET", "/@warpgate/admin/api/users")
        user = next((u for u in users if u.get("username") == username), None)
        if user is None:
            user = self._request("POST", "/@warpgate/admin/api/users", {"username": username})
        user_id = user["id"]
        # Plural 'passwords' endpoint required by Warpgate 0.30+
        self._request(
            "POST",
            f"/@warpgate/admin/api/users/{user_id}/credentials/passwords",
            {"password": password},
        )
        self._request(
            "POST",
            f"/@warpgate/admin/api/users/{user_id}/roles/{role_id}",
            {},
            allow_conflict=True,
        )
        return user

    def add_public_key_credential(
        self,
        user_id: str,
        openssh_public_key: str,
        label: str = "opsairlock-ephemeral",
    ) -> Dict[str, Any]:
        """Register an OpenSSH public key credential on a Warpgate 0.30+ user."""
        self.ensure_login()
        return self._request(
            "POST",
            f"/@warpgate/admin/api/users/{user_id}/credentials/public-keys",
            {
                "label": label,
                "openssh_public_key": openssh_public_key.strip(),
            },
        )

    def enable_ssh_auto_accept(self) -> None:
        """Set Warpgate 0.30+ DB parameter ssh_host_key_verification='AutoAccept' for non-interactive MCP exec."""
        self.ensure_login()
        params = self._request("GET", "/@warpgate/admin/api/parameters")
        if not isinstance(params, dict):
            return
        if params.get("ssh_host_key_verification") == "AutoAccept":
            return
        params["ssh_host_key_verification"] = "AutoAccept"
        self._request("PUT", "/@warpgate/admin/api/parameters", params)

    def delete_user_by_name(self, username: str) -> bool:
        """Delete user (instant Kill Switch); recordings remain intact on disk."""
        self.ensure_login()
        users = self._request("GET", "/@warpgate/admin/api/users")
        for user in users:
            if user.get("username") == username:
                self._request("DELETE", f"/@warpgate/admin/api/users/{user['id']}")
                return True
        return False

    def delete_role_by_name(self, name: str) -> bool:
        """Best-effort delete a scoped Warpgate role by name."""
        self.ensure_login()
        roles = self._request("GET", "/@warpgate/admin/api/roles")
        for role in roles:
            if role.get("name") == name:
                self._request("DELETE", f"/@warpgate/admin/api/roles/{role['id']}")
                return True
        return False

    def delete_target_by_name(self, name: str) -> bool:
        """Best-effort delete a scoped Warpgate target by name."""
        self.ensure_login()
        targets = self._request("GET", "/@warpgate/admin/api/targets")
        for target in targets:
            if target.get("name") == name:
                self._request("DELETE", f"/@warpgate/admin/api/targets/{target['id']}")
                return True
        return False

    def list_sessions(self, limit: int = 50) -> List[Dict[str, Any]]:
        self.ensure_login()
        data = self._request("GET", f"/@warpgate/admin/api/sessions?limit={limit}")
        if isinstance(data, dict) and "items" in data:
            return data["items"]
        return data if isinstance(data, list) else []

    def list_logs(self, limit: int = 200) -> List[Dict[str, Any]]:
        self.ensure_login()
        data = self._request("POST", "/@warpgate/admin/api/logs", {"limit": limit})
        return data if isinstance(data, list) else []
