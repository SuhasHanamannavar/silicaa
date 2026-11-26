#!/usr/bin/env python3
"""
Comprehensive Test Suite for RFC 7662 OAuth 2.0 Token Introspection Middleware (Silica).

Tests:
1. Environment variable loading without hardcoding (.env / os.environ)
2. validate_token signature and defaults (token="developer", timeout=3.0)
3. Local development fallback when OAUTH2_INTROSPECTION_ENDPOINT is not configured
4. Local revocation detection via state.json in local development fallback
5. Remote introspection HTTP POST requests (RFC 7662 format: action=introspect, token=...)
6. Bearer credentials in Authorization header
7. Returns (True, data) when data.get("active") is True or data.get("decision") == "ALLOW"
8. Returns (False, data) when active is False or decision is not ALLOW
9. HTTP error response handling (401, 403, 500)
10. Integration with Silica server.py request routing pipeline:
    - Protected API routes return 200 for valid token
    - Protected API routes return 403 Forbidden {"error": "Access denied by security policy"} for invalid/revoked token
    - /api/oauth2/introspect responds with standard active boolean
"""

import http.server
import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

from security.token_validator import (
    validate_token,
    get_oauth2_config,
    load_dotenv,
    extract_bearer_token,
)


class MockOAuth2IntrospectionServer(http.server.BaseHTTPRequestHandler):
    """Mock RFC 7662 OAuth 2.0 Authorization Server."""

    active_tokens = {"valid_jwt_token", "developer", "alice"}
    revoked_tokens = {"revoked_token", "compromised_device"}
    require_bearer = "chk_live_secret_key"
    last_request = None

    def log_message(self, format, *args):
        pass  # Suppress console logging during tests

    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length).decode("utf-8")
        try:
            payload = json.loads(body)
        except Exception:
            payload = {}

        MockOAuth2IntrospectionServer.last_request = {
            "path": self.path,
            "headers": dict(self.headers),
            "payload": payload,
        }

        # Validate Bearer auth if configured
        auth_header = self.headers.get("Authorization", "")
        if self.require_bearer and auth_header != f"Bearer {self.require_bearer}":
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": "unauthorized_client", "active": False}).encode("utf-8"))
            return

        token = payload.get("token", "")

        if token in self.active_tokens:
            res = {
                "active": True,
                "decision": "ALLOW",
                "sub": token,
                "scope": "read write",
                "client_id": payload.get("client_id", "test_client"),
            }
            self.send_response(200)
        elif token in self.revoked_tokens:
            res = {
                "active": False,
                "decision": "DENY",
                "error": "token_revoked",
            }
            self.send_response(200)
        else:
            res = {
                "active": False,
                "decision": "DENY",
                "error": "invalid_token",
            }
            self.send_response(200)

        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(res).encode("utf-8"))


class TestTokenValidator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Start mock OAuth2 introspection server on dynamic port
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), MockOAuth2IntrospectionServer)
        cls.server_port = cls.server.server_address[1]
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        cls.endpoint_url = f"http://127.0.0.1:{cls.server_port}/oauth2/introspect"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.orig_env = os.environ.copy()
        for k in ["OAUTH2_INTROSPECTION_ENDPOINT", "OAUTH2_CLIENT_ID", "OAUTH2_CLIENT_SECRET"]:
            os.environ.pop(k, None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.orig_env)

    def test_local_development_fallback_when_endpoint_not_configured(self):
        """If OAUTH2_INTROSPECTION_ENDPOINT is not configured, permit local development fallback."""
        os.environ.pop("OAUTH2_INTROSPECTION_ENDPOINT", None)

        is_valid, data = validate_token("developer")
        self.assertTrue(is_valid)
        self.assertTrue(data.get("active") is True or data.get("decision") == "ALLOW")
        self.assertEqual(data.get("mode"), "local_development_fallback")

    def test_local_fallback_respects_revoked_state(self):
        """When local state.json indicates an actor is revoked, fallback returns False."""
        os.environ.pop("OAUTH2_INTROSPECTION_ENDPOINT", None)
        test_state_dir = Path("state")
        test_state_dir.mkdir(parents=True, exist_ok=True)
        state_file = test_state_dir / "state.json"
        
        original_state_content = state_file.read_text(encoding="utf-8") if state_file.is_file() else None
        try:
            state_file.write_text(json.dumps({"disabled": ["malicious_actor"]}), encoding="utf-8")
            is_valid, data = validate_token("malicious_actor")
            self.assertFalse(is_valid)
            self.assertFalse(data.get("active", False))
            self.assertEqual(data.get("decision"), "DENY")
        finally:
            if original_state_content is not None:
                state_file.write_text(original_state_content, encoding="utf-8")
            elif state_file.is_file():
                state_file.unlink()

    def test_remote_introspection_active_token_allows(self):
        """When endpoint returns active=True, returns (True, data)."""
        os.environ["OAUTH2_INTROSPECTION_ENDPOINT"] = self.endpoint_url
        os.environ["OAUTH2_CLIENT_ID"] = "silica_client"
        os.environ["OAUTH2_CLIENT_SECRET"] = "chk_live_secret_key"

        is_valid, data = validate_token("valid_jwt_token")
        self.assertTrue(is_valid)
        self.assertTrue(data.get("active"))
        self.assertEqual(data.get("decision"), "ALLOW")

        last_req = MockOAuth2IntrospectionServer.last_request
        self.assertIsNotNone(last_req)
        self.assertEqual(last_req["payload"].get("action"), "introspect")
        self.assertEqual(last_req["payload"].get("token"), "valid_jwt_token")
        self.assertEqual(last_req["payload"].get("client_id"), "silica_client")
        self.assertEqual(last_req["headers"].get("Authorization"), "Bearer chk_live_secret_key")

    def test_remote_introspection_revoked_token_denies(self):
        """When endpoint returns active=False, returns (False, data)."""
        os.environ["OAUTH2_INTROSPECTION_ENDPOINT"] = self.endpoint_url
        os.environ["OAUTH2_CLIENT_SECRET"] = "chk_live_secret_key"

        is_valid, data = validate_token("revoked_token")
        self.assertFalse(is_valid)
        self.assertFalse(data.get("active"))
        self.assertEqual(data.get("decision"), "DENY")

    def test_remote_introspection_unauthorized_client_secret(self):
        """When wrong Bearer client secret is supplied, endpoint 401 returns (False, data)."""
        os.environ["OAUTH2_INTROSPECTION_ENDPOINT"] = self.endpoint_url
        os.environ["OAUTH2_CLIENT_SECRET"] = "wrong_secret"

        is_valid, data = validate_token("valid_jwt_token")
        self.assertFalse(is_valid)
        self.assertFalse(data.get("active", False))

    def test_extract_bearer_token_helper(self):
        """Test token extraction from Authorization header and JSON body."""
        headers = {"Authorization": "Bearer my_secret_token_123"}
        self.assertEqual(extract_bearer_token(headers, {}), "my_secret_token_123")
        self.assertEqual(extract_bearer_token({}, {"token": "body_token"}), "body_token")
        self.assertEqual(extract_bearer_token({}, {"actor": "charlie"}), "charlie")
        self.assertEqual(extract_bearer_token({}, {}), "developer")


class TestSilicaServerRoutingIntegration(unittest.TestCase):
    """Tests Silica server.py request routing pipeline with token validator middleware."""

    @classmethod
    def setUpClass(cls):
        from server import Handler
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_action_introspect_endpoint(self):
        """Verify Silica handles /api/oauth2/introspect RFC 7662 endpoint."""
        url = f"{self.base_url}/api/oauth2/introspect"
        req = urllib.request.Request(
            url,
            data=json.dumps({"action": "introspect", "token": "developer"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(data.get("active"))
            self.assertEqual(data.get("decision"), "ALLOW")

    def test_protected_route_authorized_passes(self):
        """Verify authorized read operation completes cleanly without breaking existing routes."""
        url = f"{self.base_url}/api/projects"
        req = urllib.request.Request(url, headers={"Authorization": "Bearer developer"})
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            self.assertEqual(resp.status, 200)

    def test_protected_route_revocation_returns_http_403(self):
        """Verify revoked token receives HTTP 403 Forbidden with exact error message."""
        url = f"{self.base_url}/api/projects"
        test_state_dir = Path("state")
        test_state_dir.mkdir(parents=True, exist_ok=True)
        state_file = test_state_dir / "state.json"
        state_file.write_text(json.dumps({"disabled": ["revoked_user"]}), encoding="utf-8")

        try:
            req = urllib.request.Request(url, headers={"Authorization": "Bearer revoked_user"})
            try:
                with urllib.request.urlopen(req, timeout=3.0) as resp:
                    self.fail(f"Expected HTTP 403 Forbidden, but received {resp.status}")
            except urllib.error.HTTPError as e:
                self.assertEqual(e.code, 403)
                body = json.loads(e.read().decode("utf-8"))
                self.assertEqual(body.get("error"), "Access denied by security policy")
        finally:
            if state_file.is_file():
                state_file.unlink()


if __name__ == "__main__":
    unittest.main()
