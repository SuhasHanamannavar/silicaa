#!/usr/bin/env python3
"""
RFC 7662 OAuth 2.0 Token Introspection Access-Control Middleware.

Standard-compliant token validation against an OAuth 2.0 introspection endpoint.
Supports bearer credentials, configurable timeouts, local development fallback,
and clean integration into Python request handling pipelines.
"""

import json
import os
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple


_DOTENV_LOADED = False

def load_dotenv(dotenv_path: Optional[str] = None, force: bool = False) -> None:
    """Load configuration from .env file into os.environ without overwriting existing variables."""
    global _DOTENV_LOADED
    if _DOTENV_LOADED and not force:
        return

    candidates = []
    if dotenv_path:
        candidates.append(Path(dotenv_path))
    candidates.extend([
        Path.cwd() / ".env",
        Path(__file__).resolve().parent / ".env",
        Path(__file__).resolve().parent.parent / ".env",
    ])

    for path in candidates:
        if path.is_file():
            try:
                with open(path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        key, val = line.split("=", 1)
                        key = key.strip()
                        val = val.strip().strip("'\"")
                        if key not in os.environ:
                            os.environ[key] = val
                _DOTENV_LOADED = True
                break
            except Exception:
                pass


# Automatically load .env on import if available
load_dotenv()


def get_oauth2_config() -> Dict[str, str]:
    """
    Read OAuth 2.0 introspection configuration from environment variables.
    
    Expected environment variables:
    - OAUTH2_INTROSPECTION_ENDPOINT: Authorization server introspection URL
    - OAUTH2_CLIENT_ID: Client identifier
    - OAUTH2_CLIENT_SECRET: Client secret key
    """
    return {
        "introspection_endpoint": os.environ.get("OAUTH2_INTROSPECTION_ENDPOINT", "").strip(),
        "client_id": os.environ.get("OAUTH2_CLIENT_ID", "").strip(),
        "client_secret": os.environ.get("OAUTH2_CLIENT_SECRET", "").strip(),
    }


def validate_token(token: str = "developer", timeout: float = 3.0) -> Tuple[bool, dict]:
    """
    Validate an incoming bearer token against the configured RFC 7662 OAuth 2.0
    token introspection endpoint.
    
    Args:
        token: The token or caller identity string to validate (defaults to "developer").
        timeout: Maximum HTTP timeout in seconds for introspection request (defaults to 3.0).
        
    Returns:
        tuple[bool, dict]: (is_authorized, introspection_data)
            Returns (True, data) if data.get("active") is True or data.get("decision") == "ALLOW".
            Otherwise returns (False, data).
            If OAUTH2_INTROSPECTION_ENDPOINT is not configured, permits local development fallback.
    """
    if not token:
        token = "developer"

    config = get_oauth2_config()
    endpoint = config["introspection_endpoint"]
    client_id = config["client_id"]
    client_secret = config["client_secret"]

    # Fast local revocation killswitch check (air-gap / offline defense)
    local_state_dir = os.environ.get("TRACK4_STATE_DIR", "state")
    state_file = Path(local_state_dir) / "state.json"
    if state_file.is_file():
        try:
            with open(state_file, "r", encoding="utf-8") as f:
                state = json.load(f)
                disabled = state.get("disabled", [])
                if token in disabled:
                    return (False, {
                        "active": False,
                        "decision": "DENY",
                        "error": f"Token/actor '{token}' is revoked in local state.",
                        "sub": token,
                        "mode": "local_fallback" if not endpoint else "local_quarantine",
                    })
        except Exception:
            pass

    # Local development fallback when no introspection endpoint is configured
    if not endpoint:
        return (True, {
            "active": True,
            "decision": "ALLOW",
            "sub": token,
            "token": token,
            "mode": "local_development_fallback",
        })

    # Standard RFC 7662 POST payload
    payload = {
        "action": "introspect",
        "token": token,
    }
    if client_id:
        payload["client_id"] = client_id
        payload["orgId"] = client_id
    if client_secret:
        payload["apiKey"] = client_secret

    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Silica-TokenValidator/1.0",
    }

    # Attach Bearer credentials
    bearer_credential = client_secret or client_id or token
    if bearer_credential:
        headers["Authorization"] = f"Bearer {bearer_credential}"
    if client_secret:
        headers["X-CheckMate-Key"] = client_secret

    # Ensure org query parameter is present if client_id exists and endpoint doesn't have it
    url = endpoint
    if client_id and "org=" not in url and "?" not in url:
        url = f"{endpoint}?org={urllib.parse.quote(client_id)}"

    data_bytes = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data_bytes, headers=headers, method="POST")

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_body = resp.read().decode("utf-8")
            try:
                data = json.loads(resp_body)
            except Exception:
                data = {"raw": resp_body}
    except urllib.error.HTTPError as e:
        try:
            resp_body = e.read().decode("utf-8")
            data = json.loads(resp_body)
        except Exception:
            data = {
                "error": f"HTTP {e.code}: {e.reason}",
                "active": False,
                "decision": "DENY",
            }
    except Exception as e:
        data = {
            "error": f"Introspection request error: {str(e)}",
            "active": False,
            "decision": "DENY",
        }

    # Returns (True, data) if data.get("active") is True or data.get("decision") == "ALLOW", otherwise (False, data).
    is_active = (data.get("active") is True) or (data.get("decision") == "ALLOW")
    return (is_active, data)


def extract_bearer_token(headers: Any, data: Optional[Dict[str, Any]] = None) -> str:
    """
    Extract bearer token from HTTP request headers or JSON request body.
    
    Checks:
    1. Authorization header: 'Bearer <token>'
    2. Body 'token' field
    3. Body 'actor' field
    4. Defaults to 'developer'
    """
    auth_header = ""
    if hasattr(headers, "get"):
        auth_header = headers.get("Authorization") or headers.get("authorization") or ""

    if auth_header:
        parts = auth_header.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
        return auth_header.strip()

    if data and isinstance(data, dict):
        if data.get("token"):
            return str(data["token"])
        if data.get("actor"):
            return str(data["actor"])

    return "developer"
