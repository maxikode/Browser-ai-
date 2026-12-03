import hashlib
import hmac
import re
from urllib.parse import parse_qs, urlparse

from starlette.testclient import TestClient

import oauth_server as oauth
from server import create_app


def _configure(monkeypatch, tmp_path):
    owner_secret = "test-owner-secret-for-oauth-tests"
    monkeypatch.setenv("BROWSER_AI_TOKEN", owner_secret)
    monkeypatch.setenv("OAUTH_STORE_DIR", str(tmp_path))
    monkeypatch.setattr(oauth, "TOKEN_SECRET", hmac.new(
        owner_secret.encode(), b"browser-ai-oauth-access-token-v1", hashlib.sha256
    ).digest())
    monkeypatch.setattr(oauth, "STORE_DIR", tmp_path)
    monkeypatch.setattr(oauth, "CLIENTS_FILE", tmp_path / "clients.json")
    monkeypatch.setattr(oauth, "_clients_cache", None)
    monkeypatch.setattr(oauth, "_auth_codes", {})
    monkeypatch.setattr(oauth, "_auth_transactions", {})
    return owner_secret


REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
RESOURCE = oauth.RESOURCE


def _make_client(client):
    response = client.post(
        "/oauth/register",
        json={
            "client_name": "OAuth integration test",
            "redirect_uris": [REDIRECT],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert response.status_code == 201
    return response.json()["client_id"]


def _authorize(client, client_id, verifier):
    challenge = oauth._b64(hashlib.sha256(verifier.encode()).digest())
    response = client.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": RESOURCE,
            "scope": oauth.SCOPE,
            "state": "test-state",
        },
        follow_redirects=False,
    )
    assert response.status_code == 200
    txn = re.search(r"""name=['"]transaction_id['"] value=['"]([^'"]+)['"]""", response.text).group(1)
    csrf = re.search(r"""name=['"]csrf['"] value=['"]([^'"]+)['"]""", response.text).group(1)
    response = client.post(
        "/oauth/authorize",
        data={
            "transaction_id": txn,
            "csrf": csrf,
            "owner_token": "test-owner-secret-for-oauth-tests",
            "decision": "approve",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    query = parse_qs(urlparse(response.headers["location"]).query)
    assert query["iss"] == [oauth.ISSUER]
    assert query["state"] == ["test-state"]
    return query["code"][0]


def test_discovery_metadata_and_health(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    with TestClient(create_app(), base_url="https://browser-ai.onrender.com") as client:
        protected = client.get("/.well-known/oauth-protected-resource")
        authorization = client.get("/.well-known/oauth-authorization-server")
        assert protected.status_code == 200
        assert protected.json()["resource"] == RESOURCE
        assert protected.json()["authorization_servers"] == [oauth.ISSUER]
        assert authorization.status_code == 200
        assert authorization.json()["issuer"] == oauth.ISSUER
        assert authorization.json()["code_challenge_methods_supported"] == ["S256"]
        assert authorization.json()["client_id_metadata_document_supported"] is True
        assert client.get("/health").json()["status"] == "ok"


def test_authorization_code_pkce_and_single_use(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    with TestClient(create_app(), base_url="https://browser-ai.onrender.com") as client:
        client_id = _make_client(client)
        verifier = "test-verifier-0123456789012345678901234567890123456789"
        code = _authorize(client, client_id, verifier)

    bad = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_verifier": "wrong-verifier-012345678901234567890123456789012",
            "resource": RESOURCE,
        },
    )
    assert bad.status_code == 400
    assert bad.json()["error"] == "invalid_grant"

    token = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_verifier": verifier,
            "resource": RESOURCE,
        },
    )
    assert token.status_code == 200
    access_token = token.json()["access_token"]
    assert token.json()["token_type"] == "Bearer"
    assert oauth.validate_access_token(access_token)

    replay = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_verifier": verifier,
            "resource": RESOURCE,
        },
    )
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"


def test_mcp_batch_tool_call_requires_oauth(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    with TestClient(create_app(), base_url="https://browser-ai.onrender.com") as client:
        response = client.post(
            "/mcp",
            json=[
                {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "browser_read", "arguments": {}},
                },
            ],
        )
        assert response.status_code == 401
        assert "WWW-Authenticate" in response.headers
        assert "resource_metadata=" in response.headers["WWW-Authenticate"]


def test_mcp_tool_call_returns_oauth_challenge_without_token(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    with TestClient(create_app(), base_url="https://browser-ai.onrender.com") as client:
        response = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "browser_read", "arguments": {}},
            },
        )
        assert response.status_code == 200
        result = response.json()["result"]
        assert result["isError"] is True
        assert "mcp/www_authenticate" in result["_meta"]
        assert "resource_metadata=" in result["_meta"]["mcp/www_authenticate"][0]

def test_tools_list_exposes_oauth_security_scheme(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    with TestClient(create_app(), base_url="https://browser-ai.onrender.com") as client:
        response = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        )
        assert response.status_code == 200
        tools = response.json()["result"]["tools"]
        browser_open = next(tool for tool in tools if tool["name"] == "browser_open")
        assert browser_open["_meta"]["securitySchemes"] == [
            {"type": "oauth2", "scopes": ["browser:access"]}
        ]


def test_oauth_access_token_authorizes_mcp_tool_call(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    with TestClient(create_app(), base_url="https://browser-ai.onrender.com") as client:
        client_id = _make_client(client)
        verifier = "test-verifier-0123456789012345678901234567890123456789"
        code = _authorize(client, client_id, verifier)
        token_response = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "client_id": client_id,
                "redirect_uri": REDIRECT,
                "code_verifier": verifier,
                "resource": RESOURCE,
            },
        )
        assert token_response.status_code == 200
        access_token = token_response.json()["access_token"]

    tool_response = client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {access_token}"},
        json={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "workspace_list_files", "arguments": {}},
        },
    )
    assert tool_response.status_code == 200
    assert tool_response.json()["result"]["isError"] is False
    assert "пустое" in tool_response.json()["result"]["content"][0]["text"].lower()

